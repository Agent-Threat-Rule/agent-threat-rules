"""Core ATR engine -- Layer 1 (regex/pattern) detection only."""

from __future__ import annotations

import json
import logging
import os
import re
import unicodedata
from pathlib import Path
from typing import Any

import regex
import yaml

from pyatr._prefilter import (
    Requirements,
    analyze,
    fold_for_prefilter,
)
from pyatr.types import (
    ATRMatch,
    ATRRule,
    AgentEvent,
    Condition,
    EVENT_TYPE_TO_FIELD,
    SEVERITY_ORDER,
)

logger = logging.getLogger(__name__)

# Zero-width and bidi characters to strip during normalization.
_ZERO_WIDTH_RE = re.compile(
    "[\u200b\u200c\u200d\ufeff\u2060\u180e\u200e\u200f"
    "\u202a-\u202e\u2066-\u2069]"
)

# agent_source.type values of the rules the TS engine runs on tool_response
# events (sourceTypeAdmits in src/engine.ts): mcp_exchange rules, and llm_io
# rules, so that an injection riding in on tool output is checked; a
# context_window rule runs where llm_io rules run (RUNTIME_SOURCE_TYPE). Only
# these rules read a tool response through user_input / agent_output.
_TOOL_RESPONSE_SOURCE_TYPES = frozenset({"mcp_exchange", "llm_io", "context_window"})

# Inline flags prefix that JS RegExp does not support natively.
_INLINE_FLAGS_RE = re.compile(r"^\(\?[imsx]+\)")


_SearchablePattern = re.Pattern[str] | regex.Pattern[str]


class _RegexCompileError(Exception):
    def __init__(self, stdlib_error: Exception, fallback_error: Exception) -> None:
        super().__init__(str(fallback_error))
        self.stdlib_error, self.fallback_error = stdlib_error, fallback_error


def _normalize_unicode(text: str) -> str:
    """NFC-normalize and strip zero-width / bidi characters."""
    return _ZERO_WIDTH_RE.sub("", unicodedata.normalize("NFC", text))


class _FieldText:
    """One field value prepared for matching: raw, normalized, and lowered forms.

    Every condition is tested against both the normalized and the raw value.
    When normalization leaves the value unchanged (``same``), the second test
    would repeat the first exactly, so callers skip it. Lowered forms are
    computed on first use, for the case-insensitive string operators.

    Folded forms (see pyatr._prefilter) are also computed on first use, and
    each literal's presence is remembered, so a word that many rules require
    is searched for once per value.
    """

    __slots__ = (
        "raw",
        "normalized",
        "same",
        "_raw_lower",
        "_normalized_lower",
        "_normalized_present",
        "_raw_present",
    )

    def __init__(self, raw: str) -> None:
        self.raw = raw
        self.normalized = _normalize_unicode(raw)
        self.same = self.normalized == raw
        self._raw_lower: str | None = None
        self._normalized_lower: str | None = None
        self._normalized_present: _LiteralPresence | None = None
        self._raw_present: _LiteralPresence | None = None

    def normalized_presence(self) -> _LiteralPresence:
        if self._normalized_present is None:
            self._normalized_present = _LiteralPresence(self.normalized)
        return self._normalized_present

    def raw_presence(self) -> _LiteralPresence:
        if self.same:
            return self.normalized_presence()
        if self._raw_present is None:
            self._raw_present = _LiteralPresence(self.raw)
        return self._raw_present

    def normalized_lower(self) -> str:
        if self._normalized_lower is None:
            self._normalized_lower = self.normalized.lower()
        return self._normalized_lower

    def raw_lower(self) -> str:
        if self.same:
            return self.normalized_lower()
        if self._raw_lower is None:
            self._raw_lower = self.raw.lower()
        return self._raw_lower


# Leading-literal matching calls pattern.match once per candidate start. When
# the candidates are denser than one per this many characters, one search over
# the whole text is cheaper. Either way the result is the same.
_MAX_CANDIDATE_DENSITY = 64


class _Prefilter:
    """What pyatr._prefilter knows about one compiled regex."""

    __slots__ = ("requirements", "lead")

    def __init__(self, requirements: Requirements, lead: frozenset[str] | None) -> None:
        self.requirements = requirements
        self.lead = tuple(sorted(lead)) if lead else None


class _LiteralPresence:
    """One text folded for the prefilter, with literal lookups cached."""

    __slots__ = ("text", "_folded", "_seen", "_starts")

    def __init__(self, text: str) -> None:
        self.text = text
        self._folded = fold_for_prefilter(text)
        self._seen: dict[str, bool] = {}
        self._starts: dict[tuple[str, ...], list[int] | None] = {}

    def _has(self, literal: str) -> bool:
        found = self._seen.get(literal)
        if found is None:
            found = self._seen[literal] = literal in self._folded
        return found

    def satisfies(self, requirements: Requirements) -> bool:
        return all(any(self._has(s) for s in clause) for clause in requirements)

    def _candidate_starts(self, lead: tuple[str, ...]) -> list[int] | None:
        """Sorted positions where one of *lead* occurs in the folded text, or
        None when they are too dense to be worth visiting one by one."""
        if lead in self._starts:
            return self._starts[lead]
        folded = self._folded
        budget = len(folded) // _MAX_CANDIDATE_DENSITY + 1
        if sum(folded.count(s) for s in lead) > budget:
            starts = None
        else:
            found: set[int] = set()
            for s in lead:
                at = folded.find(s)
                while at != -1:
                    found.add(at)
                    at = folded.find(s, at + 1)
            starts = sorted(found)
        self._starts[lead] = starts
        return starts

    def search(self, compiled: _SearchablePattern, prefilter: _Prefilter) -> bool:
        """Same result as ``bool(compiled.search(self.text))``.

        Skips the regex when a required literal is absent. When every match
        must start with one of a few literals, tries ``compiled.match`` only
        where they occur: ``match(text, pos)`` sees the text before ``pos``
        for lookbehinds, ``\\b`` and ``^``, so it agrees with ``search``.
        """
        if not self.satisfies(prefilter.requirements):
            return False
        starts = self._candidate_starts(prefilter.lead) if prefilter.lead else None
        if starts is None:
            return compiled.search(self.text) is not None
        match = compiled.match
        text = self.text
        return any(match(text, pos) is not None for pos in starts)


def _compile_regex(pattern: str) -> _SearchablePattern:
    """Compile an ATR regex, falling back for syntax unsupported by ``re``."""
    cleaned = _INLINE_FLAGS_RE.sub("", pattern)
    try:
        return re.compile(cleaned, re.IGNORECASE)
    except re.error as stdlib_error:
        try:
            # VERSION0 stays closest to re; VERSION1 would also enable full
            # case-folding and nested sets, unrelated to lookbehind support.
            return regex.compile(cleaned, regex.IGNORECASE | regex.VERSION0)
        except regex.error as fallback_error:
            raise _RegexCompileError(stdlib_error, fallback_error) from fallback_error


def _load_yaml_file(path: Path) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _parse_conditions(raw: list[dict[str, Any]]) -> tuple[Condition, ...]:
    result: list[Condition] = []
    for item in raw:
        result.append(
            Condition(
                field=str(item.get("field", "")),
                operator=str(item.get("operator", "")),
                value=str(item.get("value", "")),
                description=str(item.get("description", "")),
            )
        )
    return tuple(result)


def _parse_rule(data: dict[str, Any]) -> ATRRule:
    detection = data.get("detection", {})
    raw_conditions = detection.get("conditions", [])
    condition_logic = str(detection.get("condition", "any"))
    tags = data.get("tags", {})
    if not isinstance(tags, dict):
        tags = {}
    agent_source = data.get("agent_source")

    return ATRRule(
        id=str(data.get("id", "")),
        title=str(data.get("title", "")),
        severity=str(data.get("severity", "medium")).lower(),
        description=str(data.get("description", "")),
        status=str(data.get("status", "")),
        conditions=_parse_conditions(raw_conditions),
        condition_logic=condition_logic,
        tags={str(k): str(v) for k, v in tags.items()},
        references=data.get("references", {}),
        response=data.get("response", {}),
        maturity=_normalize_maturity(data.get("maturity")),
        confirm=str(data.get("confirm") or "").strip(),
        agent_source=dict(agent_source) if isinstance(agent_source, dict) else {},
    )


def _reads_tool_output(rule: ATRRule, event: AgentEvent) -> bool:
    """Whether *rule*'s user_input / agent_output conditions read *event*'s
    content: on a tool_response event, for the rules the TS engine runs there."""
    source_type = rule.agent_source.get("type")
    return (
        event.event_type == "tool_response"
        and isinstance(source_type, str)
        and source_type in _TOOL_RESPONSE_SOURCE_TYPES
    )


def _read_bundled_rules() -> list[dict[str, Any]]:
    """Read the rules JSON bundled inside the installed package, if present.

    Returns an empty list when no bundle ships with the install (e.g. an
    editable checkout that has not run ``scripts/bundle_rules.py``).
    """
    try:
        import importlib.resources as ir

        resource = ir.files(__package__).joinpath("_bundled_rules.json")
        if resource.is_file():
            return json.loads(resource.read_text(encoding="utf-8"))
    except Exception as exc:  # pragma: no cover - defensive
        logger.debug("pyatr: could not read bundled rules: %s", exc)
    return []


MATURITIES = ("draft", "experimental", "test", "stable", "deprecated")
LANES = ("enforce", "alert", "hunt")


def _normalize_maturity(value: Any) -> str:
    """Same mapping as the TypeScript engine: a missing or unknown maturity is experimental."""
    text = str(value if value is not None else "").strip()
    return text if text in MATURITIES else "experimental"


def lane_allows(rule: ATRRule | ATRMatch, lane: str) -> bool:
    """Lane gate, matching ``laneAllows`` in src/quality/rule-contract.ts.

    ``enforce`` keeps maturity=stable rules, ``alert`` stable and test, and
    ``hunt`` every rule. A rule marked ``confirm: embedding`` needs an
    embedding check before it may fire in enforce or alert; pyatr has no
    embedding layer, so such a rule fires in the hunt lane only.

    Accepts a rule or a match, so an integration that scans in the hunt lane
    can decide per match whether it falls in the lane it blocks on.
    """
    if lane not in LANES:
        raise ValueError(f"lane must be one of {LANES}, got {lane!r}")
    if rule.maturity == "deprecated":
        return False
    if lane == "hunt":
        return True
    if rule.confirm == "embedding":
        return False
    if lane == "enforce":
        return rule.maturity == "stable"
    return rule.maturity in ("stable", "test")


class ATREngine:
    """Layer 1 (pattern-only) ATR evaluation engine.

    ``lane`` selects which rules may fire, by maturity: ``"enforce"`` (stable
    only, the lane to block on), ``"alert"`` (stable and test) or ``"hunt"``
    (every rule, the default).
    """

    def __init__(self, lane: str = "hunt") -> None:
        if lane not in LANES:
            raise ValueError(f"lane must be one of {LANES}, got {lane!r}")
        self.lane = lane
        self._rules: list[ATRRule] = []
        # Pre-compiled regex cache: rule_id -> {condition_index: compiled_re}
        self._compiled: dict[str, dict[int, _SearchablePattern]] = {}
        self._failed_regexes: set[tuple[str, int]] = set()
        # Literal prefilter per compiled regex: rule_id -> {condition_index:
        # _Prefilter}. A regex is skipped on a value that lacks a required
        # literal, since it cannot match there (see pyatr._prefilter).
        self._prefilters: dict[str, dict[int, _Prefilter]] = {}

    @property
    def rules(self) -> list[ATRRule]:
        return list(self._rules)

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------

    def load_rules_from_directory(self, directory: str | Path) -> int:
        """Recursively load all .yaml/.yml ATR rule files from *directory*.

        Returns the number of rules loaded.
        """
        directory = Path(directory)
        count = 0
        for root, _dirs, files in os.walk(directory):
            for fname in sorted(files):
                if not (fname.endswith(".yaml") or fname.endswith(".yml")):
                    continue
                path = Path(root) / fname
                try:
                    data = _load_yaml_file(path)
                    if not isinstance(data, dict) or "id" not in data:
                        continue
                    rule = _parse_rule(data)
                    self._add_rule(rule)
                    count += 1
                except Exception:
                    # Skip unparseable files silently.
                    continue
        return count

    def load_rule(self, rule: ATRRule) -> None:
        """Add a single pre-built rule."""
        self._add_rule(rule)

    def load_bundled_rules(self) -> int:
        """Load the rule set bundled inside the installed pyatr package.

        Returns the number of rules loaded (0 when no bundle is present).
        """
        count = 0
        for raw in _read_bundled_rules():
            if not isinstance(raw, dict) or "id" not in raw:
                continue
            try:
                self._add_rule(_parse_rule(raw))
                count += 1
            except Exception:  # pragma: no cover - defensive
                continue
        return count

    def load_default_rules(self) -> int:
        """Load rules from the best available source.

        Order: (1) the rule set bundled in the installed package, then
        (2) the canonical ``rules/`` directory when running from a source
        checkout. Emits a warning -- never fails silently -- when neither
        yields a rule, so a zero-rule engine is visible rather than quietly
        reporting "no threats found".
        """
        count = self.load_bundled_rules()
        if count == 0:
            dev_dir = Path(__file__).resolve().parent.parent.parent / "rules"
            if dev_dir.is_dir():
                count = self.load_rules_from_directory(dev_dir)
        if count == 0:
            logger.warning(
                "pyatr loaded 0 rules: no in-package bundle and no source-tree "
                "rules/ directory found, so scan() will not match anything. "
                "Install pyatr from PyPI (the wheel bundles the rules) or run "
                "scripts/bundle_rules.py in a source checkout."
            )
        return count

    def _add_rule(self, rule: ATRRule) -> None:
        self._rules.append(rule)
        compiled: dict[int, _SearchablePattern] = {}
        prefilters: dict[int, _Prefilter] = {}
        for idx, cond in enumerate(rule.conditions):
            if cond.operator == "regex":
                try:
                    pattern = compiled[idx] = _compile_regex(cond.value)
                    self._failed_regexes.discard((rule.id, idx))
                except _RegexCompileError as exc:
                    self._record_regex_failure(rule.id, idx, exc)
                    continue
                # Only stdlib patterns: the requirements are derived from re's
                # parser and its case-insensitive matching.
                if isinstance(pattern, re.Pattern):
                    requirements, lead = analyze(pattern)
                    if requirements or lead:
                        prefilters[idx] = _Prefilter(requirements, lead)
        self._compiled[rule.id] = compiled
        self._prefilters[rule.id] = prefilters

    def _record_regex_failure(self, rule_id: str, idx: int, exc: _RegexCompileError) -> None:
        key = (rule_id, idx)
        if key in self._failed_regexes:
            return
        self._failed_regexes.add(key)
        logger.warning(
            "pyatr could not compile rule %s condition %d with re (%s) or "
            "the regex fallback (%s); this condition will not be evaluated",
            rule_id,
            idx,
            exc.stdlib_error,
            exc.fallback_error,
        )

    # ------------------------------------------------------------------
    # Evaluation
    # ------------------------------------------------------------------

    def evaluate(self, event: AgentEvent) -> list[ATRMatch]:
        """Evaluate *event* against all loaded rules.

        Returns matched rules sorted by severity (critical first).
        """
        matches: list[ATRMatch] = []
        # Each distinct field value is normalized once per event, not once per
        # condition. Values are keyed by the string itself, whose hash Python
        # caches, so repeat lookups of a long value stay cheap.
        prepared: dict[str, _FieldText] = {}
        for rule in self._rules:
            # Parity with the TS engine: deprecated/draft rules never fire.
            if rule.status in ("deprecated", "draft"):
                continue
            if not lane_allows(rule, self.lane):
                continue
            match = self._evaluate_rule(rule, event, prepared)
            if match is not None:
                matches.append(match)
        matches.sort(key=lambda m: SEVERITY_ORDER.get(m.severity, 99))
        return matches

    def _evaluate_rule(
        self,
        rule: ATRRule,
        event: AgentEvent,
        prepared: dict[str, _FieldText] | None = None,
    ) -> ATRMatch | None:
        matched_patterns: list[str] = []
        condition_results: list[bool] = []
        if prepared is None:
            prepared = {}

        tool_output = _reads_tool_output(rule, event)
        for idx, cond in enumerate(rule.conditions):
            raw_value = self._resolve_field(cond.field, event, tool_output)
            if raw_value is None:
                condition_results.append(False)
                continue
            text = prepared.get(raw_value)
            if text is None:
                text = prepared[raw_value] = _FieldText(raw_value)
            hit = self._test_prepared(rule.id, idx, cond, text)
            condition_results.append(hit)
            if hit:
                matched_patterns.append(cond.value)

        triggered: bool
        if rule.condition_logic == "all":
            triggered = len(condition_results) > 0 and all(condition_results)
        else:  # "any"
            triggered = any(condition_results)

        if not triggered:
            return None

        confidence = rule.tags.get("confidence", "medium")
        return ATRMatch(
            rule_id=rule.id,
            title=rule.title,
            severity=rule.severity,
            confidence=confidence,
            matched_patterns=tuple(matched_patterns),
            description=rule.description,
            tags=rule.tags,
            maturity=rule.maturity,
            confirm=rule.confirm,
        )

    def _test_prepared(self, rule_id: str, idx: int, cond: Condition, text: _FieldText) -> bool:
        """Test one condition against a prepared field value.

        Gives the same result as ``_test_condition(..., text.normalized,
        text.raw)``: each operator matches if the normalized OR the raw value
        satisfies it. When the two are identical the raw test is skipped,
        since it cannot change the result.
        """
        op = cond.operator
        if op == "regex":
            if (rule_id, idx) in self._failed_regexes:
                return False
            compiled = self._compiled.get(rule_id, {}).get(idx)
            if compiled is None:
                # Not pre-compiled (for example a rule added without _add_rule):
                # keep the original compile-on-the-fly path and its error handling.
                return self._test_regex(rule_id, idx, cond.value, text.normalized, text.raw)
            prefilter = self._prefilters.get(rule_id, {}).get(idx)
            if prefilter is None:
                if compiled.search(text.normalized):
                    return True
                return not text.same and bool(compiled.search(text.raw))
            if text.normalized_presence().search(compiled, prefilter):
                return True
            return not text.same and text.raw_presence().search(compiled, prefilter)
        if op == "contains":
            target = cond.value.lower()
            if target in text.normalized_lower():
                return True
            return not text.same and target in text.raw_lower()
        if op == "starts_with":
            target = cond.value.lower()
            if text.normalized_lower().startswith(target):
                return True
            return not text.same and text.raw_lower().startswith(target)
        return self._test_condition(rule_id, idx, cond, text.normalized, text.raw)

    def _test_condition(
        self,
        rule_id: str,
        idx: int,
        cond: Condition,
        normalized: str,
        raw: str,
    ) -> bool:
        op = cond.operator

        if op == "regex":
            return self._test_regex(rule_id, idx, cond.value, normalized, raw)
        elif op == "contains":
            target = cond.value.lower()
            return target in normalized.lower() or target in raw.lower()
        elif op == "exact":
            return normalized == cond.value or raw == cond.value
        elif op == "starts_with":
            target = cond.value.lower()
            return normalized.lower().startswith(target) or raw.lower().startswith(target)
        elif op in ("gt", "lt", "gte", "lte", "eq"):
            try:
                field_num = float(normalized)
                threshold = float(cond.value)
            except (ValueError, TypeError):
                return False
            if op == "gt": return field_num > threshold
            if op == "lt": return field_num < threshold
            if op == "gte": return field_num >= threshold
            if op == "lte": return field_num <= threshold
            if op == "eq": return field_num == threshold
        return False

    def _test_regex(
        self,
        rule_id: str,
        idx: int,
        pattern_str: str,
        normalized: str,
        raw: str,
    ) -> bool:
        if (rule_id, idx) in self._failed_regexes:
            return False
        # Try pre-compiled first.
        precompiled = self._compiled.get(rule_id, {}).get(idx)
        if precompiled is not None:
            return bool(precompiled.search(normalized)) or bool(precompiled.search(raw))
        # Fallback: compile on the fly.
        try:
            compiled = _compile_regex(pattern_str)
            return bool(compiled.search(normalized)) or bool(compiled.search(raw))
        except _RegexCompileError as exc:
            self._record_regex_failure(rule_id, idx, exc)
            return False

    @staticmethod
    def _resolve_field(
        field_name: str, event: AgentEvent, tool_output: bool = False
    ) -> str | None:
        """Resolve a field value from an AgentEvent, mirroring the TS engine logic.

        *tool_output* is true when the rule being evaluated reads a tool
        response as model input (see _reads_tool_output).
        """
        # Explicit fields take priority.
        if field_name in event.fields:
            return event.fields[field_name]

        # Map event_type -> default field name.
        default_field = EVENT_TYPE_TO_FIELD.get(event.event_type)
        if field_name == default_field or field_name == "content":
            return event.content or None

        # Common aliases -- mirrors resolveField in src/engine.ts.
        # For most aliases: if event_type matches, return event.content; else check fields.
        # For tool_name/tool_args: check fields first, fall back to event.content
        # when event_type is tool_call (matching TS ?? operator behavior).
        alias_map: dict[str, str] = {
            "user_input": "llm_input",
            "agent_output": "llm_output",
            "tool_response": "tool_response",
            "agent_message": "multi_agent_message",
        }
        if field_name in alias_map:
            expected_type = alias_map[field_name]
            if event.event_type == expected_type:
                return event.content or None
            # A tool response is text the model reads next: an injection riding
            # in on tool, MCP or RAG output need not appear as llm_input. So, as
            # in the TS engine, user_input and agent_output resolve to the
            # content of a tool_response event (one that sets them returned
            # above), for the rules the TS engine runs on tool responses.
            if field_name in ("user_input", "agent_output") and tool_output:
                return event.content or None
            return event.fields.get(field_name)

        # tool_name / tool_args: fields take priority, then fall back to
        # event.content when event_type is tool_call (matches TS engine behavior:
        #   event.fields?.['tool_name'] ?? (event.type === 'tool_call' ? event.content : undefined)
        # )
        if field_name in ("tool_name", "tool_args"):
            val = event.fields.get(field_name)
            if val is not None:
                return val
            if event.event_type == "tool_call":
                return event.content or None
            return None

        # Try metadata.
        return event.metadata.get(field_name)

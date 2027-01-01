#!/usr/bin/env python3
"""Per-PR parity gate: every rule's test_cases, run through pyATR.

WHY THIS EXISTS

The TypeScript engine is the reference, and every rule PR is tested against it
(validate.yml, gate:generalization). pyATR, the Python engine published to
PyPI, ran its own tests only in publish-python.yml, at release time. Nothing
compared the two engines on an ordinary change, so a rule could land that the
TypeScript engine accepts and pyATR silently drops: issue #331 found conditions
with a variable-width lookbehind that Python's `re` rejects, which pyATR 0.3.0
skipped without a word, and none of it showed up in the TypeScript test run.

WHAT IT CHECKS

For every rule file under --rules:

  1. The file parses, the rule loads, and every regex condition compiles in
     pyATR (`re`, then the `regex` fallback). Any error here, including an
     unexpected exception from the loader or the test runner, fails the gate
     and cannot be baselined.
  2. Every true positive in test_cases matches and every true negative does
     not, using pyatr.test_runner (the same runner `pyatr test` uses).

Check 2 is a RATCHET, like re2-portability.yml and gate:generalization. Some
rules already fail in pyATR for known reasons (see the `reason` of each entry
in data/pyatr-parity-baseline.json), and those need engine work, not a rule
edit. The baseline names each failing case by a stable ID: its type and a hash
of the case as written, so reordering cases keeps the ID and editing a case
gives it a new one. The gate fails when:

  - a case outside the baseline fails (new divergence; fixing one case of a
    rule does not pay for breaking another),
  - a baselined case now passes, or is gone (stale entry: remove it so the
    ratchet locks the improvement in), or
  - with --base-baseline, the baseline adds a case that the base branch's
    baseline does not have (CI passes the base branch's copy, so a PR cannot
    grant itself an exception), or the baseline file is gone while the base
    branch still has one (an empty baseline stays in place, so deleting it
    cannot turn the next PR into a first-time bootstrap).

USAGE

    pip install -e "python[dev]"
    python3 scripts/gate-pyatr-parity.py --rules rules
    python3 scripts/gate-pyatr-parity.py --rules rules --write-baseline

Exit 0: pass. Exit 1: an author must act. Exit 2: the gate could not run.
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BASELINE = REPO_ROOT / "data" / "pyatr-parity-baseline.json"
BASELINE_NOTE = (
    "Test cases that fail in pyATR (the Python engine) for a known reason, by "
    "case ID (type and a hash of the case as written). Ratchet only -- new "
    "entries must be fixed, not added. See scripts/gate-pyatr-parity.py."
)
REASON_TODO = "TODO: say why pyATR and the TypeScript engine differ on this rule"
_CASE_KEYS = (("true_positives", "true_positive"), ("true_negatives", "true_negative"))


def case_ids(rule: dict[str, Any]) -> list[tuple[str, str, str]]:
    """(case_type, case_id, description) for each case, in the order
    pyatr.test_runner evaluates them: true positives, then true negatives,
    skipping entries that are not mappings, as the runner does."""
    test_cases = rule.get("test_cases")
    out: list[tuple[str, str, str]] = []
    if not isinstance(test_cases, dict):
        return out
    seen: dict[str, int] = {}
    for key, case_type in _CASE_KEYS:
        cases = test_cases.get(key)
        if not isinstance(cases, list):
            continue
        for case in cases:
            if not isinstance(case, dict):
                continue
            text = json.dumps(case, sort_keys=True, ensure_ascii=False, default=str)
            cid = f"{case_type}:{hashlib.sha256(text.encode('utf-8')).hexdigest()[:12]}"
            seen[cid] = seen.get(cid, 0) + 1
            if seen[cid] > 1:  # an exact duplicate case
                cid = f"{cid}#{seen[cid]}"
            out.append((case_type, cid, str(case.get("description", ""))))
    return out


@dataclasses.dataclass(frozen=True)
class Measurement:
    """What pyATR does with the rule set at --rules."""

    rules: int
    cases: int
    # rule_id -> {"file": str, "total": int, "cases": {case_id: description}}
    failing: dict[str, dict[str, Any]]
    # Problems no baseline can accept: unparseable files, rules that do not
    # load, regexes that do not compile, exceptions from the test runner.
    errors: list[str]


def measure(rules_dir: Path) -> Measurement:
    """Run every rule's test_cases through pyATR and compile every regex."""
    import yaml

    from pyatr.engine import ATREngine, _parse_rule
    from pyatr.test_runner import run_rule_tests

    # Compile failures are collected below; the engine's per-condition
    # warnings would only repeat them.
    logging.getLogger("pyatr").setLevel(logging.ERROR)

    failing: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    rules = cases = 0

    for path in sorted(p for p in rules_dir.rglob("*") if p.suffix in (".yaml", ".yml")):
        resolved = path.resolve()
        rel = resolved.relative_to(REPO_ROOT).as_posix() if REPO_ROOT in resolved.parents else str(path)
        try:
            with open(path, encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
        except Exception as exc:
            errors.append(f"{rel}: PyYAML cannot parse the file ({type(exc).__name__}: {exc})")
            continue
        if not isinstance(data, dict) or "id" not in data:
            continue
        rules += 1
        rule_id = str(data["id"])

        engine = ATREngine()
        try:
            engine.load_rule(_parse_rule(data))
        except Exception as exc:
            errors.append(f"{rule_id} ({rel}): pyATR cannot load the rule ({type(exc).__name__}: {exc})")
        for _rid, idx in sorted(engine._failed_regexes):
            errors.append(f"{rule_id} ({rel}): pyATR cannot compile condition {idx} with re or the regex fallback")

        try:
            result = run_rule_tests(path)
        except Exception as exc:
            errors.append(f"{rule_id} ({rel}): the pyATR test runner raised {type(exc).__name__}: {exc}")
            continue
        if result is None:
            continue

        ids = case_ids(data)
        if [c[0] for c in ids] != [r.case_type for r in result.results]:
            errors.append(f"{rule_id} ({rel}): the gate and pyatr.test_runner disagree on the rule's test cases")
            continue
        cases += result.total
        failed = {cid: desc for (_t, cid, desc), r in zip(ids, result.results) if not r.passed}
        if failed:
            failing[rule_id] = {"file": rel, "total": result.total, "cases": failed}

    return Measurement(rules=rules, cases=cases, failing=failing, errors=errors)


@dataclasses.dataclass(frozen=True)
class Verdict:
    errors: list[str]

    @property
    def passed(self) -> bool:
        return not self.errors


def _known_cases(known: dict[str, Any], rule_id: str) -> dict[str, str]:
    entry = known.get(rule_id)
    cases = entry.get("cases") if isinstance(entry, dict) else None
    return dict(cases) if isinstance(cases, dict) else {}


def compare(known: dict[str, Any], m: Measurement) -> Verdict:
    """Hold the measurement against the baseline's knownDivergent entries."""
    errors = list(m.errors)

    for rule_id, got in sorted(m.failing.items()):
        new = {cid: desc for cid, desc in got["cases"].items() if cid not in _known_cases(known, rule_id)}
        if new:
            listed = "; ".join(f"{cid} ({desc})" for cid, desc in list(new.items())[:3])
            more = f" and {len(new) - 3} more" if len(new) > 3 else ""
            errors.append(
                f"{rule_id} ({got['file']}): {len(new)} test case(s) fail in pyATR and are not in the baseline: "
                f"{listed}{more}"
            )

    for rule_id in sorted(known):
        failing_now = m.failing.get(rule_id, {}).get("cases", {})
        stale = [cid for cid in _known_cases(known, rule_id) if cid not in failing_now]
        if stale:
            errors.append(
                f"{rule_id}: baselined case(s) {', '.join(stale)} now pass in pyATR (or are gone). Remove them: "
                "python3 scripts/gate-pyatr-parity.py --rules rules --write-baseline"
            )

    return Verdict(errors=errors)


def compare_baselines(base: dict[str, Any], head: dict[str, Any]) -> list[str]:
    """Exceptions the head baseline grants that the base branch's does not."""
    errors: list[str] = []
    for rule_id in sorted(head):
        added = sorted(set(_known_cases(head, rule_id)) - set(_known_cases(base, rule_id)))
        if added:
            errors.append(
                f"{rule_id}: the baseline adds {len(added)} exception(s) the base branch does not have "
                f"({', '.join(added)}). Fix the divergence instead of baselining it."
            )
    return errors


def build_baseline(previous: dict[str, Any], m: Measurement) -> dict[str, Any]:
    """The baseline for measurement *m*, keeping the reasons already written."""
    old = previous.get("knownDivergent", {}) if isinstance(previous, dict) else {}
    return {
        "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "note": BASELINE_NOTE,
        "corpus": {"rules": m.rules, "testCases": m.cases},
        "knownDivergent": {
            rule_id: {
                "reason": old.get(rule_id, {}).get("reason", REASON_TODO),
                "total": got["total"],
                "cases": dict(sorted(got["cases"].items())),
            }
            for rule_id, got in sorted(m.failing.items())
        },
    }


def _load_baseline(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--rules", type=Path, default=REPO_ROOT / "rules")
    parser.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE)
    parser.add_argument("--base-baseline", type=Path,
                        help="the base branch's baseline; fail if --baseline adds an exception to it")
    parser.add_argument("--write-baseline", action="store_true",
                        help="rewrite the baseline from this run (keeps existing reasons)")
    args = parser.parse_args(argv)

    if not args.rules.is_dir():
        print(f"::error::rules directory not found: {args.rules}")
        return 2
    try:
        baseline = _load_baseline(args.baseline)
        base = _load_baseline(args.base_baseline) if args.base_baseline else None
    except (OSError, ValueError) as exc:
        print(f"::error::cannot read a baseline file ({exc})")
        return 2
    try:
        m = measure(args.rules)
    except ImportError as exc:
        print(f"::error::pyATR is not importable ({exc}); install it with: pip install -e \"python[dev]\"")
        return 2
    if m.rules == 0:
        print(f"::error::no rules found under {args.rules}")
        return 2

    print(f"pyATR parity: {m.rules} rules, {m.cases} test cases, "
          f"{sum(len(g['cases']) for g in m.failing.values())} failing case(s) in {len(m.failing)} rule(s), "
          f"{len(m.errors)} load/compile error(s)")

    if args.write_baseline:
        if m.errors:
            for err in m.errors:
                print(f"::error::{err}")
            print("load/compile errors cannot be baselined")
            return 1
        new = build_baseline(baseline, m)
        with open(args.baseline, "w", encoding="utf-8") as fh:
            json.dump(new, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        print(f"wrote {args.baseline} ({len(new['knownDivergent'])} rules)")
        for rid, entry in new["knownDivergent"].items():
            if entry["reason"] == REASON_TODO:
                print(f"  {rid}: fill in `reason`")
        return 0

    known = baseline.get("knownDivergent", {})
    errors = compare(known, m).errors
    if base is not None:
        if not args.baseline.exists():
            # Without this, deleting the baseline (even an empty one) would make
            # the next PR look like the first one and let it add exceptions.
            errors.append(
                f"{args.baseline} is missing, but the base branch has one. Keep the file, even with no "
                "entries: python3 scripts/gate-pyatr-parity.py --rules rules --write-baseline"
            )
        errors += compare_baselines(base.get("knownDivergent", {}), known)
    for err in errors:
        print(f"::error::{err}")
    if not errors:
        print(f"PASS: {sum(len(_known_cases(known, r)) for r in known)} known divergent case(s) "
              f"in {len(known)} rule(s), none new")
        return 0
    print(f"FAIL: {len(errors)} problem(s). A rule's test cases must pass in pyATR as well as in "
          "`atr test`; run `pyatr test <rule.yaml>` after `pip install -e \"python[dev]\"` to reproduce.")
    return 1


if __name__ == "__main__":
    sys.exit(main())

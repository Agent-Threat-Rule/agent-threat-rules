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

  1. Every regex condition compiles in pyATR (`re`, then the `regex` fallback).
     There is no baseline for this: a compile failure is never accepted.
  2. Every true positive in test_cases matches and every true negative does
     not, using pyatr.test_runner (the same runner `pyatr test` uses).

Check 2 is a RATCHET, like re2-portability.yml and gate:generalization. Some
rules already fail in pyATR for known reasons (see the `reason` of each entry
in data/pyatr-parity-baseline.json), and those need engine work, not a rule
edit. The gate fails when:

  - a rule outside the baseline has a failing case (new divergence),
  - a baselined rule fails more cases than the baseline records (worse), or
  - a baselined rule now passes every case, or is gone (stale entry: remove
    it so the ratchet locks the improvement in).

USAGE

    pip install -e "python[dev]"
    python3 scripts/gate-pyatr-parity.py --rules rules
    python3 scripts/gate-pyatr-parity.py --rules rules --write-baseline

Exit 0: pass. Exit 1: an author must act. Exit 2: the gate could not run.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BASELINE = REPO_ROOT / "data" / "pyatr-parity-baseline.json"
BASELINE_NOTE = (
    "Rules whose own test_cases fail in pyATR (the Python engine) for a known "
    "reason. Ratchet only -- new entries must be fixed, not added. See "
    "scripts/gate-pyatr-parity.py."
)
REASON_TODO = "TODO: say why pyATR and the TypeScript engine differ on this rule"


@dataclasses.dataclass(frozen=True)
class Measurement:
    """What pyATR does with the rule set at --rules."""

    rules: int
    cases: int
    # rule_id -> {"failed", "total", "file", "cases"}
    failing: dict[str, dict[str, Any]]
    # "ATR-... condition N (file)" for each regex pyATR cannot compile
    compile_failures: list[str]


def measure(rules_dir: Path) -> Measurement:
    """Run every rule's test_cases through pyATR and compile every regex."""
    import yaml

    from pyatr.engine import ATREngine, _parse_rule
    from pyatr.test_runner import run_rule_tests

    # Compile failures are collected below; the engine's per-condition
    # warnings would only repeat them.
    logging.getLogger("pyatr").setLevel(logging.ERROR)

    failing: dict[str, dict[str, Any]] = {}
    compile_failures: list[str] = []
    rules = cases = 0

    for path in sorted(p for p in rules_dir.rglob("*") if p.suffix in (".yaml", ".yml")):
        resolved = path.resolve()
        rel = resolved.relative_to(REPO_ROOT).as_posix() if REPO_ROOT in resolved.parents else str(path)
        try:
            with open(path, encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
        except Exception as exc:  # the TS engine reads it, so this is a divergence
            failing[f"(unparseable) {rel}"] = {
                "failed": 1, "total": 1, "file": rel,
                "cases": [f"PyYAML cannot parse the file: {type(exc).__name__}: {exc}"],
            }
            continue
        if not isinstance(data, dict) or "id" not in data:
            continue
        rules += 1
        rule_id = str(data["id"])

        engine = ATREngine()
        try:
            engine.load_rule(_parse_rule(data))
        except Exception:
            pass  # run_rule_tests reports an unloadable rule as failing cases
        for _rid, idx in sorted(engine._failed_regexes):
            compile_failures.append(f"{rule_id} condition {idx} ({rel})")

        result = run_rule_tests(path)
        if result is None:
            continue
        cases += result.total
        if result.failed:
            failing[rule_id] = {
                "failed": result.failed,
                "total": result.total,
                "file": rel,
                "cases": [f"{tc.case_type}: {tc.description}" for tc in result.results if not tc.passed],
            }

    return Measurement(rules=rules, cases=cases, failing=failing, compile_failures=compile_failures)


@dataclasses.dataclass(frozen=True)
class Verdict:
    errors: list[str]
    notes: list[str]

    @property
    def passed(self) -> bool:
        return not self.errors


def compare(known: dict[str, dict[str, Any]], m: Measurement) -> Verdict:
    """Hold the measurement against the baseline's knownDivergent entries."""
    errors: list[str] = []
    notes: list[str] = []

    for item in m.compile_failures:
        errors.append(f"pyATR cannot compile {item} with re or the regex fallback")

    for rule_id, got in sorted(m.failing.items()):
        entry = known.get(rule_id)
        detail = "; ".join(got["cases"][:3]) + (" ..." if len(got["cases"]) > 3 else "")
        if entry is None:
            errors.append(
                f"{rule_id} ({got['file']}): {got['failed']} of {got['total']} test cases fail in pyATR "
                f"and the rule is not in the baseline. Failing: {detail}"
            )
        elif got["failed"] > int(entry.get("failed", 0)):
            errors.append(
                f"{rule_id} ({got['file']}): {got['failed']} of {got['total']} test cases fail in pyATR, "
                f"the baseline allows {entry.get('failed')}. Failing: {detail}"
            )
        elif got["failed"] < int(entry.get("failed", 0)):
            notes.append(
                f"{rule_id}: {got['failed']} failing case(s), baseline records {entry.get('failed')}; "
                "run --write-baseline to lock the improvement in"
            )

    for rule_id in sorted(set(known) - set(m.failing)):
        errors.append(
            f"{rule_id} is in the baseline but every test case now passes in pyATR (or the rule is gone). "
            "Remove it: python3 scripts/gate-pyatr-parity.py --rules rules --write-baseline"
        )

    return Verdict(errors=errors, notes=notes)


def build_baseline(previous: dict[str, Any], m: Measurement) -> dict[str, Any]:
    """The baseline for measurement *m*, keeping the reasons already written."""
    old = previous.get("knownDivergent", {}) if isinstance(previous, dict) else {}
    return {
        "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "note": BASELINE_NOTE,
        "corpus": {"rules": m.rules, "testCases": m.cases},
        "knownDivergent": {
            rule_id: {
                "failed": got["failed"],
                "total": got["total"],
                "reason": old.get(rule_id, {}).get("reason", REASON_TODO),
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
    parser.add_argument("--write-baseline", action="store_true",
                        help="rewrite the baseline from this run (keeps existing reasons)")
    args = parser.parse_args(argv)

    if not args.rules.is_dir():
        print(f"::error::rules directory not found: {args.rules}")
        return 2
    try:
        m = measure(args.rules)
        baseline = _load_baseline(args.baseline)
    except ImportError as exc:
        print(f"::error::pyATR is not importable ({exc}); install it with: pip install -e \"python[dev]\"")
        return 2
    if m.rules == 0:
        print(f"::error::no rules found under {args.rules}")
        return 2

    print(f"pyATR parity: {m.rules} rules, {m.cases} test cases, "
          f"{len(m.failing)} rule(s) with failing cases, {len(m.compile_failures)} regex compile failure(s)")

    if args.write_baseline:
        if m.compile_failures:
            for item in m.compile_failures:
                print(f"::error::pyATR cannot compile {item}; compile failures cannot be baselined")
            return 1
        new = build_baseline(baseline, m)
        with open(args.baseline, "w", encoding="utf-8") as fh:
            json.dump(new, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        todo = [rid for rid, e in new["knownDivergent"].items() if e["reason"] == REASON_TODO]
        print(f"wrote {args.baseline} ({len(new['knownDivergent'])} entries)")
        for rid in todo:
            print(f"  {rid}: fill in `reason`")
        return 0

    verdict = compare(baseline.get("knownDivergent", {}), m)
    for note in verdict.notes:
        print(f"::notice::{note}")
    for err in verdict.errors:
        print(f"::error::{err}")
    if verdict.passed:
        print(f"PASS: {len(baseline.get('knownDivergent', {}))} known divergence(s), none new")
        return 0
    print(f"FAIL: {len(verdict.errors)} problem(s). A rule's test cases must pass in pyATR as well as in "
          "`atr test`; run `pyatr test <rule.yaml>` after `pip install -e \"python[dev]\"` to reproduce.")
    return 1


if __name__ == "__main__":
    sys.exit(main())

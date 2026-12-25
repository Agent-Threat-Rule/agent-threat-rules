"""Literal prefilter for compiled rule regexes.

A rule regex usually cannot match unless the text contains certain literal
words (``ignore``, ``system prompt``, ``NODE_OPTIONS``). Before running a
regex over a long field, the engine checks that those words are present, a
plain substring search that is far cheaper than a regex scan. When a required
word is absent the regex cannot match, so skipping it never changes a result;
when every requirement is present the regex runs as before.

``required_literals`` reads the parse tree of a compiled ``re`` pattern and
returns requirements in conjunctive form: a tuple of clauses, every clause
must be satisfied, and a clause is satisfied when the text contains at least
one of its strings. Strings are ASCII and lower-case, and are tested against
the text folded by ``fold_for_prefilter``, which maps every character that
``re.IGNORECASE`` treats as equal to an ASCII letter onto that letter. Any
construct the extractor does not understand contributes no requirement, so an
unknown shape falls back to running the regex.
"""

from __future__ import annotations

import re
import sys

try:  # Python 3.11+
    from re import _constants as _c  # type: ignore[attr-defined]
    from re import _parser as _p  # type: ignore[attr-defined]
except ImportError:  # pragma: no cover - Python 3.10
    import sre_constants as _c  # type: ignore[no-redef]
    import sre_parse as _p  # type: ignore[no-redef]

# A clause whose shortest string is shorter than this is dropped: a one- or
# two-character string is present in almost any long text, so checking it
# costs more than it saves. Dropping a clause is always safe.
MIN_LITERAL_LENGTH = 3

Clause = frozenset[str]
Requirements = tuple[Clause, ...]

_REPEATS = tuple(
    op
    for op in (
        _c.MAX_REPEAT,
        _c.MIN_REPEAT,
        getattr(_c, "POSSESSIVE_REPEAT", None),
    )
    if op is not None
)
_ATOMIC = getattr(_c, "ATOMIC_GROUP", None)


def build_fold_table() -> dict[int, int]:
    """Map each character that ``re.IGNORECASE`` equates with an ASCII letter
    onto that lower-case letter, by asking ``re`` itself.

    Takes about a second, so the engine uses the precomputed ``FOLD_TABLE``;
    tests/test_prefilter.py rebuilds it with this function and fails if the
    running Python's case-insensitive matching ever disagrees with it.
    """
    every_char = "".join(
        chr(cp) for cp in range(sys.maxunicode + 1) if not 0xD800 <= cp <= 0xDFFF
    )
    table: dict[int, int] = {}
    for letter in "abcdefghijklmnopqrstuvwxyz":
        for ch in re.findall(letter, every_char, re.IGNORECASE):
            if ch != letter:
                table[ord(ch)] = ord(letter)
    return table


# ASCII upper case, plus the four non-ASCII characters re.IGNORECASE equates
# with an ASCII letter: U+0130 and U+0131 (i), U+017F long s, U+212A Kelvin.
FOLD_TABLE: dict[int, int] = {
    **{ord(c): ord(c.lower()) for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
    0x0130: ord("i"),
    0x0131: ord("i"),
    0x017F: ord("s"),
    0x212A: ord("k"),
}


def fold_for_prefilter(text: str) -> str:
    """Fold *text* so an ASCII literal matched case-insensitively by ``re``
    appears in it as the lower-case literal."""
    return text.translate(FOLD_TABLE)


def _literal_char(code: int) -> str | None:
    """The folded form of a literal pattern character, or None when it is not
    ASCII (such a character ends a literal run)."""
    if code >= 128:
        return None
    return chr(code).lower()


def _best(clauses: list[Clause]) -> Clause | None:
    """The most selective clause: the one whose shortest string is longest."""
    if not clauses:
        return None
    return max(clauses, key=lambda cl: (min(len(s) for s in cl), -len(cl)))


def _sequence(items: _p.SubPattern | list) -> list[Clause]:
    clauses: list[Clause] = []
    run: list[str] = []

    def flush() -> None:
        if run:
            clauses.append(frozenset({"".join(run)}))
            run.clear()

    for op, av in items:
        if op is _c.LITERAL:
            ch = _literal_char(av)
            if ch is None:
                flush()
            else:
                run.append(ch)
            continue
        if op is _c.AT:
            # Zero-width (\b, ^, $): the literals on either side stay adjacent.
            continue
        flush()
        clauses.extend(_node(op, av))
    flush()
    return clauses


def _node(op: object, av: object) -> list[Clause]:
    if op is _c.SUBPATTERN:
        # (group, add_flags, del_flags, pattern). A case-sensitive group still
        # yields a lower-cased literal: the folded text contains it either way.
        return _sequence(av[-1])  # type: ignore[index]
    if op in _REPEATS:
        low, _high, body = av  # type: ignore[misc]
        return _sequence(body) if low >= 1 else []
    if _ATOMIC is not None and op is _ATOMIC:
        return _sequence(av)  # type: ignore[arg-type]
    if op is _c.ASSERT:
        # A positive lookaround: its text must exist somewhere in the input.
        _direction, body = av  # type: ignore[misc]
        return _sequence(body)
    if op is _c.BRANCH:
        _unused, alternatives = av  # type: ignore[misc]
        union: set[str] = set()
        for alt in alternatives:
            best = _best(_sequence(alt))
            if best is None:
                return []
            union |= best
        return [frozenset(union)]
    # Character classes, wildcards, negative lookarounds, backreferences,
    # conditionals: no literal requirement.
    return []


def required_literals(compiled: re.Pattern[str]) -> Requirements:
    """Literal requirements of a compiled ``re`` pattern; empty when none are
    known (the regex then always runs)."""
    return analyze(compiled)[0]


def _requirements_of(tree: _p.SubPattern) -> Requirements:
    clauses = _sequence(tree)
    kept = {cl for cl in clauses if min(len(s) for s in cl) >= MIN_LITERAL_LENGTH}
    # Most selective first, so a text that lacks one is rejected early.
    return tuple(sorted(kept, key=lambda cl: (-min(len(s) for s in cl), sorted(cl))))


_ZERO_WIDTH_OPS = (_c.AT, _c.ASSERT, _c.ASSERT_NOT)


def _lead_sequence(items: _p.SubPattern | list) -> frozenset[str] | None:
    """Strings one of which every match of *items* starts with, or None."""
    run: list[str] = []
    for op, av in items:
        if op is _c.LITERAL:
            ch = _literal_char(av)
            if ch is None:
                break
            run.append(ch)
            continue
        if op in _ZERO_WIDTH_OPS:
            # Zero-width: consumes nothing, so the match still starts at the
            # next consuming item. pattern.match(text, pos) evaluates these
            # against the text before pos, as search does.
            continue
        if run:
            break
        return _lead_node(op, av)
    return frozenset({"".join(run)}) if run else None


def _lead_node(op: object, av: object) -> frozenset[str] | None:
    if op is _c.SUBPATTERN:
        return _lead_sequence(av[-1])  # type: ignore[index]
    if op in _REPEATS:
        low, _high, body = av  # type: ignore[misc]
        return _lead_sequence(body) if low >= 1 else None
    if _ATOMIC is not None and op is _ATOMIC:
        return _lead_sequence(av)  # type: ignore[arg-type]
    if op is _c.BRANCH:
        _unused, alternatives = av  # type: ignore[misc]
        union: set[str] = set()
        for alt in alternatives:
            lead = _lead_sequence(alt)
            if lead is None:
                return None
            union |= lead
        return frozenset(union)
    return None


def leading_literals(compiled: re.Pattern[str]) -> frozenset[str] | None:
    """Strings (ASCII, lower-case, folded as above) one of which every match
    of *compiled* starts with, or None when that is not known.

    When it is known, the engine finds the candidate start positions with a
    substring search on the folded text and calls ``compiled.match`` only
    there, instead of letting ``search`` try every position.
    """
    return analyze(compiled)[1]


def _lead_of(tree: _p.SubPattern) -> frozenset[str] | None:
    lead = _lead_sequence(tree)
    if lead is None or min(len(s) for s in lead) < MIN_LITERAL_LENGTH:
        return None
    return lead


def analyze(compiled: re.Pattern[str]) -> tuple[Requirements, frozenset[str] | None]:
    """``required_literals`` and ``leading_literals`` from one parse. A pattern
    the extractor cannot read gets neither, so the regex simply runs."""
    try:
        tree = _p.parse(compiled.pattern, compiled.flags)
        return _requirements_of(tree), _lead_of(tree)
    except Exception:  # pragma: no cover - unknown parser shape: run the regex
        return (), None

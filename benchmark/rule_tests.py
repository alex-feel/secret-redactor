"""Another tool's own rule tests as benchmark cases, read from the JSON dump of its source.

The dump is what `benchmark/dumpruletests/main.go` prints inside a checkout of the tool's source: one
JSON object with the checkout's `revision`, the number of `rules` its default configuration registers,
and `tests`, each with its `rule` id, its `kind` (`Match`, `NoMatch`, `MatchComponent` or
`NoMatchComponent`), its `input`, its expected `secrets` and its `path` attribute, or null.

`load` turns every test into a case: id `rt-<number>`, numbered from 1 in dump order, language `-`,
category the kind in lower case with hyphens, and as secrets every occurrence of every expected secret
in the input, overlapping occurrences merged, of kind `expected`. A test whose expected secrets are all
empty asserts a finding on a file path and nothing in the text, so it is left out and counted. The
rule id and the path of each case travel beside the cases. The text, the secrets and the paths stay in
memory: nothing of a line but counts, outcome letters, classes, stage names, path flags and rule ids is
written anywhere.
"""

import json
from dataclasses import dataclass
from pathlib import Path

from benchmark.generate import Case

NAME = 'rule-tests'
"""The name of the set, as `comparison.json` stores it."""

KINDS = {
    'Match': 'match',
    'NoMatch': 'no-match',
    'MatchComponent': 'match-component',
    'NoMatchComponent': 'no-match-component',
}
"""The kind of a test in the dump, and the category of its case."""


class DumpError(ValueError):
    """A dump cannot be read or is refused; the message names the test and never quotes its text."""


@dataclass(frozen=True, slots=True)
class RuleTests:
    """The rule tests of a dump, as cases.

    Attributes:
        cases: One case per test kept, in dump order.
        rules: The rule id of each case.
        paths: The path attribute of each case's test, or None when it sets none.
        expected: The non-empty expected secrets of each case's test.
        revision: The revision of the source the dump was made from.
        rule_count: The number of rules the source's default configuration registers.
        totals: The number of tests of each kind in the dump, the left-out ones included.
        left_out: The tests left out because every expected secret is empty.
    """

    cases: tuple[Case, ...]
    rules: tuple[str, ...]
    paths: tuple[str | None, ...]
    expected: tuple[tuple[str, ...], ...]
    revision: str
    rule_count: int
    totals: dict[str, int]
    left_out: int


def _occurrences(text: str, secrets: list[str]) -> list[tuple[int, int, str]] | None:
    spans: list[tuple[int, int]] = []
    for secret in secrets:
        at = text.find(secret)
        if at == -1:
            return None
        while at != -1:
            spans.append((at, at + len(secret)))
            at = text.find(secret, at + 1)
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return [(start, end, 'expected') for start, end in merged]


def _test(number: int, test: object) -> tuple[str, str, str, list[str], str | None]:
    if not isinstance(test, dict):
        raise DumpError(f'test {number} is not a JSON object')
    rule, kind, text, secrets = (test.get(name) for name in ('rule', 'kind', 'input', 'secrets'))
    path = test.get('path')
    if not (isinstance(rule, str) and isinstance(text, str)):
        raise DumpError(f'test {number} needs a rule id and an input as strings')
    if kind not in KINDS:
        raise DumpError(f'test {number} of rule {rule} has the kind {kind!r}, not one of {", ".join(KINDS)}')
    if not (isinstance(secrets, list) and all(isinstance(secret, str) for secret in secrets)):
        raise DumpError(f'test {number} of rule {rule} needs its expected secrets as a list of strings')
    if path is not None and not isinstance(path, str):
        raise DumpError(f'test {number} of rule {rule} needs its path as a string or null')
    return rule, KINDS[kind], text, [secret for secret in secrets if secret], path


def load(path: Path, revision: str | None = None) -> RuleTests:
    """Read the rule tests of a dump.

    Args:
        path: The dump file.
        revision: The revision the dump must have been made from, or None to read any.

    Returns:
        The rule tests.

    Raises:
        DumpError: When the file cannot be read, is not a dump, names another revision than the one
            given, or holds a test that is malformed or whose expected secret its input does not hold.
    """
    try:
        dump = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise DumpError(f'{path} cannot be read as JSON: {error}') from None
    if not (
        isinstance(dump, dict)
        and isinstance(dump.get('revision'), str)
        and isinstance(dump.get('rules'), int)
        and isinstance(dump.get('tests'), list)
    ):
        raise DumpError(f'{path} is not a dump of rule tests holding a revision, a rule count and the tests')
    if revision is not None and dump['revision'] != revision:
        raise DumpError(f'{path} was made from revision {dump["revision"]}, not from {revision}')
    cases: list[Case] = []
    rules: list[str] = []
    paths: list[str | None] = []
    expected: list[tuple[str, ...]] = []
    totals = dict.fromkeys(KINDS.values(), 0)
    left_out = 0
    for number, test in enumerate(dump['tests'], start=1):
        rule, kind, text, secrets, test_path = _test(number, test)
        totals[kind] += 1
        if kind.startswith('no-match') and secrets:
            raise DumpError(f'test {number} of rule {rule} is of a kind that expects no secret, yet names one')
        if not kind.startswith('no-match') and not secrets:
            left_out += 1
            continue
        spans = _occurrences(text, secrets)
        if spans is None:
            raise DumpError(f'test {number} of rule {rule} expects a secret its input does not hold')
        cases.append(Case(f'rt-{number}', '-', kind, text, spans))
        rules.append(rule)
        paths.append(test_path)
        expected.append(tuple(secrets))
    return RuleTests(
        tuple(cases), tuple(rules), tuple(paths), tuple(expected), dump['revision'], dump['rules'], totals, left_out
    )

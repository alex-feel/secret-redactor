"""Tests of `benchmark.rule_tests`: another tool's rule tests, read from the dump of its source."""

import json
from pathlib import Path
from typing import Any

import pytest

from benchmark import rule_tests

REVISION = 'f' * 40


def rule_test(rule: str, kind: str, text: str, secrets: list[str], path: str | None = None) -> dict[str, Any]:
    return {'rule': rule, 'kind': kind, 'input': text, 'secrets': secrets, 'path': path}


TESTS = [
    rule_test('sample-key', 'Match', 'id abababa end', ['aba']),
    rule_test('sample-key', 'Match', 'a file that holds a key', ['']),
    rule_test('sample-key', 'NoMatch', 'id nothing here', []),
    rule_test('config-password', 'Match', 'password: Wq3r-made-up', ['Wq3r-made-up'], 'conf/app.cfg'),
    rule_test('config-password', 'NoMatch', 'password: unset', [], 'conf/other.txt'),
    rule_test('part-of-a-key', 'MatchComponent', 'part 77xy and 77xy', ['77xy']),
    rule_test('part-of-a-key', 'NoMatchComponent', 'part none', []),
]


def dump(tmp_path: Path, tests: list[dict[str, Any]], **fields: object) -> Path:
    path = tmp_path / 'rule-tests.json'
    path.write_text(json.dumps({'revision': REVISION, 'rules': 3, 'tests': tests, **fields}), encoding='utf-8')
    return path


def test_a_dump_loads_into_cases_with_every_occurrence_of_the_expected_secrets(tmp_path: Path) -> None:
    loaded = rule_tests.load(dump(tmp_path, TESTS))

    assert [case.id for case in loaded.cases] == ['rt-1', 'rt-3', 'rt-4', 'rt-5', 'rt-6', 'rt-7']
    assert [case.category for case in loaded.cases] == [
        'match',
        'no-match',
        'match',
        'no-match',
        'match-component',
        'no-match-component',
    ]
    assert {case.language for case in loaded.cases} == {'-'}
    first, _, third, _, fifth, _ = loaded.cases
    assert first.secrets == [(3, 10, 'expected')]
    assert third.secrets == [(10, 22, 'expected')]
    assert fifth.secrets == [(5, 9, 'expected'), (14, 18, 'expected')]
    assert all(not case.secrets for case in loaded.cases if case.category.startswith('no-match'))
    assert loaded.rules == ('sample-key', 'sample-key', 'config-password', 'config-password', 'part-of-a-key', 'part-of-a-key')
    assert loaded.paths == (None, None, 'conf/app.cfg', 'conf/other.txt', None, None)
    assert loaded.expected[0] == ('aba',)
    assert (loaded.revision, loaded.rule_count, loaded.left_out) == (REVISION, 3, 1)
    assert loaded.totals == {'match': 3, 'no-match': 2, 'match-component': 1, 'no-match-component': 1}


def test_a_dump_of_another_revision_is_refused(tmp_path: Path) -> None:
    path = dump(tmp_path, TESTS)

    with pytest.raises(rule_tests.DumpError, match=REVISION):
        rule_tests.load(path, revision='e' * 40)
    assert rule_tests.load(path, revision=REVISION).revision == REVISION


@pytest.mark.parametrize(
    'tests',
    [
        [rule_test('a', 'Sometimes', 'text', [])],
        [{'rule': 'a', 'kind': 'Match', 'input': 'text'}],
        [rule_test('a', 'Match', 'hidden value', ['other words'])],
        [{**rule_test('a', 'NoMatch', 'text', []), 'path': 7}],
        [rule_test('a', 'NoMatch', 'hidden value', ['hidden'])],
        [rule_test('a', 'NoMatchComponent', 'hidden value', ['hidden'])],
    ],
)
def test_a_malformed_test_is_refused_by_number_without_quoting_its_text(tmp_path: Path, tests: list[dict[str, Any]]) -> None:
    with pytest.raises(rule_tests.DumpError, match='test 1') as raised:
        rule_tests.load(dump(tmp_path, tests))
    assert 'hidden' not in str(raised.value)


def test_a_file_that_is_not_a_dump_is_refused(tmp_path: Path) -> None:
    path = tmp_path / 'rule-tests.json'
    path.write_text('[]', encoding='utf-8')

    with pytest.raises(rule_tests.DumpError, match='revision'):
        rule_tests.load(path)

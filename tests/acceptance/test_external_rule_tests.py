"""`python -m benchmark external` scores a command on rule tests read from a dump and on the like-for-like cases.

The command is the stand-in redactor of `tests.acceptance.external_stand_in`; the rule tests it is
scored on are made up and written to a dump file under `tmp_path`.
"""

import json
import subprocess
from pathlib import Path
from typing import Any

from benchmark import variant
from benchmark.generate import generate
from benchmark.score import Prediction
from benchmark.score import score
from tests.acceptance.external_stand_in import LIBRARY
from tests.acceptance.external_stand_in import MARK
from tests.acceptance.external_stand_in import SEED
from tests.acceptance.external_stand_in import TOOL
from tests.acceptance.external_stand_in import call
from tests.acceptance.external_stand_in import spans
from tests.acceptance.external_stand_in import stand_in
from tests.acceptance.external_stand_in import stored
from tests.acceptance.external_stand_in import total


def rule_test(rule: str, kind: str, text: str, secrets: list[str], path: str | None = None) -> dict[str, Any]:
    return {'rule': rule, 'kind': kind, 'input': text, 'secrets': secrets, 'path': path}


KEY_VALUE = 'Wq3r' + '-made-up-1'
PASSWORD_VALUE = 'Zt8p' + '-made-up-2'
PATH_TESTS = [
    rule_test('config-key', 'Match', f'key: {KEY_VALUE}', [KEY_VALUE], 'app.cfg'),
    rule_test('chat-password', 'Match', f'password: {PASSWORD_VALUE}', [PASSWORD_VALUE]),
    rule_test('config-key', 'NoMatch', 'nothing to see in this line', [], 'notes.txt'),
]
RANDOM_VALUE = 'Zq8vR2m' + 'Xk4LpT9'
CLASS_TESTS = [
    rule_test('chat-password', 'NoMatch', f'password: {RANDOM_VALUE}', []),
    rule_test('sample-id', 'Match', 'the token is abc12', ['abc12']),
    rule_test('sample-id', 'NoMatch', 'nothing to see in this line', []),
]
PATH_ARG = '--path-arg=--path={path}'


def write_dump(tmp_path: Path, tests: list[dict[str, Any]], revision: str = 'c' * 40) -> str:
    path = tmp_path / 'rule-tests.json'
    path.write_text(json.dumps({'revision': revision, 'rules': 2, 'tests': tests}), encoding='utf-8')
    return str(path)


def calls(log: Path) -> list[dict[str, Any]]:
    return [json.loads(record.read_text(encoding='utf-8')) for record in sorted(log.iterdir())]


def paths_given(call: dict[str, Any]) -> list[str]:
    return [argument for argument in call['arguments'] if argument.startswith('--path=')]


def test_the_stand_in_records_each_call_in_a_file_of_its_own(tmp_path: Path) -> None:
    log = tmp_path / 'calls'
    command = stand_in(tmp_path, f'--log={log}')[1:]

    for text in ('one', 'two', 'three'):
        subprocess.run(command, input=text.encode('utf-8'), capture_output=True, check=True)

    assert len(list(log.iterdir())) == 3
    assert sorted(c['input'] for c in calls(log)) == ['one', 'three', 'two']
    assert {tuple(c['arguments']) for c in calls(log)} == {(f'--log={log}',)}


def test_a_path_bound_rule_test_gets_its_path_on_every_call_but_the_one_without_it(tmp_path: Path) -> None:
    log = tmp_path / 'calls'
    command = stand_in(tmp_path, f'--log={log}')
    dump = write_dump(tmp_path, PATH_TESTS)
    argv = ['external', *TOOL, *MARK, *LIBRARY, '--rule-tests', dump, PATH_ARG, '--record', 'stand-in@rule-tests']

    code, out, _ = call([*argv, *command], tmp_path)

    assert code == 0, out
    row = stored(tmp_path)['rows']['stand-in@rule-tests']
    assert row['letters'] == 'ff-'
    assert row['without_path'] == 'm-'
    assert row['ran']['command']['path_argument'] == '--path={path}'
    own = f'--log={log}'
    first = [c for c in calls(log) if c['input'] in (PATH_TESTS[0]['input'], 'key: [X]')]
    assert sorted(c['arguments'] for c in first) == sorted(
        [
            [own, '--mark=ZQXJ{n}JXQZ', '--path=app.cfg'],
            [own, '--path=app.cfg'],
            [own, '--path=app.cfg'],
            [own, '--mark=ZQXJ{n}JXQZ'],
        ]
    )
    third = [c for c in calls(log) if c['input'] == PATH_TESTS[2]['input']]
    assert sorted(c['arguments'] for c in third) == [
        [own, '--mark=ZQXJ{n}JXQZ'],
        [own, '--mark=ZQXJ{n}JXQZ', '--path=notes.txt'],
    ]
    others = [c for c in calls(log) if c not in first and c not in third]
    assert others
    assert not any(paths_given(c) for c in others)


def test_a_path_argument_must_hold_the_path_once_and_needs_the_rule_tests(tmp_path: Path) -> None:
    log = tmp_path / 'calls'
    command = stand_in(tmp_path, f'--log={log}')
    dump = write_dump(tmp_path, PATH_TESTS)
    plain = ['external', '--tool', 'stand-in', '--tool-version', '1', *MARK]
    for argv in (
        [*plain, '--rule-tests', dump, '--path-arg=--path=app.cfg'],
        [*plain, '--rule-tests', dump, '--path-arg=--path={path}:{path}'],
        [*plain, '--size', '12', PATH_ARG],
    ):
        code, _, err = call([*argv, *command], tmp_path)
        assert code == 2, argv
        assert err.startswith('error: '), argv
    assert not log.exists()


def test_a_failed_call_without_the_path_is_an_error_and_never_a_miss(tmp_path: Path) -> None:
    (tmp_path / 'plan.json').write_text(json.dumps({'status-without-path': [PATH_TESTS[0]['input']]}), encoding='utf-8')
    command = stand_in(tmp_path, f'--plan={tmp_path / "plan.json"}')
    dump = write_dump(tmp_path, PATH_TESTS)
    argv = ['external', *TOOL, *MARK, *LIBRARY, '--rule-tests', dump, PATH_ARG, '--record', 'stand-in@rule-tests']

    code, out, _ = call([*argv, *command], tmp_path)

    assert code == 1
    assert 'rt-1: exit status 3' in out
    assert '1 error' in out
    assert '## Totals' not in out
    assert not (tmp_path / 'comparison.json').exists()


def test_the_letters_without_the_path_are_stored_only_with_the_path_argument_and_checked(tmp_path: Path) -> None:
    command = stand_in(tmp_path)
    dump = write_dump(tmp_path, PATH_TESTS)
    base = ['external', *TOOL, *MARK, *LIBRARY, '--rule-tests', dump]

    code, out, _ = call([*base, '--record', 'without', *command], tmp_path)
    assert code == 0, out
    assert 'without_path' not in stored(tmp_path)['rows']['without']
    code, out, _ = call([*base, PATH_ARG, '--record', 'with', *command], tmp_path)
    assert code == 0, out
    assert stored(tmp_path)['rows']['with']['without_path'] == 'm-'

    code, out, _ = call([*base, PATH_ARG, '--check-record', 'with', *command], tmp_path)
    assert code == 0, out
    code, out, _ = call([*base, '--check-record', 'with', *command], tmp_path)
    assert code == 1
    assert 'with without_path' in out
    data = stored(tmp_path)
    data['rows']['with']['without_path'] = 'f-'
    (tmp_path / 'comparison.json').write_text(json.dumps(data), encoding='utf-8')
    code, out, _ = call([*base, PATH_ARG, '--check-record', 'with', *command], tmp_path)
    assert code == 1
    assert 'with without_path case rt-1: comparison.json f, measured m' in out


def test_a_union_on_the_rule_tests_unites_the_call_without_the_path_with_the_configuration(tmp_path: Path) -> None:
    dump = write_dump(tmp_path, [rule_test('config-key', 'Match', f'api_key: {RANDOM_VALUE}', [RANDOM_VALUE], 'app.cfg')])
    base = ['external', *TOOL, *MARK, *LIBRARY, '--rule-tests', dump, PATH_ARG]

    code, out, _ = call([*base, '--record', 'alone', *stand_in(tmp_path)], tmp_path)
    assert code == 0, out
    code, out, _ = call([*base, '--union-with', 'rules', '--record', 'united', *stand_in(tmp_path)], tmp_path)
    assert code == 0, out

    rows = stored(tmp_path)['rows']
    assert (rows['alone']['letters'], rows['alone']['without_path']) == ('f', 'm')
    assert (rows['united']['letters'], rows['united']['without_path']) == ('f', 'f')


def test_the_variant_is_recorded_with_its_counts_for_a_command_and_a_configuration(tmp_path: Path) -> None:
    command = stand_in(tmp_path)
    argv = ['external', *TOOL, *MARK, *LIBRARY, '--size', '40', '--variant', 'like-for-like']
    run_rules = ['run', '--config', 'rules', '--size', '40', '--variant', 'like-for-like', *LIBRARY]

    code, out, _ = call([*argv, '--record', 'stand-in@like-for-like', *command], tmp_path)
    assert code == 0, out
    code, out, _ = call([*run_rules, '--record'], tmp_path)
    assert code == 0, out

    data = stored(tmp_path)
    like = variant.like_for_like(generate(SEED, 40))
    assert data['sets']['like-for-like'] == like.counts
    row = data['rows']['stand-in@like-for-like']
    assert row['set'] == 'like-for-like'
    assert total(row, 'caught') == score(like.cases, [Prediction(spans(case.text)) for case in like.cases]).total().caught
    assert data['rows']['rules@like-for-like']['set'] == 'like-for-like'
    assert len(data['rows']['rules@like-for-like']['letters']) == 40
    code, out, _ = call([*argv, '--check-record', 'stand-in@like-for-like', *command], tmp_path)
    assert code == 0, out
    code, out, _ = call([*run_rules, '--check-record'], tmp_path)
    assert code == 0, out
    code, _, err = call(['run', '--config', 'rules', '--variant', 'like-for-like', '--write'], tmp_path)
    assert code == 2
    assert err.startswith('error: ')


def test_rule_tests_are_recorded_with_their_classes_after_the_tools_own_row(tmp_path: Path) -> None:
    dump = write_dump(tmp_path, CLASS_TESTS)
    run_rules = ['run', '--config', 'rules', '--rule-tests', dump, *LIBRARY]
    tool_row = ['external', *TOOL, *MARK, *LIBRARY, '--rule-tests', dump, '--record', 'stand-in@rule-tests']

    code, _, err = call([*run_rules, '--record'], tmp_path)
    assert code == 2
    assert 'tool' in err
    code, out, _ = call([*tool_row, *stand_in(tmp_path)], tmp_path)
    assert code == 0, out
    code, out, _ = call([*run_rules, '--record'], tmp_path)
    assert code == 0, out

    data = stored(tmp_path)
    entry = data['sets']['rule-tests']
    assert entry['commit'] == 'c' * 40
    assert entry['rules'] == 2
    assert entry['totals'] == {'match': 1, 'no-match': 2, 'match-component': 0, 'no-match-component': 0}
    assert entry['left_out'] == 0
    assert entry['lines'] == [
        {'kind': 'no-match', 'rule': 'chat-password', 'path': False},
        {'kind': 'match', 'rule': 'sample-id', 'path': False},
        {'kind': 'no-match', 'rule': 'sample-id', 'path': False},
    ]
    assert 'seed' not in data['settings']
    rules = data['rows']['rules@rule-tests']
    assert rules['letters'] == 'xm-'
    assert rules['classes'] == ['random-looking value', 'short provider value (under 16 characters)', None]
    assert rules['stages'] == [['key-values', 'keywords'], [], []]
    tool = data['rows']['stand-in@rule-tests']
    assert tool['classes'][0] == 'random-looking value'
    assert tool['stages'] == [[], [], []]
    text = (tmp_path / 'comparison.json').read_text(encoding='utf-8')
    assert not [test['input'] for test in CLASS_TESTS if test['input'] in text]
    assert RANDOM_VALUE not in text
    assert 'abc12' not in text

    code, out, _ = call([*run_rules, '--check-record'], tmp_path)
    assert code == 0, out
    data['rows']['rules@rule-tests']['classes'][0] = 'short value'
    (tmp_path / 'comparison.json').write_text(json.dumps(data), encoding='utf-8')
    code, out, _ = call([*run_rules, '--check-record'], tmp_path)
    assert code == 1
    assert 'rules@rule-tests classes case rt-1' in out


def test_a_dump_of_another_revision_than_the_tool_commit_is_refused(tmp_path: Path) -> None:
    dump = write_dump(tmp_path, CLASS_TESTS, revision='d' * 40)
    argv = ['external', *TOOL, *MARK, *LIBRARY, '--rule-tests', dump, '--record', 'stand-in@rule-tests']

    code, _, err = call([*argv, *stand_in(tmp_path)], tmp_path)

    assert code == 2
    assert 'd' * 40 in err
    assert not (tmp_path / 'comparison.json').exists()


def test_without_storing_any_dump_is_read_and_its_revision_printed(tmp_path: Path) -> None:
    dump = write_dump(tmp_path, CLASS_TESTS, revision='d' * 40)

    code, out, _ = call(['run', '--config', 'rules', '--rule-tests', dump], tmp_path)

    assert code == 0, out
    assert 'd' * 40 in out
    assert not (tmp_path / 'comparison.json').exists()


def test_the_data_file_holds_counts_letters_and_classes_but_no_text_path_or_offset(tmp_path: Path) -> None:
    dump = write_dump(tmp_path, [*PATH_TESTS, *CLASS_TESTS])
    argv = ['external', *TOOL, *MARK, *LIBRARY, '--rule-tests', dump, PATH_ARG, '--record', 'stand-in@rule-tests']
    code, out, _ = call([*argv, *stand_in(tmp_path)], tmp_path)
    assert code == 0, out
    code, out, _ = call(['run', '--config', 'rules', '--rule-tests', dump, *LIBRARY, '--record'], tmp_path)
    assert code == 0, out

    text = (tmp_path / 'comparison.json').read_text(encoding='utf-8')
    data = json.loads(text)
    for test in [*PATH_TESTS, *CLASS_TESTS]:
        assert test['input'] not in text
        assert not [secret for secret in test['secrets'] if secret in text]
    assert 'app.cfg' not in text
    assert 'notes.txt' not in text
    fields = {'set', 'ran', 'groups', 'letters', 'without_path', 'second_pass', 'classes', 'stages'}
    for row in data['rows'].values():
        assert set(row) <= fields
        assert isinstance(row['letters'], str)
        assert all(code is None or isinstance(code, str) for code in row['classes'])
        for group in row['groups']:
            assert all(isinstance(value, (int, str, dict)) for value in group.values())
    assert data['rows']['stand-in@rule-tests']['without_path'] == 'm-'

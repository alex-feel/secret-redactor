"""`python -m benchmark external` scores a command that redacts standard input, and `--record` stores its rows.

A stand-in redactor, a script written under `tmp_path` at run time, plays the command: it replaces every
private key block and every value after `password: ` with the text of its `--mark=` argument, numbered
per distinct value, or with `[X]` without that argument; given `--path=FILE` with a name ending in
`.cfg`, it also replaces every value after `key: `. The rule tests it is scored on are made up and
written to a dump file under `tmp_path`.
"""

import io
import json
import re
import shutil
import subprocess
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from benchmark import cli
from benchmark import configs
from benchmark import run
from benchmark import variant
from benchmark.generate import generate
from benchmark.score import Prediction
from benchmark.score import score
from secret_redactor import __version__

SEED = 20261208
FOUND = re.compile(r'-----BEGIN[^\n]*\n.*?-----END[^\r\n]*|(?<=password: )[^\r\n]+', re.DOTALL)

STAND_IN = f"""
import json
import re
import sys
import time

FOUND = re.compile({FOUND.pattern!r}, re.DOTALL)
WITH_KEY = re.compile({FOUND.pattern!r} + '|(?<=key: )[^\\r\\n]+', re.DOTALL)
options = dict(argument.partition('=')[::2] for argument in sys.argv[1:])
data = sys.stdin.buffer.read()
if '--log' in options:
    with open(options['--log'], 'a', encoding='utf-8') as log:
        log.write(json.dumps({{'arguments': sys.argv[1:], 'input': data.decode('utf-8', 'replace')}}) + '\\n')
plan = {{}}
if '--plan' in options:
    with open(options['--plan'], encoding='utf-8') as file:
        plan = json.load(file)
text = data.decode('utf-8')
if text in plan.get('status', []):
    sys.exit(3)
if text in plan.get('status-without-path', []) and '--path' not in options:
    sys.exit(3)
if text in plan.get('hang', []):
    time.sleep(60)
if text in plan.get('bad', []):
    sys.stdout.buffer.write(b'\\xff\\xfe')
    sys.exit(0)
if text in plan.get('stderr', []):
    sys.stderr.write('something went wrong\\n')
if text in plan.get('alter', []):
    text = text[:-1] + ('Q' if text[-1] != 'Q' else 'R')
if '--noop' in options:
    sys.stdout.buffer.write(data)
    sys.exit(0)
mark = options.get('--mark', '[Y]' if '--plain-differs' in options else '[X]')
numbers = {{}}


def replace(match):
    number = numbers.setdefault(match.group(0), len(numbers) + 1)
    return mark.replace('{{n}}', str(number))


output = (WITH_KEY if options.get('--path', '').endswith('.cfg') else FOUND).sub(replace, text)
if '--crlf-to-lf' in options:
    output = output.replace('\\r\\n', '\\n')
sys.stdout.buffer.write(output.encode('utf-8'))
"""

TOOL = [
    '--tool',
    'stand-in',
    '--tool-version',
    '1',
    '--tool-source',
    'https://example.org/stand-in',
    '--tool-tag',
    'v1',
    '--tool-commit',
    'c' * 40,
    '--tool-license',
    'MIT',
    '--tool-install',
    'stand-in==1',
    '--tool-binary-digest',
    '0' * 64,
]
MARK = ['--marker-arg=--mark=ZQXJ{n}JXQZ', '--plain-replacement', '[X]']
LIBRARY = ['--library-commit', 'a' * 40]


def stand_in(tmp_path: Path, *options: str) -> list[str]:
    script = tmp_path / 'stand_in.py'
    script.write_text(STAND_IN, encoding='utf-8')
    return ['--', sys.executable, str(script), *options]


def call(argv: Sequence[str], results: Path) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(argv, results_dir=results, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def spans(text: str) -> tuple[tuple[int, int], ...]:
    return tuple((match.start(), match.end()) for match in FOUND.finditer(text))


def stored(results: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((results / 'comparison.json').read_text(encoding='utf-8'))
    return data


def total(row: dict[str, Any], field: str) -> int:
    return sum(int(group[field]) for group in row['groups'])


def test_a_stand_in_redactor_is_scored_with_the_benchmarks_own_metrics(tmp_path: Path) -> None:
    command = stand_in(tmp_path)

    code, out, err = call(['external', '--tool', 'stand-in', '--tool-version', '1', *MARK, '--size', '40', *command], tmp_path)

    assert (code, err) == (0, '')
    cases = generate(SEED, 40)
    predictions = [Prediction(spans(case.text)) for case in cases]
    flagged: dict[tuple[str, str], dict[str, int]] = {}
    for case, prediction in zip(cases, predictions, strict=True):
        if not case.secrets and prediction.spans:
            group = flagged.setdefault((case.category, case.language), {})
            group['stand-in'] = group.get('stand-in', 0) + 1
    measurement = run.Measurement(score(cases, predictions), flagged, 0.0, tuple(predictions), (frozenset(),) * 40)
    expected = run.render_measured(run.document({'stand-in': measurement}, seed=SEED, size=40), 'measured')
    assert out.startswith('# Benchmark run')
    assert expected[expected.index('- Platform') :] in out
    assert '--record' in out
    assert 'comparison.json' in out
    assert re.search(r'^\d+ calls of the command$', out, re.MULTILINE)
    assert not (tmp_path / 'comparison.json').exists()


def test_a_failed_call_is_an_error_of_its_case_and_never_a_miss(tmp_path: Path) -> None:
    cases = generate(SEED, 40)
    plan = {'status': [cases[1].text], 'hang': [cases[2].text], 'bad': [cases[3].text], 'stderr': [cases[5].text]}
    (tmp_path / 'plan.json').write_text(json.dumps(plan), encoding='utf-8')
    command = stand_in(tmp_path, f'--plan={tmp_path / "plan.json"}')
    argv = ['external', *TOOL, *MARK, *LIBRARY, '--size', '40', '--timeout', '5', '--record', 'stand-in', *command]

    code, out, _ = call(argv, tmp_path)

    assert code == 1
    assert f'{cases[1].id}: exit status 3' in out
    assert f'{cases[2].id}: no answer within 5 s' in out
    assert f'{cases[3].id}: the output is not UTF-8' in out
    assert f'{cases[5].id}: wrote to standard error' in out
    assert '4 errors' in out
    assert '## Totals' not in out
    assert 'Caught' not in out
    assert not (tmp_path / 'comparison.json').exists()


def test_a_marker_argument_needs_both_halves_of_the_marker(tmp_path: Path) -> None:
    log = tmp_path / 'calls.log'
    command = stand_in(tmp_path, f'--log={log}')

    code, _, err = call(['external', '--tool', 's', '--tool-version', '1', '--marker-arg=--mark=ZQXJ{n}', *command], tmp_path)

    assert code == 2
    assert 'JXQZ' in err
    assert not log.exists()


def test_a_marker_output_that_disagrees_with_the_plain_output_is_an_error(tmp_path: Path) -> None:
    command = stand_in(tmp_path, '--plain-differs')

    code, out, _ = call(['external', '--tool', 's', '--tool-version', '1', *MARK, '--size', '40', *command], tmp_path)

    assert code == 1
    assert 'without the marker arguments differs' in out
    assert '## Totals' not in out


def test_a_character_changed_outside_a_replaced_span_is_an_error(tmp_path: Path) -> None:
    cases = generate(SEED, 40)
    target = next(case for case in cases if not case.secrets and not spans(case.text))
    (tmp_path / 'plan.json').write_text(json.dumps({'alter': [target.text]}), encoding='utf-8')
    command = stand_in(tmp_path, f'--plan={tmp_path / "plan.json"}')

    code, out, _ = call(['external', '--tool', 's', '--tool-version', '1', *MARK, '--size', '40', *command], tmp_path)

    assert code == 1
    assert f'{target.id}: the output cannot be read as the text' in out
    assert '1 error' in out


def test_a_case_set_holding_the_marker_text_is_refused_before_any_call(tmp_path: Path) -> None:
    log = tmp_path / 'calls.log'
    command = stand_in(tmp_path, f'--log={log}')
    record = {'id': 'one', 'language': 'en', 'category': 'chat', 'text': 'see ZQXJ7JXQZ here', 'secrets': []}
    (tmp_path / 'cases.jsonl').write_text(json.dumps(record) + '\n', encoding='utf-8')

    code, _, err = call(
        ['external', '--tool', 's', '--tool-version', '1', *MARK, '--cases', str(tmp_path / 'cases.jsonl'), *command], tmp_path
    )

    assert code == 2
    assert 'marker' in err
    assert not log.exists()


def test_the_tables_of_a_labeled_file_name_no_command_that_stores_them(tmp_path: Path) -> None:
    record = {'id': 'one', 'language': 'en', 'category': 'chat', 'text': 'nothing to see here', 'secrets': []}
    (tmp_path / 'cases.jsonl').write_text(json.dumps(record) + '\n', encoding='utf-8')
    argv = ['external', '--tool', 's', '--tool-version', '1', *MARK, '--cases', str(tmp_path / 'cases.jsonl')]

    code, out, _ = call([*argv, *stand_in(tmp_path)], tmp_path)

    assert code == 0, out
    assert 'which neither `--write` nor `--record` stores' in out
    assert 'only `--record` stores' not in out
    assert '- Cases: 1 case from a labeled file' in out


def test_a_command_that_replaces_nothing_fails_the_positive_control(tmp_path: Path) -> None:
    code, _, err = call(['external', '--tool', 's', '--tool-version', '1', *MARK, *stand_in(tmp_path, '--noop')], tmp_path)

    assert code == 2
    assert 'private-key block' in err


def test_a_command_that_turns_crlf_into_lf_fails_the_identity_control(tmp_path: Path) -> None:
    argv = ['external', '--tool', 's', '--tool-version', '1', *MARK, *stand_in(tmp_path, '--crlf-to-lf')]

    code, _, err = call(argv, tmp_path)

    assert code == 2
    assert 'byte for byte' in err


def test_a_union_unites_the_commands_spans_with_a_configurations(tmp_path: Path) -> None:
    argv = ['external', *TOOL, *MARK, *LIBRARY, '--size', '40', '--union-with', 'rules', '--record', 'stand-in+rules']

    code, out, _ = call([*argv, *stand_in(tmp_path)], tmp_path)

    assert code == 0, out
    cases = generate(SEED, 40)
    with configs.open_redactor('rules') as redactor:
        predictions = [Prediction(spans(case.text) + run.predict(redactor, case.text)[0].spans) for case in cases]
    row = stored(tmp_path)['rows']['stand-in+rules']
    assert total(row, 'caught') == score(cases, predictions).total().caught
    assert row['second_pass'] is None
    assert row['ran']['configuration'] == 'rules'
    assert row['groups']
    assert not [group for group in row['groups'] if 'second_pass_changes' in group]
    assert '| Configuration | Cases | Caught |' in out
    assert 'Second-pass changes' not in out
    header = next(line for line in out.splitlines() if line.startswith('| Configuration |'))
    totals = next(line for line in out.splitlines() if line.startswith('| stand-in+rules |'))
    assert totals.count('|') == header.count('|')


def test_a_command_alone_prints_its_second_pass_changes(tmp_path: Path) -> None:
    argv = ['external', '--tool', 's', '--tool-version', '1', *MARK, '--size', '12', *stand_in(tmp_path)]

    code, out, _ = call(argv, tmp_path)

    assert code == 0, out
    assert 'Second-pass changes' in out


@pytest.fixture(scope='module')
def recorded(tmp_path_factory: pytest.TempPathFactory) -> Path:
    base = tmp_path_factory.mktemp('recorded')
    code, out, _ = call(['external', *TOOL, *MARK, *LIBRARY, '--size', '12', '--record', 'stand-in', *stand_in(base)], base)
    assert code == 0, out
    return base


def copy(recorded: Path, tmp_path: Path) -> list[str]:
    shutil.copy(recorded / 'comparison.json', tmp_path / 'comparison.json')
    return ['--', sys.executable, str(recorded / 'stand_in.py')]


def test_a_first_record_writes_the_data_names_the_rows_still_missing_and_no_page(recorded: Path) -> None:
    data = stored(recorded)
    assert list(data) == ['settings', 'library', 'date', 'tool', 'sets', 'rows']
    assert data['settings']['seed'] == SEED
    assert data['settings']['size'] == 12
    assert data['library'] == {'version': __version__, 'commit': 'a' * 40}
    assert re.fullmatch(r'\d{4}-\d{2}-\d{2}', data['date'])
    assert data['tool']['name'] == 'stand-in'
    assert data['tool']['commit'] == 'c' * 40
    row = data['rows']['stand-in']
    assert row['set'] == 'generated'
    assert row['ran']['command']['marker_arguments'] == ['--mark=ZQXJ{n}JXQZ']
    assert len(row['letters']) == 12
    assert set(row['letters']) <= set('fcpmx-')
    assert isinstance(row['second_pass'], int)
    assert not (recorded / 'comparison.md').exists()


def test_a_first_record_prints_the_rows_still_missing(tmp_path: Path) -> None:
    argv = ['external', *TOOL, *MARK, *LIBRARY, '--size', '12', '--record', 'stand-in', *stand_in(tmp_path)]

    code, out, _ = call(argv, tmp_path)

    assert code == 0
    assert 'rules@generated' in out
    assert 'default@rule-tests' in out
    assert not (tmp_path / 'comparison.md').exists()


def test_a_recorded_row_checks_and_a_changed_count_is_listed(recorded: Path, tmp_path: Path) -> None:
    command = copy(recorded, tmp_path)
    argv = ['external', '--tool', 'stand-in', '--tool-version', '1', *MARK, *LIBRARY, '--size', '12']

    code, out, _ = call([*argv, '--check-record', 'stand-in', *command], tmp_path)
    assert code == 0, out
    assert 'matches comparison.json' in out

    data = stored(tmp_path)
    group = data['rows']['stand-in']['groups'][0]
    group['cases'] += 5
    data['date'] = '2001-01-01'
    (tmp_path / 'comparison.json').write_text(json.dumps(data), encoding='utf-8')
    code, out, _ = call([*argv, '--check-record', 'stand-in', *command], tmp_path)
    assert code == 1
    assert f'stand-in {group["category"]}/{group["language"]} cases: comparison.json {group["cases"]}' in out
    assert 'date' not in out

    data = stored(recorded)
    letters = data['rows']['stand-in']['letters']
    data['rows']['stand-in']['letters'] = ('m' if letters[0] != 'm' else 'f') + letters[1:]
    (tmp_path / 'comparison.json').write_text(json.dumps(data), encoding='utf-8')
    code, out, _ = call([*argv, '--check-record', 'stand-in', *command], tmp_path)
    assert code == 1
    assert f'stand-in case {generate(SEED, 1)[0].id}: comparison.json' in out


def test_a_recorded_row_checks_with_the_program_at_another_path(recorded: Path, tmp_path: Path) -> None:
    shutil.copy(recorded / 'comparison.json', tmp_path / 'comparison.json')
    program, script = Path(sys.executable), str(recorded / 'stand_in.py')
    elsewhere = program.parent / '..' / program.parent.name / program.name
    assert str(elsewhere) != str(program)
    argv = ['external', '--tool', 'stand-in', '--tool-version', '1', *MARK, *LIBRARY, '--size', '12']

    code, out, _ = call([*argv, '--check-record', 'stand-in', '--', str(elsewhere), script], tmp_path)

    assert code == 0, out
    assert 'matches comparison.json' in out
    assert stored(recorded)['rows']['stand-in']['ran']['command']['arguments'] == [program.name, script]


def test_a_record_with_other_settings_or_tool_fields_is_refused(recorded: Path, tmp_path: Path) -> None:
    command = copy(recorded, tmp_path)
    before = (tmp_path / 'comparison.json').read_bytes()
    other_tool = [*TOOL[:-1], '1' * 64]
    for argv in (
        ['external', *TOOL, *MARK, *LIBRARY, '--size', '13', '--record', 'stand-in'],
        ['external', *TOOL, *MARK, *LIBRARY, '--size', '12', '--seed', '7', '--record', 'stand-in'],
        ['external', *other_tool, *MARK, *LIBRARY, '--size', '12', '--record', 'stand-in'],
        ['external', *TOOL, *MARK, '--library-commit', 'b' * 40, '--size', '12', '--record', 'stand-in'],
    ):
        code, _, err = call([*argv, *command], tmp_path)
        assert code == 2, argv
        assert err.startswith('error: '), argv
    assert (tmp_path / 'comparison.json').read_bytes() == before


def test_record_and_check_record_need_their_arguments(tmp_path: Path) -> None:
    command = stand_in(tmp_path)
    plain = ['external', '--tool', 'stand-in', '--tool-version', '1', *MARK, '--size', '12']
    cases = tmp_path / 'cases.jsonl'
    record = {'id': 'a', 'language': 'en', 'category': 'chat', 'text': 'hi', 'secrets': []}
    cases.write_text(json.dumps(record), encoding='utf-8')
    for argv in (
        [*plain, *LIBRARY, '--record', 'stand-in'],
        ['external', *TOOL, *MARK, '--size', '12', '--record', 'stand-in'],
        [*plain, '--check-record', 'stand-in'],
        ['external', *TOOL, *MARK, *LIBRARY, '--cases', str(cases), '--record', 'stand-in'],
        ['run', '--config', 'rules', '--size', '12', '--record'],
        ['run', '--config', 'rules', '--size', '12', '--check-record'],
    ):
        code, _, err = call([*argv, *command] if argv[0] == 'external' else argv, tmp_path)
        assert code == 2, argv
        assert err.startswith('error: '), argv
    assert not (tmp_path / 'comparison.json').exists()


def test_another_library_commit_or_version_is_a_difference(recorded: Path, tmp_path: Path) -> None:
    command = copy(recorded, tmp_path)
    argv = ['external', '--tool', 'stand-in', '--tool-version', '1', *MARK, '--size', '12']

    code, out, _ = call([*argv, '--library-commit', 'b' * 40, '--check-record', 'stand-in', *command], tmp_path)
    assert code == 1
    assert 'library commit' in out

    data = stored(tmp_path)
    data['library']['version'] = '0.0.1'
    (tmp_path / 'comparison.json').write_text(json.dumps(data), encoding='utf-8')
    code, out, _ = call([*argv, *LIBRARY, '--check-record', 'stand-in', *command], tmp_path)
    assert code == 1
    assert 'library version' in out
    assert '0.0.1' in out
    code, _, err = call(['external', *TOOL, *MARK, *LIBRARY, '--size', '12', '--record', 'stand-in', *command], tmp_path)
    assert code == 2
    assert '0.0.1' in err


GIVEN = ['--library-version', '9.9.9']
"""A library version other than the installed one, as a run on a commit a release is about to be made from gives it."""


def test_a_given_library_version_is_stored_and_compared_in_place_of_the_installed_one(tmp_path: Path) -> None:
    assert __version__ != '9.9.9'
    command = stand_in(tmp_path)
    argv = ['external', *TOOL, *MARK, *LIBRARY, '--size', '12']

    code, out, _ = call([*argv, *GIVEN, '--record', 'stand-in', *command], tmp_path)
    assert code == 0, out
    assert stored(tmp_path)['library'] == {'version': '9.9.9', 'commit': 'a' * 40}

    code, out, _ = call([*argv, *GIVEN, '--check-record', 'stand-in', *command], tmp_path)
    assert code == 0, out
    assert 'matches comparison.json' in out

    code, out, _ = call([*argv, '--library-version', '9.9.8', '--check-record', 'stand-in', *command], tmp_path)
    assert code == 1
    assert "library version: comparison.json '9.9.9', measured '9.9.8'" in out


def test_a_given_library_version_is_refused_onto_rows_of_the_installed_one(recorded: Path, tmp_path: Path) -> None:
    command = copy(recorded, tmp_path)
    before = (tmp_path / 'comparison.json').read_bytes()
    assert stored(tmp_path)['library']['version'] == __version__

    argv = ['external', *TOOL, *MARK, *LIBRARY, *GIVEN, '--size', '12', '--record', 'stand-in', *command]
    code, _, err = call(argv, tmp_path)

    assert code == 2
    assert f"library version {__version__!r} and this run '9.9.9'" in err
    assert (tmp_path / 'comparison.json').read_bytes() == before


def test_run_stores_and_compares_a_given_library_version(tmp_path: Path) -> None:
    argv = ['run', '--config', 'rules', '--size', '12', *LIBRARY, *GIVEN]

    code, out, _ = call([*argv, '--record'], tmp_path)
    assert code == 0, out
    assert stored(tmp_path)['library'] == {'version': '9.9.9', 'commit': 'a' * 40}

    code, out, _ = call([*argv, '--check-record'], tmp_path)
    assert code == 0, out
    assert 'matches comparison.json' in out


def test_a_second_record_of_a_row_replaces_it_and_keeps_the_others(recorded: Path, tmp_path: Path) -> None:
    command = copy(recorded, tmp_path)
    data = stored(tmp_path)
    data['date'] = '2001-01-01'
    data['rows']['stand-in']['second_pass'] = 99
    data['rows']['other'] = {**data['rows']['stand-in'], 'second_pass': 7}
    (tmp_path / 'comparison.json').write_text(json.dumps(data), encoding='utf-8')

    code, out, _ = call(['external', *TOOL, *MARK, *LIBRARY, '--size', '12', '--record', 'stand-in', *command], tmp_path)

    assert code == 0, out
    again = stored(tmp_path)
    assert again['rows']['stand-in'] == stored(recorded)['rows']['stand-in']
    assert again['rows']['other']['second_pass'] == 7
    assert again['date'] != '2001-01-01'


def test_a_library_configuration_is_recorded_in_full_and_results_json_is_left_alone(tmp_path: Path) -> None:
    (tmp_path / 'results.json').write_bytes(b'not read\r\n')

    code, out, _ = call(['run', '--config', 'rules', '--size', '40', *LIBRARY, '--record'], tmp_path)

    assert code == 0, out
    assert (tmp_path / 'results.json').read_bytes() == b'not read\r\n'
    data = stored(tmp_path)
    cases = generate(SEED, 40)
    assert data['sets']['generated']['cases'] == [f'{case.category}/{case.language}' for case in cases]
    assert data['tool'] is None
    row = data['rows']['rules@generated']
    assert row['ran'] == {'configuration': 'rules'}
    with configs.open_redactor('rules') as redactor:
        measurement = run.measure(redactor, cases)
    expected = run.document({'rules': measurement}, seed=SEED, size=40)['configurations']['rules']
    assert row['groups'] == expected
    assert row['second_pass'] == measurement.score.total().second_pass_changes
    letters = Counter(row['letters'])
    totals = measurement.score.total()
    assert letters['f'] + letters['c'] == totals.caught
    assert letters['p'] == totals.partial
    assert letters['m'] == totals.missed
    assert letters['x'] == totals.flagged
    assert letters['f'] == totals.fully_masked
    assert letters['-'] == totals.negatives - totals.flagged

    code, out, _ = call(['run', '--config', 'rules', '--size', '40', *LIBRARY, '--check-record'], tmp_path)
    assert code == 0, out
    assert (tmp_path / 'results.json').read_bytes() == b'not read\r\n'


def test_the_subcommand_runs_from_the_repository_root(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[2]
    command = [sys.executable, '-m', 'benchmark', 'external', '--tool', 'stand-in', '--tool-version', '1', *MARK]
    command += ['--size', '8']
    result = subprocess.run(
        [*command, *stand_in(tmp_path)], cwd=root, capture_output=True, text=True, encoding='utf-8', check=False
    )
    assert (result.returncode, result.stderr) == (0, '')
    assert '## stand-in' in result.stdout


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
    return [json.loads(line) for line in log.read_text(encoding='utf-8').splitlines()]


def paths_given(call: dict[str, Any]) -> list[str]:
    return [argument for argument in call['arguments'] if argument.startswith('--path=')]


def test_a_path_bound_rule_test_gets_its_path_on_every_call_but_the_one_without_it(tmp_path: Path) -> None:
    log = tmp_path / 'calls.log'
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
    log = tmp_path / 'calls.log'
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

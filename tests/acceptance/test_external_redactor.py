"""`python -m benchmark external` scores a command that redacts standard input, and `--record` stores its rows.

The command is the stand-in redactor of `tests.acceptance.external_stand_in`.
"""

import json
import re
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

from benchmark import configs
from benchmark import run
from benchmark.generate import generate
from benchmark.score import Prediction
from benchmark.score import score
from secret_redactor import __version__
from tests.acceptance.external_stand_in import LIBRARY
from tests.acceptance.external_stand_in import MARK
from tests.acceptance.external_stand_in import SEED
from tests.acceptance.external_stand_in import TOOL
from tests.acceptance.external_stand_in import call
from tests.acceptance.external_stand_in import spans
from tests.acceptance.external_stand_in import stand_in
from tests.acceptance.external_stand_in import stored
from tests.acceptance.external_stand_in import total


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


def test_a_case_set_holding_the_plain_replacement_is_refused_before_any_call(tmp_path: Path) -> None:
    log = tmp_path / 'calls.log'
    command = stand_in(tmp_path, f'--log={log}')
    record = {'id': 'one', 'language': 'en', 'category': 'chat', 'text': 'see [X] here', 'secrets': []}
    (tmp_path / 'cases.jsonl').write_text(json.dumps(record) + '\n', encoding='utf-8')

    code, _, err = call(
        ['external', '--tool', 's', '--tool-version', '1', *MARK, '--cases', str(tmp_path / 'cases.jsonl'), *command], tmp_path
    )

    assert code == 2
    assert "the text of case one holds the marker text '[X]'" in err
    assert not log.exists()


def test_an_exit_status_given_with_ok_status_is_a_success(tmp_path: Path) -> None:
    command = stand_in(tmp_path, '--exit=3')
    argv = ['external', '--tool', 's', '--tool-version', '1', *MARK, '--size', '12']

    code, _, err = call([*argv, *command], tmp_path)
    assert code == 2
    assert 'the identity control failed: exit status 3' in err

    code, out, err = call([*argv, '--ok-status', '0', '--ok-status', '3', *command], tmp_path)
    assert (code, err) == (0, '')
    assert out.startswith('# Benchmark run')
    assert 'error' not in out


def test_a_timeout_or_worker_count_below_its_bound_is_refused_before_any_call(tmp_path: Path) -> None:
    log = tmp_path / 'calls.log'
    command = stand_in(tmp_path, f'--log={log}')
    argv = ['external', '--tool', 's', '--tool-version', '1', *MARK, '--size', '12']

    for given in (['--timeout', '0'], ['--timeout', '-1'], ['--workers', '0']):
        code, _, err = call([*argv, *given, *command], tmp_path)
        assert code == 2, given
        assert '--timeout must be above 0 and --workers at least 1' in err, given
    assert not log.exists()


def test_a_command_that_cannot_start_fails_the_first_control(tmp_path: Path) -> None:
    argv = ['external', '--tool', 's', '--tool-version', '1', *MARK, '--size', '12', '--', str(tmp_path / 'no-such-program')]

    code, out, err = call(argv, tmp_path)

    assert code == 2
    assert 'the identity control failed: the command cannot start on the identity control' in err
    assert 'Caught' not in out
    assert not (tmp_path / 'comparison.json').exists()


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

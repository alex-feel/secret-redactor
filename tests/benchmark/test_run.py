"""Tests of the benchmark runner in `benchmark.run` and its command line."""

import io
import itertools
import json
import random
import subprocess
import sys
from collections.abc import Mapping
from collections.abc import Sequence
from pathlib import Path

import pytest

from benchmark import configs
from benchmark import run
from benchmark import synth
from benchmark.generate import LANGUAGES
from benchmark.generate import Case
from benchmark.generate import generate
from benchmark.score import Counts
from benchmark.score import Prediction
from secret_redactor import ConfigurationError
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from tests.helpers import FakeStage

SEED = 20261208
SECRET = synth.make_password(random.Random(SEED), 18, alphabet=synth.ALNUM)


def case(text: str, secrets: Sequence[tuple[int, int, str]] = (), category: str = 'chat', language: str = 'en') -> Case:
    return Case(f'{category}-{language}', language, category, text, list(secrets))


def call(argv: Sequence[str], results: Path) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = run.main(argv, results_dir=results, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def test_a_prediction_holds_the_findings_and_whether_a_second_pass_changed_the_text() -> None:
    text = f'one {SECRET} two'
    redactor = Redactor([FakeStage('fake', values={SECRET: Kind.PASSWORD})])
    prediction, stages = run.predict(redactor, text)
    assert prediction == Prediction(((4, 4 + len(SECRET)),), second_pass_changed=False)
    assert stages == frozenset({'fake'})

    grow = FakeStage('grow', find=lambda t: [Span(t.index('two'), len(t), Kind.TOKEN)] if 'two' in t else [])
    growing = Redactor([grow])
    prediction, _ = run.predict(growing, 'one two')
    assert prediction.second_pass_changed is False
    placeholder = FakeStage('placeholder', find=lambda t: [Span(0, 3, Kind.TOKEN)] if t.startswith('one') else [])
    second = FakeStage('second', find=lambda t: [Span(t.index('two'), len(t), Kind.TOKEN)] if t.startswith('[') else [])
    prediction, stages = run.predict(Redactor([placeholder, second]), 'one two')
    assert prediction == Prediction(((0, 3),), second_pass_changed=True)
    assert stages == frozenset({'placeholder'})


def test_measuring_scores_every_case_and_counts_the_stages_that_flag_negatives() -> None:
    cases = [
        case(f'key {SECRET}', [(4, 4 + len(SECRET), 'password')], category='named-password'),
        case('ordinary words', category='chat'),
        case('build 42 is green', category='chat', language='ru'),
        case('build 42 again', category='chat', language='ru'),
    ]
    stages = [FakeStage('secrets', values={SECRET: Kind.PASSWORD}), FakeStage('numbers', values={'42': Kind.SECRET})]
    measurement = run.measure(Redactor(stages), cases)
    assert measurement.score.groups['named-password', 'en'].caught == 1
    assert measurement.score.groups['chat', 'en'] == Counts(cases=1, negatives=1, other_characters=14)
    assert measurement.score.groups['chat', 'ru'].flagged == 2
    assert measurement.flagged_by_stage == {('chat', 'ru'): {'numbers': 2}}
    assert measurement.seconds >= 0


def test_the_results_document_holds_every_count_per_group_in_a_fixed_order() -> None:
    cases = generate(SEED, 60)
    with configs.open_redactor('rules') as redactor:
        measurement = run.measure(redactor, cases)
    document = run.document({'rules': measurement}, seed=SEED, size=60)
    assert document['seed'] == SEED
    assert document['size'] == 60
    assert document['caught_fraction'] == 0.8
    assert set(document) == {'seed', 'size', 'caught_fraction', 'platform', 'python', 'configurations'}
    groups = document['configurations']['rules']
    assert [(g['category'], g['language']) for g in groups] == sorted(
        ((g['category'], g['language']) for g in groups),
        key=lambda pair: (run.CATEGORY_ORDER.index(pair[0]), ('ru', 'en', 'mixed').index(pair[1])),
    )
    assert sum(g['cases'] for g in groups) == 60
    assert all(set(g) == {'category', 'language', *Counts.__dataclass_fields__, 'flagged_by_stage'} for g in groups)


def test_two_documents_list_every_differing_count() -> None:
    cases = generate(SEED, 40)
    with configs.open_redactor('rules') as redactor:
        expected = run.document({'rules': run.measure(redactor, cases)}, seed=SEED, size=40)
    actual = json.loads(json.dumps(expected))
    group = actual['configurations']['rules'][0]
    group['caught'] += 1
    group['flagged_by_stage'] = {'entropy': 3}
    actual['configurations']['rules'].pop()
    stored = {(g['category'], g['language']) for g in expected['configurations']['rules']}
    extra = next(pair for pair in itertools.product(run.CATEGORY_ORDER, LANGUAGES) if pair not in stored)
    actual['configurations']['rules'].append({**group, 'category': extra[0], 'language': extra[1]})
    differences = run.differences(expected, actual, ['rules'])
    first = expected['configurations']['rules'][0]
    last = expected['configurations']['rules'][-1]
    where = f'rules {first["category"]}/{first["language"]}'
    assert f'{where} caught: results.json {first["caught"]}, measured {first["caught"] + 1}' in differences
    assert any(line.startswith(f'{where} flagged_by_stage:') for line in differences)
    assert f'rules {last["category"]}/{last["language"]}: in results.json, not measured' in differences
    assert f'rules {extra[0]}/{extra[1]}: measured, not in results.json' in differences
    assert len(differences) == 4
    assert run.differences(expected, expected, ['rules']) == []
    assert run.differences(expected, actual, ['model']) == ['model: not in results.json']


@pytest.mark.parametrize('field', [*Counts.__dataclass_fields__, 'flagged_by_stage'])
def test_a_difference_in_any_stored_count_is_listed(field: str) -> None:
    cases = generate(SEED, 40)
    with configs.open_redactor('rules') as redactor:
        expected = run.document({'rules': run.measure(redactor, cases)}, seed=SEED, size=40)
    actual = json.loads(json.dumps(expected))
    group = actual['configurations']['rules'][0]
    group[field] = {'entropy': 99} if field == 'flagged_by_stage' else group[field] + 1

    differences = run.differences(expected, actual, ['rules'])

    assert len(differences) == 1
    assert differences[0].startswith(f'rules {group["category"]}/{group["language"]} {field}: ')


def test_merging_keeps_other_configurations_and_refuses_another_setting() -> None:
    settings = {'seed': 1, 'size': 10, 'caught_fraction': 0.8, 'platform': 'p', 'python': 'v'}
    base = {**settings, 'configurations': {'rules': [], 'model': [1]}}
    new = {**base, 'configurations': {'rules': [2]}}
    assert run.merge(base, new)['configurations'] == {'rules': [2], 'model': [1]}
    added = run.merge(base, {**base, 'configurations': {'default': [3]}})
    assert list(added['configurations']) == ['rules', 'model', 'default']
    assert run.merge(None, new) == new
    earlier = run.merge({**base, 'configurations': {'model': [1]}}, new)
    assert list(earlier['configurations']) == ['rules', 'model']
    for field in ('seed', 'size', 'caught_fraction', 'platform', 'python'):
        with pytest.raises(configs.UsageError, match=field):
            run.merge(base, {**new, field: 'other'})


def test_the_markdown_table_is_a_function_of_the_document() -> None:
    cases = generate(SEED, 80)
    with configs.open_redactor('rules') as redactor:
        document = run.document({'rules': run.measure(redactor, cases)}, seed=SEED, size=80)
    page = run.render(document)
    assert page == run.render(json.loads(json.dumps(document)))
    assert page.startswith('# Benchmark results\n')
    assert page.endswith('\n') and not page.endswith('\n\n')
    assert f'seed {SEED}, 80 cases' in page
    assert '| rules |' in page
    assert '## rules' in page
    assert 'docs/benchmark.md' in page
    measured = run.render_measured(document)
    assert measured.startswith('# Benchmark run\n')
    assert measured.partition('\n- Platform: ')[2] == page.partition('\n- Platform: ')[2] != ''


def test_every_heading_of_the_markdown_table_is_unique() -> None:
    cases = generate(SEED, 40)
    with configs.open_redactor('rules') as redactor:
        measurement = run.measure(redactor, cases)
    page = run.render(run.document({'rules': measurement, 'default': measurement}, seed=SEED, size=40))
    headings = [line for line in page.splitlines() if line.startswith('#')]
    assert len(headings) == len(set(headings)) == 10
    assert '### default by category' in headings


def test_the_committed_table_is_rendered_from_the_committed_counts() -> None:
    document = json.loads((run.RESULTS_DIR / 'results.json').read_text(encoding='utf-8'))
    assert (run.RESULTS_DIR / 'results.md').read_text(encoding='utf-8') == run.render(document)
    assert list(document['configurations']) == list(configs.CHECKED)
    assert (document['seed'], document['size']) == (SEED, 2000)
    assert (document['platform'], document['python']) == ('Linux x86_64', 'CPython 3.14')
    assert (run.RESULTS_DIR / 'results.json').read_text(encoding='utf-8') == run.dump(document)


def test_the_command_runs_a_configuration_and_prints_its_scores(tmp_path: Path) -> None:
    code, out, err = call(['run', '--config', 'rules', '--size', '40'], tmp_path)
    assert (code, err) == (0, '')
    assert '## rules' in out
    assert 'ms per case' in out
    assert list(tmp_path.iterdir()) == []


STORED_SOURCE = 'This page is rendered from `results.json`'
MEASURED_SOURCE = 'The counts below were measured by this run'


def test_the_printed_tables_name_this_run_as_their_source(tmp_path: Path) -> None:
    code, out, _ = call(['run', '--config', 'rules', '--size', '20'], tmp_path)
    assert code == 0
    assert '## rules' in out
    assert MEASURED_SOURCE in out
    assert STORED_SOURCE not in out
    assert f'- Generated cases: seed {SEED}, 20 cases' in out


def test_a_check_that_finds_a_difference_prints_the_measured_tables_as_measured(tmp_path: Path) -> None:
    assert call(['run', '--config', 'rules', '--size', '20', '--write'], tmp_path)[0] == 0
    document = json.loads((tmp_path / 'results.json').read_text(encoding='utf-8'))
    document['configurations']['rules'][0]['caught'] += 1
    (tmp_path / 'results.json').write_text(run.dump(document), encoding='utf-8')

    code, out, _ = call(['run', '--config', 'rules', '--size', '20', '--check'], tmp_path)

    assert code == 1
    assert 'The counts differ from results.json:' in out
    assert MEASURED_SOURCE in out
    assert STORED_SOURCE not in out


def test_write_keeps_the_source_of_the_stored_page_off_the_printed_one(tmp_path: Path) -> None:
    code, out, _ = call(['run', '--config', 'rules', '--size', '20', '--write'], tmp_path)
    assert code == 0
    assert STORED_SOURCE in (tmp_path / 'results.md').read_text(encoding='utf-8')
    assert MEASURED_SOURCE not in (tmp_path / 'results.md').read_text(encoding='utf-8')
    assert MEASURED_SOURCE in out
    assert STORED_SOURCE not in out


def test_the_tables_of_a_labeled_file_do_not_call_its_cases_generated(tmp_path: Path) -> None:
    good = {'id': 'a', 'language': 'en', 'category': 'mine', 'text': 'nothing to see', 'secrets': []}
    path = write_lines(tmp_path / 'cases.jsonl', [json.dumps(good)])

    code, out, _ = call(['run', '--config', 'rules', '--cases', str(path)], tmp_path)

    assert code == 0
    assert '| mine |' in out
    assert '- Cases: 1 case from a labeled file' in out
    assert 'Generated cases' not in out
    assert MEASURED_SOURCE in out


def test_the_module_runs_from_the_repository_root() -> None:
    root = Path(__file__).resolve().parents[2]
    command = [sys.executable, '-m', 'benchmark', 'run', '--config', 'rules', '--size', '20']
    result = subprocess.run(command, cwd=root, capture_output=True, text=True, encoding='utf-8', check=False)
    assert (result.returncode, result.stderr) == (0, '')
    assert '## rules' in result.stdout
    refused = subprocess.run(
        [*command, '--cases', 'none.jsonl', '--check'], cwd=root, capture_output=True, text=True, check=False
    )
    assert refused.returncode == 2
    assert 'error: --cases' in refused.stderr


def test_write_then_check_reproduces_and_a_changed_count_fails(tmp_path: Path) -> None:
    assert call(['run', '--config', 'rules', '--size', '40', '--write'], tmp_path)[0] == 0
    document = json.loads((tmp_path / 'results.json').read_text(encoding='utf-8'))
    assert (tmp_path / 'results.md').read_text(encoding='utf-8') == run.render(document)
    assert b'\r\n' not in (tmp_path / 'results.json').read_bytes()

    code, out, _ = call(['run', '--config', 'rules', '--size', '40', '--check'], tmp_path)
    assert code == 0
    assert 'The counts match results.json.' in out

    document['configurations']['rules'][0]['caught'] += 5
    (tmp_path / 'results.json').write_text(run.dump(document), encoding='utf-8')
    code, out, _ = call(['run', '--config', 'rules', '--size', '40', '--check'], tmp_path)
    assert code == 1
    assert 'The counts differ from results.json:' in out
    assert ' caught: results.json ' in out


def test_write_keeps_the_other_stored_configurations(tmp_path: Path) -> None:
    argv = ['run', '--config', 'rules', '--size', '20', '--write']
    assert call(argv, tmp_path)[0] == 0
    stored = json.loads((tmp_path / 'results.json').read_text(encoding='utf-8'))
    kept = [{**group, 'caught': group['caught'] + 7} for group in stored['configurations']['rules']]
    stored['configurations']['model'] = kept
    (tmp_path / 'results.json').write_text(run.dump(stored), encoding='utf-8')

    code, out, err = call(argv, tmp_path)

    assert (code, err) == (0, '')
    assert 'wrote results.json and results.md' in out
    merged = json.loads((tmp_path / 'results.json').read_text(encoding='utf-8'))
    assert list(merged['configurations']) == ['rules', 'model']
    assert merged['configurations']['model'] == kept
    assert merged['configurations']['rules'] == stored['configurations']['rules']
    page = (tmp_path / 'results.md').read_text(encoding='utf-8')
    assert page == run.render(merged)
    assert '## model' in page
    assert '## rules' in page


@pytest.mark.parametrize(
    ('field', 'value'),
    [('platform', 'Other machine'), ('python', 'CPython 3.99'), ('seed', 7), ('size', 21), ('caught_fraction', 0.9)],
)
def test_write_refuses_counts_measured_under_another_setting(tmp_path: Path, field: str, value: object) -> None:
    argv = ['run', '--config', 'rules', '--size', '20', '--write']
    assert call(argv, tmp_path)[0] == 0
    stored = json.loads((tmp_path / 'results.json').read_text(encoding='utf-8'))
    assert stored[field] != value
    (tmp_path / 'results.json').write_text(run.dump({**stored, field: value}), encoding='utf-8')
    files = {name: (tmp_path / name).read_bytes() for name in ('results.json', 'results.md')}

    code, out, err = call(argv, tmp_path)

    assert code == 2
    assert err.startswith(f'error: results.json holds {field} {value!r}')
    assert 'wrote results.json' not in out
    assert {name: (tmp_path / name).read_bytes() for name in files} == files


class SecretModel:
    """A transformers model stage that reports every occurrence of the test secret."""

    name = 'transformers'

    def detect(self, text: str) -> list[Span]:
        at = text.find(SECRET)
        return [] if at < 0 else [Span(at, at + len(SECRET), Kind.PASSWORD)]

    def close(self) -> None:
        pass


def secret_model(model_dir: Path, labels: Mapping[str, str]) -> SecretModel:
    assert model_dir.is_dir()
    assert labels == {'PASSWORD': 'password'}
    return SecretModel()


def test_write_stores_only_the_configurations_of_the_results_table(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(configs, 'transformers_model', secret_model)
    assert call(['run', '--config', 'rules', '--size', '20', '--write'], tmp_path)[0] == 0
    stored = {name: (tmp_path / name).read_bytes() for name in ('results.json', 'results.md')}

    argv = ['run', '--config', 'transformers', '--model-dir', str(tmp_path), '--label', 'PASSWORD=password']
    code, out, err = call([*argv, '--size', '20', '--write'], tmp_path)

    assert code == 2
    assert out == ''
    assert 'the transformers configuration' in err
    assert '--write stores only' in err
    assert {name: (tmp_path / name).read_bytes() for name in stored} == stored
    assert call([*argv, '--size', '20'], tmp_path)[0] == 0


def test_check_compares_only_the_configurations_of_the_results_table(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(configs, 'transformers_model', secret_model)
    assert call(['run', '--config', 'rules', '--size', '20', '--write'], tmp_path)[0] == 0

    argv = ['run', '--config', 'transformers', '--model-dir', str(tmp_path), '--label', 'PASSWORD=password']
    code, out, err = call([*argv, '--size', '20', '--check'], tmp_path)

    assert code == 2
    assert out == ''
    assert 'the transformers configuration' in err
    assert '--check compares only' in err
    assert call(['run', '--config', 'rules', '--size', '20', '--check'], tmp_path)[0] == 0


def test_check_with_another_seed_or_size_is_refused(tmp_path: Path) -> None:
    assert call(['run', '--config', 'rules', '--size', '40', '--write'], tmp_path)[0] == 0
    for argv in (['--size', '41'], ['--size', '40', '--seed', '7']):
        code, _, err = call(['run', '--config', 'rules', *argv, '--check'], tmp_path)
        assert code == 2
        assert 'results.json' in err


def test_check_without_a_results_file_is_refused(tmp_path: Path) -> None:
    code, _, err = call(['run', '--config', 'rules', '--size', '10', '--check'], tmp_path)
    assert code == 2
    assert 'no results.json' in err


def test_a_missing_model_directory_fails_before_any_configuration_runs(tmp_path: Path) -> None:
    code, out, err = call(['run', '--config', 'rules', '--config', 'default', '--size', '5'], tmp_path)
    assert code == 2
    assert out == ''
    assert 'the default configuration runs a model: pass --model-dir' in err


def test_a_model_directory_without_the_model_files_exits_with_a_usage_error(tmp_path: Path) -> None:
    missing = tmp_path / 'missing'
    code, out, err = call(['run', '--config', 'model', '--model-dir', str(missing), '--size', '5'], tmp_path)
    assert code == 2
    assert out == ''
    assert err.startswith('error: ')
    assert 'fetch-model' in err
    assert 'Traceback' not in err


@pytest.mark.parametrize(
    ('name', 'module', 'extra'),
    [
        ('default-onnx', 'onnxruntime', 'onnx'),
        ('transformers', 'transformers', 'transformers'),
    ],
)
def test_a_configuration_whose_extra_is_missing_exits_with_a_usage_error(
    name: str, module: str, extra: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delitem(sys.modules, f'secret_redactor.stages.{extra}', raising=False)
    monkeypatch.setitem(sys.modules, module, None)
    argv = ['run', '--config', name, '--model-dir', str(tmp_path), '--label', 'PASSWORD=password', '--size', '5']
    code, out, err = call(argv, tmp_path)
    assert code == 2
    assert out == ''
    assert f'secret-redactor[{extra}]' in err
    assert err.startswith('error: ')


def test_a_model_no_stage_can_be_built_from_exits_with_a_usage_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    message = f'the tokenizer in {tmp_path} is not a fast tokenizer'

    def slow_tokenizer_model(model_dir: Path, labels: Mapping[str, str]) -> SecretModel:
        assert model_dir == tmp_path
        assert labels == {'PASSWORD': 'password'}
        raise ConfigurationError(message)

    monkeypatch.setattr(configs, 'transformers_model', slow_tokenizer_model)
    argv = ['run', '--config', 'transformers', '--model-dir', str(tmp_path), '--label', 'PASSWORD=password', '--size', '5']
    code, out, err = call(argv, tmp_path)
    assert code == 2
    assert out == ''
    assert err == f'error: {message}\n'


def test_a_results_document_is_stored_as_indented_json_ending_in_one_line_break() -> None:
    text = run.dump({'seed': 1, 'configurations': {}})
    assert text == '{\n  "seed": 1,\n  "configurations": {}\n}\n'


@pytest.mark.parametrize(
    ('argv', 'message'),
    [
        (['run', '--config', 'model', '--size', '3'], '--model-dir'),
        (['run', '--config', 'nope'], 'unknown configuration'),
        (['run', '--config', 'rules', '--cases', 'x.jsonl', '--write'], '--cases'),
        (['run', '--config', 'rules', '--cases', 'x.jsonl', '--check'], '--cases'),
        (['run', '--config', 'transformers', '--model-dir', '.', '--label', 'X'], 'LABEL=KIND'),
    ],
)
def test_a_wrong_command_fails_with_a_message(argv: list[str], message: str, tmp_path: Path) -> None:
    code, _, err = call(argv, tmp_path)
    assert code == 2
    assert message in err


def test_write_and_check_cannot_be_combined(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        run.main(['run', '--config', 'rules', '--write', '--check'], results_dir=tmp_path)
    assert exit_info.value.code == 2
    assert 'not allowed with' in capsys.readouterr().err


def write_lines(path: Path, lines: Sequence[str]) -> Path:
    path.write_text(''.join(f'{line}\n' for line in lines), encoding='utf-8')
    return path


def test_an_external_labeled_file_is_scored(tmp_path: Path) -> None:
    text = f'the password is {SECRET} now'
    good = {'id': 'a', 'language': 'en', 'category': 'mine', 'text': text, 'secrets': [[16, 16 + len(SECRET), 'password']]}
    other = {**good, 'id': 'b', 'text': 'nothing to see', 'secrets': []}
    path = write_lines(tmp_path / 'cases.jsonl', [json.dumps(good), '', json.dumps(other)])

    assert run.load_cases(path) == [
        Case('a', 'en', 'mine', text, [(16, 16 + len(SECRET), 'password')]),
        Case('b', 'en', 'mine', 'nothing to see', []),
    ]
    code, out, _ = call(['run', '--config', 'rules', '--cases', str(path)], tmp_path)
    assert code == 0
    assert '| mine |' in out


HIDDEN = 'hunter-Q7v-unique'


def record(**fields: object) -> str:
    return json.dumps({'id': 'a', 'language': 'en', 'category': 'c', 'text': HIDDEN, 'secrets': [], **fields})


@pytest.mark.parametrize(
    ('line', 'problem'),
    [
        (f'{{"id": "a", "text": "{HIDDEN}"', 'is not valid JSON'),
        (f'["{HIDDEN}"]', 'is not a JSON object'),
        (record(secrets=None).replace(', "secrets": null', ''), 'lacks the field secrets'),
        (record(text=5), 'text must be a string'),
        (record(id=None), 'id must be a string'),
        (record(secrets=HIDDEN), 'secrets must be a list'),
        (record(secrets=[[0, 3]]), 'secret 1 must be'),
        (record(secrets=[[0, '3', 'x']]), 'secret 1 must be'),
        (record(secrets=[[0, True, 'x']]), 'secret 1 must be'),
        (record(secrets=[[0, 99, 'x']]), 'secret 1 lies outside'),
        (record(secrets=[[-1, 3, 'x']]), 'secret 1 lies outside'),
        (record(secrets=[[4, 4, 'x']]), 'secret 1 starts at or after its end'),
        (record(secrets=[[4, 8, 'x'], [0, 3, 'x']]), 'secret 2 starts before the end of secret 1'),
        (record(secrets=[[0, 5, 'x'], [4, 8, 'x']]), 'secret 2 starts before the end of secret 1'),
    ],
)
def test_a_malformed_case_names_its_line_and_never_quotes_the_text(tmp_path: Path, line: str, problem: str) -> None:
    good = json.dumps({'id': 'g', 'language': 'en', 'category': 'c', 'text': 'fine', 'secrets': []})
    path = write_lines(tmp_path / 'cases.jsonl', [good, line])
    with pytest.raises(run.CasesError) as error:
        run.load_cases(path)
    message = str(error.value)
    assert message.startswith(f'{path}:2: ')
    assert problem in message
    assert HIDDEN not in message
    assert 'hunter' not in repr(error.value)

    code, _, err = call(['run', '--config', 'rules', '--cases', str(path)], tmp_path)
    assert code == 2
    assert problem in err
    assert HIDDEN not in err


def test_a_file_that_is_not_utf8_or_holds_no_case_is_refused(tmp_path: Path) -> None:
    path = tmp_path / 'cases.jsonl'
    path.write_bytes(b'{"text": "\xff\xfe"}\n')
    with pytest.raises(run.CasesError, match=r':1: the line is not UTF-8'):
        run.load_cases(path)
    write_lines(path, ['', '   '])
    with pytest.raises(run.CasesError, match='holds no case'):
        run.load_cases(path)
    with pytest.raises(run.CasesError, match='cannot be read'):
        run.load_cases(tmp_path / 'missing.jsonl')

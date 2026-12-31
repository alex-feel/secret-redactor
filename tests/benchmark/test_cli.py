"""Tests of the benchmark's command line in `benchmark.cli`: the `run` subcommand with `--write` and `--check`."""

import io
import json
import random
import subprocess
import sys
from collections.abc import Mapping
from collections.abc import Sequence
from pathlib import Path

import pytest

from benchmark import cli
from benchmark import configs
from benchmark import run
from benchmark import synth
from secret_redactor import ConfigurationError
from secret_redactor import Kind
from secret_redactor import Span

SEED = 20261208
SECRET = synth.make_password(random.Random(SEED), 18, alphabet=synth.ALNUM)


def call(argv: Sequence[str], results: Path) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(argv, results_dir=results, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def write_lines(path: Path, lines: Sequence[str]) -> Path:
    path.write_text(''.join(f'{line}\n' for line in lines), encoding='utf-8')
    return path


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
    assert 'which neither `--write` nor `--record` stores' in out
    assert 'only `--write` stores' not in out


def test_the_printed_tables_of_the_generated_cases_name_both_commands_that_store_them(tmp_path: Path) -> None:
    code, out, _ = call(['run', '--config', 'rules', '--size', '20'], tmp_path)

    assert code == 0
    assert 'only `--write` stores them in `results.json`, and only `--record` in `comparison.json`' in out


def test_the_printed_tables_of_the_variant_name_the_set_and_the_command_that_stores_them(tmp_path: Path) -> None:
    code, out, _ = call(['run', '--config', 'rules', '--size', '20', '--variant', 'like-for-like'], tmp_path)

    assert code == 0
    assert 'only `--record` stores them in `comparison.json`' in out
    assert '`--write`' not in out
    assert f'- Like-for-like cases: the generated cases of seed {SEED}, 20 cases, with reserved' in out
    assert 'Generated cases' not in out


def test_the_printed_tables_of_rule_tests_name_the_set_and_the_command_that_stores_them(tmp_path: Path) -> None:
    tests: list[dict[str, object]] = [{'rule': 'r', 'kind': 'NoMatch', 'input': 'nothing to see', 'secrets': [], 'path': None}]
    dump = tmp_path / 'dump.json'
    dump.write_text(json.dumps({'revision': 'c' * 40, 'rules': 1, 'tests': tests}), encoding='utf-8')

    code, out, _ = call(['run', '--config', 'rules', '--rule-tests', str(dump)], tmp_path)

    assert code == 0
    assert 'only `--record` stores them in `comparison.json`' in out
    assert '`--write`' not in out
    assert f'- Rule tests of revision {"c" * 40}: 1 case' in out
    assert 'from a labeled file' not in out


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
        cli.main(['run', '--config', 'rules', '--write', '--check'], results_dir=tmp_path)
    assert exit_info.value.code == 2
    assert 'not allowed with' in capsys.readouterr().err

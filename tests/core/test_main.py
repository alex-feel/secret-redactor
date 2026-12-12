"""Tests of the command line, `python -m secret_redactor fetch-model DIR`."""

import subprocess
import sys
from concurrent import futures
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from secret_redactor.__main__ import main
from tests.model_server import STALL_CEILING
from tests.model_server import make_files
from tests.model_server import record_timeouts
from tests.model_server import serve
from tests.model_server import use_server

PATHS = ('onnx/weights.onnx', 'tokenizer.json', 'NOTICE')


def error_line(err: str) -> str:
    """Return the error line of an argument error, the last line, after the usage that names every option.

    The usage names `--timeout` and `DIR` whatever the error says, so a test of the error reads this line alone.

    Returns:
        The last line of err.
    """
    lines = err.splitlines()
    assert len(lines) >= 2
    assert 'error:' in lines[-1]
    return lines[-1]


def test_fetch_model_writes_the_files_and_prints_one_line_per_file_to_stderr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    files = make_files(21, PATHS)
    with serve(files) as server:
        use_server(monkeypatch, server, files)

        status = main(['fetch-model', str(tmp_path)])

    captured = capsys.readouterr()
    assert status == 0
    assert captured.out == ''
    assert captured.err.splitlines() == [f'{path}: downloaded and verified' for path in PATHS]
    assert {path: (tmp_path / path).read_bytes() for path in PATHS} == files


def test_fetch_model_reports_files_already_present(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    files = make_files(22, PATHS)
    (tmp_path / 'tokenizer.json').write_bytes(files['tokenizer.json'])
    with serve(files) as server:
        use_server(monkeypatch, server, files)

        status = main(['fetch-model', str(tmp_path)])

    assert status == 0
    assert capsys.readouterr().err.splitlines() == [
        'onnx/weights.onnx: downloaded and verified',
        'tokenizer.json: already present and verified',
        'NOTICE: downloaded and verified',
    ]


def test_fetch_model_failure_exits_with_status_one_and_names_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    files = make_files(23, PATHS)
    with serve(files) as server:
        use_server(monkeypatch, server, files)
        server.files['tokenizer.json'] = b'not the pinned bytes'

        status = main(['fetch-model', str(tmp_path)])

    captured = capsys.readouterr()
    assert status == 1
    assert captured.out == ''
    lines = captured.err.splitlines()
    assert lines[0] == 'onnx/weights.onnx: downloaded and verified'
    assert lines[-1].startswith('error: tokenizer.json: ')
    assert len(lines) == 2


@pytest.mark.parametrize(('arguments', 'wait'), [((), 10.0), (('--timeout', '2.5'), 2.5), (('--timeout', '0'), None)])
def test_fetch_model_passes_the_timeout_to_every_connection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, arguments: tuple[str, ...], wait: float | None
) -> None:
    files = make_files(24, PATHS)
    with serve(files) as server:
        use_server(monkeypatch, server, files)
        seen = record_timeouts(monkeypatch)

        status = main(['fetch-model', str(tmp_path), *arguments])

    assert status == 0
    assert seen == [wait] * len(PATHS)


def test_fetch_model_fails_a_connection_silent_longer_than_the_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    files = make_files(25, PATHS)
    with serve(files) as server:
        use_server(monkeypatch, server, files)
        server.silent.add('tokenizer.json')

        status = main(['fetch-model', str(tmp_path), '--timeout', '0.2'])

    captured = capsys.readouterr()
    assert status == 1
    assert captured.err.splitlines() == [
        'onnx/weights.onnx: downloaded and verified',
        f'error: tokenizer.json: {server.url}tokenizer.json sent no data for 0.2 seconds',
    ]
    assert sorted(tmp_path.rglob('*.part')) == []


def test_fetch_model_with_a_zero_timeout_waits_through_a_stall(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = make_files(26, PATHS)
    with serve(files) as server, ThreadPoolExecutor(max_workers=1) as pool:
        use_server(monkeypatch, server, files)
        server.stalled.add('tokenizer.json')

        fetching = pool.submit(main, ['fetch-model', str(tmp_path), '--timeout', '0'])
        done, _ = futures.wait([fetching], timeout=0.6)
        server.release.set()

        assert not done
        assert fetching.result(timeout=STALL_CEILING) == 0

    assert {path: (tmp_path / path).read_bytes() for path in PATHS} == files


@pytest.mark.parametrize('value', ['-1', '-0.5', 'nan', 'inf', 'soon'])
def test_fetch_model_rejects_a_timeout_that_is_not_a_finite_number_of_seconds(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], value: str
) -> None:
    with pytest.raises(SystemExit) as raised:
        main(['fetch-model', str(tmp_path / 'model'), '--timeout', value])

    error = error_line(capsys.readouterr().err)
    assert raised.value.code == 2
    assert error == (
        'python -m secret_redactor fetch-model: error: argument --timeout: must be a number of seconds '
        f"that is finite and not negative, or 0 to wait without limit, not '{value}'"
    )
    assert 'None' not in error
    assert not (tmp_path / 'model').exists()


def test_module_runs_as_a_program_and_requires_a_command() -> None:
    completed = subprocess.run(
        [sys.executable, '-m', 'secret_redactor'],
        capture_output=True,
        text=True,
        check=False,
    )

    assert completed.returncode == 2
    assert 'required: command' in error_line(completed.stderr)
    assert completed.stdout == ''


def test_fetch_model_requires_a_directory(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as raised:
        main(['fetch-model'])

    assert raised.value.code == 2
    assert 'required: DIR' in error_line(capsys.readouterr().err)

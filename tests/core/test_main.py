"""Tests of the command line, `python -m secret_redactor fetch-model DIR`."""

import subprocess
import sys
from pathlib import Path

import pytest

from secret_redactor.__main__ import main
from tests.model_server import make_files
from tests.model_server import serve
from tests.model_server import use_server

PATHS = ('onnx/weights.onnx', 'tokenizer.json', 'NOTICE')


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


def test_module_runs_as_a_program_and_requires_a_command() -> None:
    completed = subprocess.run(
        [sys.executable, '-m', 'secret_redactor'],
        capture_output=True,
        text=True,
        check=False,
    )

    assert completed.returncode == 2
    assert 'fetch-model' in completed.stderr
    assert completed.stdout == ''


def test_fetch_model_requires_a_directory(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as raised:
        main(['fetch-model'])

    assert raised.value.code == 2
    assert 'DIR' in capsys.readouterr().err

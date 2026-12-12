"""Acceptance tests of fetching the default model's files and of the pins they are checked against."""

import time
from pathlib import Path

import newmean_pii
import pytest

import secret_redactor
from secret_redactor import _manifest
from secret_redactor.__main__ import main
from secret_redactor.errors import FetchError
from tests.model_server import STALL_CEILING
from tests.model_server import make_files
from tests.model_server import serve
from tests.model_server import use_server

PATHS = ('onnx/model.onnx', 'tokenizer.json', 'LICENSE', 'NOTICE')


def test_fetch_model_command_and_function(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    files = make_files(31, PATHS)
    by_function = tmp_path / 'by-function'
    by_command = tmp_path / 'by-command'
    with serve(files) as server:
        use_server(monkeypatch, server, files)

        assert secret_redactor.fetch_model(by_function) == by_function
        assert main(['fetch-model', str(by_command)]) == 0
        for directory in (by_function, by_command):
            assert {path: (directory / path).read_bytes() for path in PATHS} == files

        server.requests.clear()
        (by_function / 'tokenizer.json').write_bytes(b'altered')
        assert main(['fetch-model', str(by_function)]) == 0
        assert server.requests == ['tokenizer.json']
        assert (by_function / 'tokenizer.json').read_bytes() == files['tokenizer.json']

        server.files['NOTICE'] = b'corrupt'
        fresh = tmp_path / 'fresh'
        with pytest.raises(FetchError, match='NOTICE'):
            secret_redactor.fetch_model(fresh)
        assert main(['fetch-model', str(tmp_path / 'fresh-by-command')]) == 1

    assert not (fresh / 'NOTICE').exists()
    assert sorted(tmp_path.rglob('*.part')) == []
    assert 'error: NOTICE: ' in capsys.readouterr().err


def test_download_timeout_bounds_each_wait_not_the_whole_download(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    files = make_files(32, PATHS)
    files['tokenizer.json'] = bytes(range(256)) * 8
    with serve(files) as server:
        use_server(monkeypatch, server, files)
        server.stalled.add('tokenizer.json')
        stalled_url = f'{server.url}tokenizer.json'

        started = time.monotonic()
        with pytest.raises(FetchError, match=r'^tokenizer\.json: .* sent no data for 0\.2 seconds$'):
            secret_redactor.fetch_model(tmp_path / 'stalled-by-function', timeout=0.2)
        assert time.monotonic() - started < STALL_CEILING
        started = time.monotonic()
        assert main(['fetch-model', str(tmp_path / 'stalled-by-command'), '--timeout', '0.2']) == 1
        assert time.monotonic() - started < STALL_CEILING
        assert f'error: tokenizer.json: {stalled_url} sent no data for 0.2 seconds' in capsys.readouterr().err.splitlines()
        assert sorted(tmp_path.rglob('*.part')) == []
        assert not list(tmp_path.rglob('tokenizer.json'))

        server.stalled.clear()
        server.paced.add('tokenizer.json')
        server.pause = 0.1
        started = time.monotonic()
        assert secret_redactor.fetch_model(tmp_path / 'paced-by-function', timeout=0.5) == tmp_path / 'paced-by-function'
        assert main(['fetch-model', str(tmp_path / 'paced-by-command'), '--timeout', '0.5']) == 0
        elapsed = time.monotonic() - started

    assert elapsed > 2 * 0.5
    for directory in ('paced-by-function', 'paced-by-command'):
        assert {path: (tmp_path / directory / path).read_bytes() for path in PATHS} == files


def test_manifest_matches_package_pins() -> None:
    assert newmean_pii.MODEL_VERSION == _manifest.VERSION
    manifest = {file.path: (file.size, file.sha256) for file in _manifest.FILES}
    for name in ('q4e', 'tokenizer'):
        pin = newmean_pii.model_file('large', name)
        assert manifest[pin.path] == (pin.bytes, pin.sha256)


def test_manifest_carries_the_model_license_beside_the_weights() -> None:
    paths = [file.path for file in _manifest.FILES]

    assert len(paths) == len(set(paths))
    assert {'LICENSE', 'NOTICE', 'onnx/model_q4e.onnx', 'tokenizer.web.json', 'tokenizer.json', 'config.json'} == set(paths)


@pytest.mark.network
def test_pinned_files_download_from_the_hub_and_verify(tmp_path: Path) -> None:
    directory = secret_redactor.fetch_model(tmp_path / 'pii-large')

    for file in _manifest.FILES:
        assert (directory / file.path).stat().st_size == file.size

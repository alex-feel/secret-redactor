"""Tests of downloading and verifying the pinned model files, against a local server."""

import hashlib
import http.client
import socket
import urllib.error
from collections.abc import Callable
from pathlib import Path

import pytest

from secret_redactor import _fetch
from secret_redactor import _manifest
from secret_redactor._fetch import fetch_model
from secret_redactor._fetch import fetch_model_files
from secret_redactor.errors import FetchError
from tests.model_server import make_files
from tests.model_server import serve
from tests.model_server import use_server

PATHS = ('onnx/weights.onnx', 'tokenizer.json', 'NOTICE')


def leftovers(directory: Path) -> list[Path]:
    return sorted(path for path in directory.rglob('*.part'))


def written(directory: Path) -> dict[str, bytes]:
    return {path.relative_to(directory).as_posix(): path.read_bytes() for path in directory.rglob('*') if path.is_file()}


def test_download_location_is_the_pinned_commit_of_the_model_repository() -> None:
    expected = f'https://huggingface.co/{_manifest.REPO}/resolve/{_manifest.REVISION}/'
    assert expected == _fetch.DOWNLOAD_URL


def test_writes_every_pinned_file_and_returns_the_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = make_files(1, PATHS)
    target = tmp_path / 'model' / 'large'
    with serve(files) as server:
        use_server(monkeypatch, server, files)

        result = fetch_model(target)

    assert result == target
    assert written(target) == files
    assert sorted(server.requests) == sorted(PATHS)
    assert leftovers(target) == []


def test_accepts_a_string_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = make_files(2, PATHS)
    with serve(files) as server:
        use_server(monkeypatch, server, files)

        result = fetch_model(str(tmp_path))

    assert result == tmp_path
    assert written(tmp_path) == files


def test_skips_a_file_that_already_verifies(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = make_files(3, PATHS)
    with serve(files) as server:
        use_server(monkeypatch, server, files)
        fetch_model(tmp_path)
        server.requests.clear()

        fetch_model(tmp_path)

    assert server.requests == []
    assert written(tmp_path) == files


STALE_CONTENTS: dict[str, Callable[[bytes], bytes]] = {
    'empty': lambda body: body[:0],
    'shorter': lambda body: body[:-1],
    'same size, other bytes': lambda body: bytes(byte ^ 1 for byte in body),
}


@pytest.mark.parametrize('stale', STALE_CONTENTS)
def test_replaces_a_file_that_does_not_verify(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stale: str) -> None:
    files = make_files(4, PATHS)
    damaged = 'tokenizer.json'
    (tmp_path / damaged).write_bytes(STALE_CONTENTS[stale](files[damaged]))
    with serve(files) as server:
        use_server(monkeypatch, server, files)

        fetch_model(tmp_path)

    assert damaged in server.requests
    assert written(tmp_path) == files


def test_reports_each_file_and_whether_it_was_downloaded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = make_files(5, PATHS)
    (tmp_path / 'NOTICE').write_bytes(files['NOTICE'])
    reports: list[tuple[str, bool]] = []
    with serve(files) as server:
        use_server(monkeypatch, server, files)

        fetch_model_files(tmp_path, lambda path, downloaded: reports.append((path, downloaded)))

    assert reports == [('onnx/weights.onnx', True), ('tokenizer.json', True), ('NOTICE', False)]


def test_a_corrupt_download_raises_and_leaves_nothing_under_the_final_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = make_files(6, PATHS)
    with serve(files) as server:
        use_server(monkeypatch, server, files)
        server.files['tokenizer.json'] = bytes(byte ^ 1 for byte in files['tokenizer.json'])

        with pytest.raises(FetchError, match=r'tokenizer\.json') as raised:
            fetch_model(tmp_path)

    assert 'SHA-256' in str(raised.value)
    assert not (tmp_path / 'tokenizer.json').exists()
    assert leftovers(tmp_path) == []


def test_a_download_of_the_wrong_size_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = make_files(7, PATHS)
    with serve(files) as server:
        use_server(monkeypatch, server, files)
        server.files['NOTICE'] = files['NOTICE'] + b'\n'

        with pytest.raises(FetchError, match='NOTICE'):
            fetch_model(tmp_path)

    assert not (tmp_path / 'NOTICE').exists()
    assert leftovers(tmp_path) == []


def test_a_missing_file_on_the_server_raises_from_the_http_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = make_files(8, PATHS)
    with serve(files) as server:
        use_server(monkeypatch, server, files)
        del server.files['onnx/weights.onnx']

        with pytest.raises(FetchError, match=r'onnx/weights\.onnx') as raised:
            fetch_model(tmp_path)

    assert '404' in str(raised.value)
    cause = raised.value.__cause__
    assert isinstance(cause, urllib.error.HTTPError)
    assert cause.fp is not None
    assert cause.fp.closed
    assert not (tmp_path / 'onnx' / 'weights.onnx').exists()
    assert leftovers(tmp_path) == []


def test_a_broken_connection_mid_download_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = make_files(9, PATHS)
    with serve(files) as server:
        use_server(monkeypatch, server, files)
        server.truncated.add('tokenizer.json')

        with pytest.raises(FetchError, match=r'tokenizer\.json'):
            fetch_model(tmp_path)

    assert not (tmp_path / 'tokenizer.json').exists()
    assert leftovers(tmp_path) == []


def test_a_reply_that_is_not_http_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = make_files(15, PATHS)
    with serve(files) as server:
        use_server(monkeypatch, server, files)
        server.garbled.add('tokenizer.json')

        with pytest.raises(FetchError, match=r'tokenizer\.json: cannot download') as raised:
            fetch_model(tmp_path)

    assert isinstance(raised.value.__cause__, http.client.HTTPException)
    assert not (tmp_path / 'tokenizer.json').exists()
    assert leftovers(tmp_path) == []


def test_a_stale_file_that_cannot_be_replaced_is_removed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = make_files(10, PATHS)
    (tmp_path / 'tokenizer.json').write_bytes(b'stale')
    with serve(files) as server:
        use_server(monkeypatch, server, files)
        del server.files['tokenizer.json']

        with pytest.raises(FetchError, match=r'tokenizer\.json'):
            fetch_model(tmp_path)

    assert not (tmp_path / 'tokenizer.json').exists()
    assert leftovers(tmp_path) == []


def test_an_unreachable_host_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = make_files(11, PATHS)
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        closed_port = probe.getsockname()[1]
    with serve(files) as server:
        use_server(monkeypatch, server, files)
    monkeypatch.setattr(_fetch, 'DOWNLOAD_URL', f'http://127.0.0.1:{closed_port}/files/')

    with pytest.raises(FetchError, match=r'onnx/weights\.onnx'):
        fetch_model(tmp_path)

    assert leftovers(tmp_path) == []


def test_a_directory_path_naming_a_file_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = make_files(12, PATHS)
    occupied = tmp_path / 'occupied'
    occupied.write_bytes(b'')
    with serve(files) as server:
        use_server(monkeypatch, server, files)

        with pytest.raises(FetchError):
            fetch_model(occupied)

    assert server.requests == []


def test_files_before_a_failure_stay_verified(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = make_files(13, PATHS)
    with serve(files) as server:
        use_server(monkeypatch, server, files)
        del server.files['NOTICE']

        with pytest.raises(FetchError, match='NOTICE'):
            fetch_model(tmp_path)

    assert written(tmp_path) == {path: files[path] for path in ('onnx/weights.onnx', 'tokenizer.json')}


def test_fetch_model_prints_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    files = make_files(14, PATHS)
    with serve(files) as server:
        use_server(monkeypatch, server, files)
        fetch_model(tmp_path)
        fetch_model(tmp_path)

    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ('', '')


def test_a_large_file_is_hashed_across_many_reads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    body = hashlib.sha256(b'seed').digest() * (3 * 1024 * 1024 // 32 + 7)
    files = {'onnx/weights.onnx': body}
    with serve(files) as server:
        use_server(monkeypatch, server, files)

        fetch_model(tmp_path)

    assert (tmp_path / 'onnx' / 'weights.onnx').read_bytes() == body

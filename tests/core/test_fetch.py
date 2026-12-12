"""Tests of downloading and verifying the pinned model files, against a local server."""

import errno
import hashlib
import http.client
import inspect
import math
import socket
import time
import urllib.error
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import wait
from pathlib import Path

import pytest

from secret_redactor import _fetch
from secret_redactor import _manifest
from secret_redactor._fetch import fetch_model
from secret_redactor._fetch import fetch_model_files
from secret_redactor.errors import ConfigurationError
from secret_redactor.errors import FetchError
from tests.model_server import STALL_CEILING
from tests.model_server import ModelServer
from tests.model_server import make_files
from tests.model_server import record_timeouts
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

        fetch_model_files(tmp_path, lambda path, downloaded: reports.append((path, downloaded)), None)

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


SHORT_TIMEOUT = 0.2
"""A timeout far below the server's stall ceiling, so a test of a stall finishes in a fraction of a second."""

STALLS: dict[str, Callable[[ModelServer], set[str]]] = {
    'silent after the request': lambda server: server.silent,
    'stalled halfway through the body': lambda server: server.stalled,
}


def is_timeout(error: BaseException | None) -> bool:
    if isinstance(error, urllib.error.URLError):
        error = error.reason if isinstance(error.reason, BaseException) else None
    return isinstance(error, TimeoutError)


def test_the_default_timeout_is_ten_seconds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = make_files(16, PATHS)
    with serve(files) as server:
        use_server(monkeypatch, server, files)
        seen = record_timeouts(monkeypatch)

        fetch_model(tmp_path)

    assert inspect.signature(fetch_model).parameters['timeout'].default == 10.0
    assert seen == [10.0] * len(PATHS)


@pytest.mark.parametrize(('timeout', 'wait'), [(2.5, 2.5), (1, 1), (None, None), (0, None), (0.0, None)])
def test_every_connection_waits_the_timeout_and_none_or_zero_waits_without_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, timeout: float | None, wait: float | None
) -> None:
    files = make_files(17, PATHS)
    with serve(files) as server:
        use_server(monkeypatch, server, files)
        seen = record_timeouts(monkeypatch)

        fetch_model(tmp_path, timeout=timeout)

    assert seen == [wait] * len(PATHS)
    assert written(tmp_path) == files


@pytest.mark.parametrize('stall', STALLS)
def test_a_connection_that_stalls_longer_than_the_timeout_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stall: str
) -> None:
    files = make_files(18, PATHS)
    with serve(files) as server:
        use_server(monkeypatch, server, files)
        STALLS[stall](server).add('tokenizer.json')
        started = time.monotonic()

        with pytest.raises(FetchError, match=r'tokenizer\.json') as raised:
            fetch_model(tmp_path, timeout=SHORT_TIMEOUT)

        elapsed = time.monotonic() - started

    assert is_timeout(raised.value.__cause__)
    assert f'no data for {SHORT_TIMEOUT} seconds' in str(raised.value)
    assert elapsed < STALL_CEILING
    assert not (tmp_path / 'tokenizer.json').exists()
    assert leftovers(tmp_path) == []
    assert written(tmp_path) == {'onnx/weights.onnx': files['onnx/weights.onnx']}


def test_a_connection_that_cannot_connect_within_the_timeout_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = make_files(21, PATHS)
    waits: list[float | None] = []

    def connect_timing_out(address: tuple[str, int], timeout: float | None, *args: object) -> socket.socket:
        del address, args
        waits.append(timeout)
        raise TimeoutError('timed out')

    with serve(files) as server:
        use_server(monkeypatch, server, files)
        monkeypatch.setattr(socket, 'create_connection', connect_timing_out)

        with pytest.raises(FetchError, match=r'^onnx/weights\.onnx: .* sent no data for 0\.2 seconds$') as raised:
            fetch_model(tmp_path, timeout=SHORT_TIMEOUT)

    assert waits == [SHORT_TIMEOUT]
    assert is_timeout(raised.value.__cause__)
    assert isinstance(raised.value.__cause__, urllib.error.URLError)
    assert leftovers(tmp_path) == []


def test_a_connect_the_system_gives_up_on_before_the_timeout_claims_no_wait(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = make_files(23, PATHS)

    def connect_refused_by_the_system(address: tuple[str, int], timeout: float | None, *args: object) -> socket.socket:
        del address, timeout, args
        raise OSError(errno.ETIMEDOUT, 'the system gave up on the connection')

    with serve(files) as server:
        use_server(monkeypatch, server, files)
        monkeypatch.setattr(socket, 'create_connection', connect_refused_by_the_system)

        with pytest.raises(FetchError) as raised:
            fetch_model(tmp_path, timeout=60)

    message = str(raised.value)
    assert message.startswith(f'onnx/weights.onnx: cannot download {server.url}onnx/weights.onnx into ')
    assert 'the system gave up on the connection' in message
    assert 'seconds' not in message
    assert is_timeout(raised.value.__cause__)
    assert leftovers(tmp_path) == []


def test_without_a_timeout_a_connect_the_system_gives_up_on_raises_as_a_failed_download(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    files = make_files(22, PATHS)

    def connect_timing_out(address: tuple[str, int], timeout: float | None, *args: object) -> socket.socket:
        del address, timeout, args
        raise TimeoutError('timed out')

    with serve(files) as server:
        use_server(monkeypatch, server, files)
        monkeypatch.setattr(socket, 'create_connection', connect_timing_out)

        with pytest.raises(FetchError, match=r'^onnx/weights\.onnx: cannot download .*timed out') as raised:
            fetch_model(tmp_path, timeout=None)

    assert 'seconds' not in str(raised.value)
    assert leftovers(tmp_path) == []


def test_the_timeout_bounds_each_wait_and_never_the_whole_download(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    files = make_files(19, PATHS)
    files['tokenizer.json'] = bytes(range(256)) * 8
    timeout = 0.5
    with serve(files) as server:
        use_server(monkeypatch, server, files)
        server.paced.add('tokenizer.json')
        server.pause = timeout / 5
        started = time.monotonic()

        fetch_model(tmp_path, timeout=timeout)

        elapsed = time.monotonic() - started

    assert elapsed > timeout
    assert written(tmp_path) == files


@pytest.mark.parametrize('timeout', [None, 0])
@pytest.mark.parametrize('stall', STALLS)
def test_without_a_timeout_a_stalled_connection_waits_until_data_comes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, timeout: float | None, stall: str
) -> None:
    files = make_files(20, PATHS)
    with serve(files) as server, ThreadPoolExecutor(max_workers=1) as pool:
        use_server(monkeypatch, server, files)
        STALLS[stall](server).add('tokenizer.json')

        fetching = pool.submit(fetch_model, tmp_path, timeout=timeout)
        done, _ = wait([fetching], timeout=3 * SHORT_TIMEOUT)
        server.release.set()

        assert not done
        assert fetching.result(timeout=STALL_CEILING) == tmp_path

    assert written(tmp_path) == files


@pytest.mark.parametrize('timeout', [-1, -0.5, math.nan, math.inf, -math.inf])
def test_a_timeout_that_is_not_a_finite_number_of_seconds_raises_before_anything_is_written(
    tmp_path: Path, timeout: float
) -> None:
    target = tmp_path / 'model'

    with pytest.raises(ConfigurationError, match='timeout'):
        fetch_model(target, timeout=timeout)

    assert not target.exists()


def test_a_large_file_is_hashed_across_many_reads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    body = hashlib.sha256(b'seed').digest() * (3 * 1024 * 1024 // 32 + 7)
    files = {'onnx/weights.onnx': body}
    with serve(files) as server:
        use_server(monkeypatch, server, files)

        fetch_model(tmp_path)

    assert (tmp_path / 'onnx' / 'weights.onnx').read_bytes() == body

"""A local HTTP server that stands in for the model host in the fetch tests.

The server listens on a free port of 127.0.0.1 and serves files from a mapping of paths to bytes that
a test may change between calls. It records every path requested, so a test can show that a file was
or was not downloaded. `use_server` points the fetch code at the server and swaps the manifest for one
describing the served files, so the tests never reach the network.
"""

import hashlib
import random
import threading
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from dataclasses import field
from http.server import BaseHTTPRequestHandler
from http.server import ThreadingHTTPServer

import pytest

from secret_redactor import _fetch
from secret_redactor import _manifest
from secret_redactor._manifest import ModelFile

URL_PREFIX = '/files/'


@dataclass
class ModelServer:
    """The state of a running server.

    Attributes:
        url: The base address the fetch code appends file paths to, ending with a slash.
        files: What the server returns for each path; a path missing here gets a 404.
        truncated: Paths whose response announces the full length but ends after half of the body.
        garbled: Paths answered with bytes that are not an HTTP response.
        requests: Every path requested, in order.
    """

    url: str
    files: dict[str, bytes]
    truncated: set[str] = field(default_factory=set[str])
    garbled: set[str] = field(default_factory=set[str])
    requests: list[str] = field(default_factory=list[str])


def _handler_for(server: ModelServer) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = self.path.removeprefix(URL_PREFIX)
            server.requests.append(path)
            if path in server.garbled:
                self.wfile.write(b'not an http response\r\n\r\n')
                self.close_connection = True
                return
            body = server.files.get(path)
            if body is None:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header('Content-Type', 'application/octet-stream')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            if path in server.truncated:
                self.wfile.write(body[: len(body) // 2])
                self.close_connection = True
                return
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            del format, args

    return Handler


@contextmanager
def serve(files: dict[str, bytes]) -> Generator[ModelServer]:
    """Run a server for the length of a `with` block.

    Args:
        files: What the server returns for each path.

    Yields:
        The state of the running server.
    """
    state = ModelServer(url='', files=dict(files))
    httpd = ThreadingHTTPServer(('127.0.0.1', 0), _handler_for(state))
    port = httpd.server_address[1]
    state.url = f'http://127.0.0.1:{port}{URL_PREFIX}'
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield state
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join()


def make_files(seed: int, paths: tuple[str, ...]) -> dict[str, bytes]:
    """Build random file contents of varied sizes for the given paths.

    Args:
        seed: The seed of the generator, so a test sees the same bytes on every run.
        paths: The paths to build contents for.

    Returns:
        The contents of each path.
    """
    rng = random.Random(seed)
    return {path: rng.randbytes(rng.randrange(1, 4096)) for path in paths}


def manifest_for(files: dict[str, bytes]) -> tuple[ModelFile, ...]:
    """Describe file contents the way the manifest describes the model files.

    Args:
        files: The contents of each path.

    Returns:
        One manifest entry per path, with its size and SHA-256.
    """
    return tuple(ModelFile(path, len(body), hashlib.sha256(body).hexdigest()) for path, body in files.items())


def use_server(monkeypatch: pytest.MonkeyPatch, server: ModelServer, files: dict[str, bytes]) -> None:
    """Point the fetch code at a server and pin the manifest to the given contents.

    Proxy settings are cleared and 127.0.0.1 is exempted, so the requests stay on this machine.

    Args:
        monkeypatch: The fixture that undoes the changes after the test.
        server: The server to download from.
        files: The contents the manifest pins.
    """
    for variable in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy'):
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setenv('NO_PROXY', '127.0.0.1')
    monkeypatch.setenv('no_proxy', '127.0.0.1')
    monkeypatch.setattr(_fetch, 'DOWNLOAD_URL', server.url)
    monkeypatch.setattr(_manifest, 'FILES', manifest_for(files))

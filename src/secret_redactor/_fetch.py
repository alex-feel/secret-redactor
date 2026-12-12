"""Download the pinned files of the default model and verify each one.

This is the only code in the library that opens a network connection. Each file is streamed to a
`.part` file beside its final name while it is hashed, checked against the size and SHA-256 that
`_manifest` pins, and only then moved into place, so no unverified file ever sits under a final name.
Downloads go through the standard library's `urllib`, which honors the `HTTP_PROXY` and `HTTPS_PROXY`
environment variables.
"""

import hashlib
import http.client
import math
import os
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

from secret_redactor import _manifest
from secret_redactor._manifest import ModelFile
from secret_redactor.errors import ConfigurationError
from secret_redactor.errors import FetchError

DOWNLOAD_URL = f'https://huggingface.co/{_manifest.REPO}/resolve/{_manifest.REVISION}/'
"""Where the model files are downloaded from: the pinned commit of the model repository.

A file's address is this prefix followed by its path in the manifest.
"""

DEFAULT_TIMEOUT = 10.0
"""The seconds a download connection may go without data before the fetch fails.

Ten seconds is the default the model host's own Hugging Face Hub client uses for a file download. The
limit applies to connecting and to each read, never to the whole download, so a large file on a slow
link still completes while a connection that stopped sending fails instead of hanging.
"""

_CHUNK_SIZE = 1 << 20

type FileReport = Callable[[str, bool], None]
"""Called once per file with its path and whether it was downloaded (`False`: already present and verified)."""


def fetch_model(directory: str | os.PathLike[str], *, timeout: float | None = DEFAULT_TIMEOUT) -> Path:
    """Download the pinned files of newmean-ai/pii-large into directory, verify each, and return the directory.

    The directory and any missing parent are created. A file already present that matches its pinned
    size and SHA-256 is kept without a download; one that does not match is removed and downloaded again.
    Besides the weights and tokenizer files, the model's `LICENSE` and `NOTICE` are written, so the
    directory carries the model's license terms. The function prints nothing.

    A file that cannot be downloaded or written, whose connection goes longer than `timeout` without
    data, or whose download does not match its pin, raises `FetchError` naming the file. Files settled
    before the failure stay in place, and the failing file is left neither under its final name nor as
    a `.part` file. A `timeout` that is negative or not finite raises `ConfigurationError` before
    anything is created or downloaded.

    Args:
        directory: The directory to write the model files into.
        timeout: The seconds a connection may go without data, applied to connecting and to every read
            and never to the whole download. `None` or `0` waits without limit.

    Returns:
        The directory, ready to pass to `NewmeanStage` or `Redactor.default`.
    """
    return fetch_model_files(directory, None, timeout)


def fetch_model_files(directory: str | os.PathLike[str], report: FileReport | None, timeout: float | None) -> Path:
    """Download and verify the pinned files, telling a caller about each file once it verifies.

    A `timeout` that is negative or not finite raises `ConfigurationError` before anything is created.

    Args:
        directory: The directory to write the model files into.
        report: Called once per file after it verifies, or `None` to report nothing.
        timeout: The seconds a connection may go without data; `None` or `0` waits without limit.

    Returns:
        The directory.

    Raises:
        FetchError: A file could not be downloaded or written, its connection went longer than the
            timeout without data, or its download did not match its pin.
    """
    wait = _connection_wait(timeout)
    root = Path(directory)
    for file in _manifest.FILES:
        target = root / file.path
        url = DOWNLOAD_URL + file.path
        try:
            downloaded = not _keep_verified(target, file)
            verified = _download(url, target, file, wait) if downloaded else True
        except (OSError, http.client.HTTPException) as error:
            if wait is not None and _waited_out(error):
                raise FetchError(f'{file.path}: {url} sent no data for {wait} seconds') from error
            raise FetchError(f'{file.path}: cannot download {url} into {target}: {error}') from error
        if not verified:
            raise FetchError(f'{file.path}: the download from {url} does not match the pinned size and SHA-256')
        if report is not None:
            report(file.path, downloaded)
    return root


def _connection_wait(timeout: float | None) -> float | None:
    """Turn the timeout setting into the wait a connection is opened with.

    A socket timeout of 0 would make every operation fail at once instead of waiting, so `0` becomes
    `None`, which waits without limit.

    Returns:
        The seconds a connection may go without data, or `None` to wait without limit.

    Raises:
        ConfigurationError: The timeout is negative or not finite.
    """
    if timeout is None or timeout == 0:
        return None
    if not math.isfinite(timeout) or timeout < 0:
        raise ConfigurationError(f'timeout must be a finite number of seconds that is not negative, or None, not {timeout!r}')
    return timeout


def _waited_out(error: BaseException) -> bool:
    """Tell whether error reports that the connection's own wait ran out.

    A timeout while connecting reaches the caller wrapped in a `URLError`; one while reading arrives as is.
    Python raises the wait of a socket running out, while connecting, reading or in a TLS handshake, as
    a `TimeoutError` without an error number, on Windows, Linux and macOS alike. A `TimeoutError` that
    carries an error number (`ETIMEDOUT`, `WSAETIMEDOUT` on Windows) is the operating system giving up
    on the connection, which can happen well before the wait runs out, so it is no such timeout.

    Returns:
        Whether error is, or wraps, a `TimeoutError` without an error number.
    """
    if isinstance(error, urllib.error.URLError) and isinstance(error.reason, BaseException):
        error = error.reason
    return isinstance(error, TimeoutError) and error.errno is None


def _keep_verified(target: Path, file: ModelFile) -> bool:
    """Keep target when it already holds the pinned file, and remove it when it holds something else.

    Returns:
        Whether target holds the pinned file.
    """
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.is_file():
        return False
    if _digest_matches(target, file):
        return True
    target.unlink()
    return False


def _digest_matches(path: Path, file: ModelFile) -> bool:
    if path.stat().st_size != file.size:
        return False
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        while chunk := stream.read(_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest() == file.sha256


def _download(url: str, target: Path, file: ModelFile, wait: float | None) -> bool:
    """Download url to target through a `.part` file that never outlives the call.

    Returns:
        Whether the downloaded bytes matched the pin; only then were they moved to target.

    Raises:
        HTTPError: The server answered with an error status; the response is closed before it propagates.
    """
    part = target.with_name(f'{target.name}.part')
    try:
        digest = hashlib.sha256()
        size = 0
        with urllib.request.urlopen(url, timeout=wait) as response, part.open('wb') as stream:
            while chunk := response.read(_CHUNK_SIZE):
                digest.update(chunk)
                stream.write(chunk)
                size += len(chunk)
        if size != file.size or digest.hexdigest() != file.sha256:
            return False
        os.replace(part, target)
        return True
    except urllib.error.HTTPError as error:
        error.close()
        raise
    finally:
        part.unlink(missing_ok=True)

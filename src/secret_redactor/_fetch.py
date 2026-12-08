"""Download the pinned files of the default model and verify each one.

This is the only code in the library that opens a network connection. Each file is streamed to a
`.part` file beside its final name while it is hashed, checked against the size and SHA-256 that
`_manifest` pins, and only then moved into place, so no unverified file ever sits under a final name.
Downloads go through the standard library's `urllib`, which honors the `HTTP_PROXY` and `HTTPS_PROXY`
environment variables.
"""

import hashlib
import http.client
import os
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

from secret_redactor import _manifest
from secret_redactor._manifest import ModelFile
from secret_redactor.errors import FetchError

DOWNLOAD_URL = f'https://huggingface.co/{_manifest.REPO}/resolve/{_manifest.REVISION}/'
"""Where the model files are downloaded from: the pinned commit of the model repository.

A file's address is this prefix followed by its path in the manifest.
"""

_CHUNK_SIZE = 1 << 20

type FileReport = Callable[[str, bool], None]
"""Called once per file with its path and whether it was downloaded (`False`: already present and verified)."""


def fetch_model(directory: str | os.PathLike[str]) -> Path:
    """Download the pinned files of newmean-ai/pii-large into directory, verify each, and return the directory.

    The directory and any missing parent are created. A file already present that matches its pinned
    size and SHA-256 is kept without a download; one that does not match is removed and downloaded again.
    Besides the weights and tokenizer files, the model's `LICENSE` and `NOTICE` are written, so the
    directory carries the model's license terms. The function prints nothing.

    A file that cannot be downloaded or written, or whose download does not match its pin, raises
    `FetchError` naming the file. Files settled before the failure stay in place, and the failing file
    is left neither under its final name nor as a `.part` file.

    Args:
        directory: The directory to write the model files into.

    Returns:
        The directory, ready to pass to `NewmeanStage` or `Redactor.default`.
    """
    return fetch_model_files(directory, None)


def fetch_model_files(directory: str | os.PathLike[str], report: FileReport | None) -> Path:
    """Download and verify the pinned files, telling a caller about each file once it verifies.

    Args:
        directory: The directory to write the model files into.
        report: Called once per file after it verifies, or `None` to report nothing.

    Returns:
        The directory.

    Raises:
        FetchError: A file could not be downloaded or written, or its download did not match its pin.
    """
    root = Path(directory)
    for file in _manifest.FILES:
        target = root / file.path
        url = DOWNLOAD_URL + file.path
        try:
            downloaded = not _keep_verified(target, file)
            verified = _download(url, target, file) if downloaded else True
        except (OSError, http.client.HTTPException) as error:
            raise FetchError(f'{file.path}: cannot download {url} into {target}: {error}') from error
        if not verified:
            raise FetchError(f'{file.path}: the download from {url} does not match the pinned size and SHA-256')
        if report is not None:
            report(file.path, downloaded)
    return root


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


def _download(url: str, target: Path, file: ModelFile) -> bool:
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
        with urllib.request.urlopen(url) as response, part.open('wb') as stream:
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

"""Check an installed secret-redactor the way a fresh install with no extras meets it.

Usage: `python -I tools/check_install.py --model-dir DIR [--version VERSION]`, run with the interpreter
of an environment that holds the package with no extras, such as a virtual environment that installed the
built wheel or the release from PyPI. The check:

1. imports `secret_redactor` and `secret_redactor.stages` and fails when that imported torch or
   onnxruntime;
2. with `--version`, fails when the installed version is another one;
3. points `HTTP_PROXY` and `HTTPS_PROXY` at a closed local port, makes `socket.socket.connect` raise and
   shows that a connection attempt now fails, then runs `Redactor.default` over the model files in DIR on
   texts that name generated passwords, and fails unless each password comes back as its placeholder with
   the model stage among the stages that found it.

It prints what it checked and exits with 0, or exits with 1 and a message naming what failed, including
an error the library raised, such as model files missing from DIR or a stage that tried to connect.
"""

import argparse
import os
import random
import socket
import string
import sys
from collections.abc import Generator
from collections.abc import Sequence
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

import secret_redactor
import secret_redactor.stages
from secret_redactor import Redactor
from secret_redactor import SecretRedactorError

OPTIONAL_MODULES = ('torch', 'onnxruntime')
"""Modules that only the extras install, which a core install never imports."""

CLOSED_PROXY = 'http://127.0.0.1:9'
"""A proxy address on the discard port, where nothing answers."""

SEED = 20261210
PASSWORD_SYMBOLS = '%&*+^~'
"""Punctuation a generated password draws from: symbols that neither split a token nor end a sentence."""

PLACEHOLDER = '[redacted password 1]'
MODEL_STAGE = 'newmean'
"""The name of the default model stage, which has to be among the stages that found each password."""


class CheckFailedError(Exception):
    """A check of the installed package failed."""


class NetworkUsedError(CheckFailedError):
    """Code under the check tried to open a network connection."""


def check_imports() -> None:
    """Fail when importing the package pulled in a dependency of an extra.

    The module imports `secret_redactor` and `secret_redactor.stages` before anything else of the
    package runs, so the modules loaded at this point are those the two imports pulled in.

    Raises:
        CheckFailedError: When torch or onnxruntime was imported.
    """
    loaded = sorted(name for name in OPTIONAL_MODULES if name in sys.modules)
    if loaded:
        raise CheckFailedError(f'importing {secret_redactor.stages.__name__} imported {", ".join(loaded)}')


def check_version(expected: str) -> None:
    """Fail when the installed version is not the expected one.

    Args:
        expected: The version the environment should hold.

    Raises:
        CheckFailedError: When the installed version differs.
    """
    if secret_redactor.__version__ != expected:
        raise CheckFailedError(f'the installed version is {secret_redactor.__version__}, expected {expected}')


def refuse_connection(sock: socket.socket, address: object) -> None:
    """Stand in for `socket.socket.connect` and refuse every connection.

    Args:
        sock: The socket a connection was asked of.
        address: The address it was asked to reach.

    Raises:
        NetworkUsedError: Always.
    """
    del sock
    raise NetworkUsedError(f'a connection to {address!r} was attempted')


@contextmanager
def no_network() -> Generator[None]:
    """Point the proxy variables at a closed port and make every connection attempt raise.

    Yields:
        Once a probe connection has shown that the guard refuses connections.

    Raises:
        CheckFailedError: When the probe connection does not raise.
    """
    proxies = {'HTTP_PROXY': CLOSED_PROXY, 'HTTPS_PROXY': CLOSED_PROXY}
    with mock.patch.dict(os.environ, proxies), mock.patch.object(socket.socket, 'connect', refuse_connection):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            try:
                probe.connect(('127.0.0.1', 9))
            except NetworkUsedError:
                pass
            else:
                raise CheckFailedError('the connection guard let a connection attempt through')
        yield


def make_password(rng: random.Random, length: int = 16) -> str:
    """Draw a password that holds a lowercase letter, an uppercase letter, a digit and a symbol.

    Args:
        rng: The source of randomness.
        length: The length of the password, at least 4.

    Returns:
        The password.
    """
    classes = (string.ascii_lowercase, string.ascii_uppercase, string.digits, PASSWORD_SYMBOLS)
    alphabet = ''.join(classes)
    characters: list[str] = [rng.choice(group) for group in classes]
    characters += [rng.choice(alphabet) for _ in range(length - len(classes))]
    rng.shuffle(characters)
    return ''.join(characters)


def check_redaction(model_dir: Path) -> int:
    """Run the default pipeline and fail unless it replaces each generated password and the model found it.

    Args:
        model_dir: The directory that holds the pinned model files.

    Returns:
        The number of texts checked.

    Raises:
        CheckFailedError: When a password is not replaced by its placeholder, or the model stage is not
            among the stages that found it.
    """
    rng = random.Random(SEED)
    passwords = [make_password(rng) for _ in range(3)]
    with Redactor.default(model_dir) as redactor:
        for password in passwords:
            text = f'the staging password is {password} rotate it'
            redaction = redactor.redact_with_findings(text)
            if redaction.text != text.replace(password, PLACEHOLDER):
                raise CheckFailedError(f'a generated password was not replaced by {PLACEHOLDER}: {redaction.text!r}')
            stages = sorted({stage for finding in redaction.findings for stage in finding.stages})
            if MODEL_STAGE not in stages:
                raise CheckFailedError(f'the model stage found no password; the finding came from {stages}')
    return len(passwords)


def describe(error: BaseException) -> str:
    """Join the message of an error with those of the errors it was raised from.

    A stage that fails reaches the check as a `StageError` naming the type of what the stage raised, so
    the message of that cause, such as the connection a stage attempted, is added after it.

    Args:
        error: The error that ended the check.

    Returns:
        The messages, outermost first, joined by colons.
    """
    messages = [str(error)]
    cause = error.__cause__
    while cause is not None:
        messages.append(str(cause))
        cause = cause.__cause__
    return ': '.join(messages)


def parse(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Check an installed secret-redactor with no extras.')
    parser.add_argument('--model-dir', type=Path, required=True, help='the directory that holds the model files')
    parser.add_argument('--version', help='the version the environment should hold')
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the checks in order and stop at the first that fails.

    Args:
        argv: The command-line arguments, or None for those of the process.

    Returns:
        0 when every check passed, 1 when one failed.
    """
    arguments = parse(argv)
    try:
        check_imports()
        if arguments.version is not None:
            check_version(arguments.version)
        with no_network():
            count = check_redaction(arguments.model_dir)
    except (CheckFailedError, SecretRedactorError) as error:
        print(f'check failed: {describe(error)}', file=sys.stderr)
        return 1
    print(f'secret-redactor {secret_redactor.__version__} imports without {" or ".join(OPTIONAL_MODULES)}')
    print(f'the default pipeline replaced {count} generated passwords with no network')
    return 0


if __name__ == '__main__':
    sys.exit(main())

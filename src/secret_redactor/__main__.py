"""The command line: `python -m secret_redactor fetch-model DIR [--timeout SECONDS]`.

The command downloads the pinned files of the default model into DIR and verifies each one. It prints
one line per file to standard error and exits with status 1 when a file cannot be fetched.
"""

import argparse
import math
import sys
from collections.abc import Sequence
from pathlib import Path

from secret_redactor._fetch import DEFAULT_TIMEOUT
from secret_redactor._fetch import fetch_model_files
from secret_redactor.errors import FetchError


def _seconds(text: str) -> float:
    """Read the value of `--timeout`: a finite number of seconds that is not negative, where 0 waits without limit.

    Returns:
        The seconds.

    Raises:
        ArgumentTypeError: text is no number, or a number that is negative or not finite; argparse prints
            the message after the option's name and exits with status 2.
    """
    try:
        seconds = float(text)
    except ValueError:
        seconds = math.nan
    if not math.isfinite(seconds) or seconds < 0:
        raise argparse.ArgumentTypeError(
            f'must be a number of seconds that is finite and not negative, or 0 to wait without limit, not {text!r}'
        )
    return seconds


def _report(path: str, downloaded: bool) -> None:
    outcome = 'downloaded and verified' if downloaded else 'already present and verified'
    print(f'{path}: {outcome}', file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line.

    Args:
        argv: The arguments after the program name; `None` reads them from `sys.argv`.

    Returns:
        The exit status: 0 on success, 1 when a model file could not be fetched. Invalid arguments exit
        with status 2.
    """
    parser = argparse.ArgumentParser(prog='python -m secret_redactor', description='Tools for secret-redactor.')
    commands = parser.add_subparsers(dest='command', required=True)
    fetch = commands.add_parser(
        'fetch-model',
        help='download the pinned files of the default model and verify each one',
        description='Download the pinned files of the default model into DIR and verify each one.',
    )
    fetch.add_argument('directory', metavar='DIR', type=Path, help='the directory to write the model files into')
    fetch.add_argument(
        '--timeout',
        metavar='SECONDS',
        type=_seconds,
        default=DEFAULT_TIMEOUT,
        help=(
            'the seconds a connection may go without data before the fetch fails, applied to connecting and '
            'to every read, never to the whole download (default: %(default)s; 0 waits without limit)'
        ),
    )
    arguments = parser.parse_args(argv)
    try:
        fetch_model_files(arguments.directory, _report, arguments.timeout)
    except FetchError as error:
        print(f'error: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())

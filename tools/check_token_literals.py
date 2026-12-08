"""Fail when a file holds a string shaped like a provider token or a private key block.

Usage: `python tools/check_token_literals.py FILE...`, as the repository's `no-token-literals` pre-commit
hook runs it over the staged files. It runs the package's own `TokenShapes` and `PrivateKeys` stages over
each file and prints one line per finding, `PATH:LINE:COLUMN: KIND (STAGE)`, never the found text. It
exits with 1 when it found anything and with 0 otherwise.

It deliberately leaves out the credential rules, so a documentation example such as a connection URL
with `...` in place of its password passes. A file holding a NUL byte is binary and is skipped; bytes
that are not UTF-8 are read as replacement characters, so such a file is still checked.
"""

import sys
from bisect import bisect_right
from collections.abc import Sequence
from pathlib import Path

from secret_redactor.stages import PrivateKeys
from secret_redactor.stages import TokenShapes


def find_literals(path: Path) -> list[str]:
    """Check one file.

    Args:
        path: The file to check.

    Returns:
        One report line per distinct finding, in order of position.
    """
    data = path.read_bytes()
    if b'\x00' in data:
        return []
    text = data.decode('utf-8', errors='replace')
    line_starts = [0, *(index + 1 for index, character in enumerate(text) if character == '\n')]
    reports: dict[tuple[int, str, str], str] = {}
    for stage in (TokenShapes(), PrivateKeys()):
        for span in stage.detect(text):
            line = bisect_right(line_starts, span.start)
            column = span.start - line_starts[line - 1] + 1
            reports[(span.start, span.kind, stage.name)] = f'{path}:{line}:{column}: {span.kind} ({stage.name})'
    return [reports[key] for key in sorted(reports)]


def main(paths: Sequence[str]) -> int:
    """Check the given files and print what they hold.

    Args:
        paths: The files to check.

    Returns:
        1 when some file holds a token-shaped string or a private key block, else 0.
    """
    found = [report for name in paths for report in find_literals(Path(name))]
    for report in found:
        print(report)
    return 1 if found else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))

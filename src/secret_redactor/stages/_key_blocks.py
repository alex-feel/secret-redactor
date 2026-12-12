"""The recognizer of private key blocks that `PrivateKeys` and the shared text scan both use.

`PrivateKeys` reports the blocks, and the text scan reads a block as one line where a shell command
starts, so text after a block's last line still belongs to a command that starts before its first
line, as it does once the block is replaced by a placeholder on one line. One recognizer serves
both, so the two can never disagree about what a block is.
"""

import re
from bisect import bisect_left
from collections import defaultdict

from secret_redactor._intervals import Interval

__all__ = ['find_blocks', 'holds_begin_line']

_BEGIN = '-----BEGIN '
_MARKER = re.compile(r'-----(BEGIN|END) ([A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?)-----', re.ASCII)
_BASE64_LINE = re.compile(r'[A-Za-z0-9+/]+={0,2}|=[A-Za-z0-9+/]{4}', re.ASCII)
"""A line of a block's body: base64 text with its padding, or the checksum line of OpenPGP armor."""
_HEADER_LINE = re.compile(r'[A-Za-z][A-Za-z0-9-]*:[ \t](?:(?!-----)[^\r\n])*', re.ASCII)
"""An armor header line, such as `Version: ...` in OpenPGP armor or `Proc-Type: ...` in encrypted PEM.

A line holding five dashes in a row is no header, so a header run ends at the next armor line.
"""
_GLUED_BODY = re.compile(r'([A-Za-z0-9+/]+={0,2}|=[A-Za-z0-9+/]{4})?[ \t\r]*(\n|\Z)', re.ASCII)
"""The rest of a BEGIN line: optionally a base64 body glued straight onto it, then only spaces."""
_LINE_SPACE = ' \t\r'


class _Lines:
    """Walks the lines of a text from an offset, one at a time."""

    __slots__ = ('_next', '_text')

    def __init__(self, text: str, start: int) -> None:
        self._text = text
        self._next = start

    def take(self) -> tuple[int, int, str] | None:
        """Return the next line as its start, the end of its content without trailing space, and that content.

        Returns:
            The line, or None past the end of the text.
        """
        text = self._text
        if self._next > len(text):
            return None
        start = self._next
        newline = text.find('\n', start)
        end = len(text) if newline < 0 else newline
        self._next = end + 1
        content = text[start:end].rstrip(_LINE_SPACE)
        return start, start + len(content), content.lstrip(_LINE_SPACE)


def _unterminated_end(text: str, marker_end: int) -> int:
    """Return where a block whose END line is missing stops.

    The block runs through the base64 body lines after its BEGIN line. A body glued straight onto the
    BEGIN line counts. Armor header lines followed by one blank line may stand before the body, as in
    OpenPGP armor and encrypted PEM; the block then covers the headers even when no body follows.
    With no header line, one blank line may stand before the body, as in the OpenPGP armor GnuPG
    writes; a second blank line, or a line that is no body, ends the block at its BEGIN line.
    """
    rest = _GLUED_BODY.match(text, marker_end)
    if rest is None:
        return marker_end
    glued = rest.group(1) is not None
    stop = rest.end(1) if glued else marker_end
    if not rest.group(2):
        return stop
    lines = _Lines(text, rest.end())
    line = lines.take()
    if not glued:
        while line is not None and _HEADER_LINE.fullmatch(line[2]):
            stop = line[1]
            line = lines.take()
        if stop > marker_end and (line is None or line[2]):
            return stop
        if line is not None and not line[2]:
            line = lines.take()
    while line is not None and _BASE64_LINE.fullmatch(line[2]):
        stop = line[1]
        line = lines.take()
    return stop


def holds_begin_line(text: str) -> bool:
    """Tell whether a text may hold a private key block, so a caller skips the scan when it cannot.

    Args:
        text: The text.

    Returns:
        Whether the text holds the start of a BEGIN line.
    """
    return _BEGIN in text


def find_blocks(text: str) -> list[Interval]:
    """Find the private key blocks of a text: PEM, OpenSSH and OpenPGP armor whose label ends in `PRIVATE KEY`.

    Each BEGIN line whose label ends in `PRIVATE KEY` or `PRIVATE KEY BLOCK` pairs with the next END
    line of the same label, and the block runs from one to the other, armor lines included. A BEGIN
    line with no such END line covers through the base64 body lines that follow it, past armor header
    lines or one blank line before them (`_unterminated_end`), so a key pasted without its last line
    is still a block.

    Args:
        text: The text.

    Returns:
        One block per BEGIN line, in the order of the BEGIN lines; blocks may overlap.
    """
    if not holds_begin_line(text):
        return []
    begins: list[re.Match[str]] = []
    ends: defaultdict[str, list[int]] = defaultdict(list)
    end_offsets: defaultdict[str, list[int]] = defaultdict(list)
    for marker in _MARKER.finditer(text):
        if marker.group(1) == 'BEGIN':
            begins.append(marker)
        else:
            ends[marker.group(2)].append(marker.start())
            end_offsets[marker.group(2)].append(marker.end())
    blocks: list[Interval] = []
    for marker in begins:
        label = marker.group(2)
        starts = ends[label]
        index = bisect_left(starts, marker.end())
        stop = end_offsets[label][index] if index < len(starts) else _unterminated_end(text, marker.end())
        blocks.append((marker.start(), stop))
    return blocks

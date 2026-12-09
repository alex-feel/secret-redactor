"""The stage that finds private key blocks, armor lines included."""

import re
from bisect import bisect_left
from collections import defaultdict

from secret_redactor._intervals import Interval
from secret_redactor._intervals import union
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.stages._closed_tokens import ClosedTokens

__all__ = ['PrivateKeys']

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
_CUT_EDGE = '`"\''
"""The characters besides whitespace that end a token and that a cut leaves out of a piece's edge."""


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
        if stop > marker_end:
            if line is None or line[2]:
                return stop
            line = lines.take()
    while line is not None and _BASE64_LINE.fullmatch(line[2]):
        stop = line[1]
        line = lines.take()
    return stop


class PrivateKeys:
    """Finds private key blocks: PEM, OpenSSH and OpenPGP armor whose label ends in `PRIVATE KEY`.

    One pass collects every BEGIN and END line whose label ends in `PRIVATE KEY` or `PRIVATE KEY BLOCK`.
    Each BEGIN line pairs with the next END line of the same label, and the block from one to the other,
    armor lines included, is one finding. A BEGIN line with no such END line covers through the base64
    body lines that follow it, so a key pasted without its last line is still found. Placeholders of the
    configured form, and the tokens they border, are cut out of a block, each piece without the
    whitespace, quotes and backticks the cut leaves at its edges, and a block whose BEGIN line stands
    in a token that a placeholder borders is not reported.

    Attributes:
        name: The stage name, `private-keys`.
        placeholder: The placeholder form whose placeholders the stage never reports.
    """

    name = 'private-keys'

    def __init__(self, *, placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER) -> None:
        """Set the placeholder form.

        Args:
            placeholder: The placeholder form the redactor uses.
        """
        self.placeholder = placeholder

    def detect(self, text: str, /) -> list[Span]:
        """Find the private key blocks in a text.

        Args:
            text: The text to search.

        Returns:
            One span per block, or per piece of a block that a placeholder and the tokens it borders
            cut, sorted by start.
        """
        closed = ClosedTokens.of(text, self.placeholder)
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
            if not closed.anchors_open([marker.start()]):
                continue
            label = marker.group(2)
            starts = ends[label]
            index = bisect_left(starts, marker.end())
            stop = end_offsets[label][index] if index < len(starts) else _unterminated_end(text, marker.end())
            blocks.append((marker.start(), stop))
        pieces = [_trimmed(text, block, piece) for block in union(blocks) for piece in closed.open_parts(*block)]
        return [Span(start, end, Kind.PRIVATE_KEY) for start, end in pieces if any(c.isalnum() for c in text[start:end])]


def _trimmed(text: str, block: Interval, piece: Interval) -> Interval:
    """Return a piece of a block without the whitespace, quotes and backticks a cut leaves at its edges.

    An edge where the block itself starts or ends is kept as it is.
    """
    start, end = piece
    if start > block[0]:
        while start < end and (text[start].isspace() or text[start] in _CUT_EDGE):
            start += 1
    if end < block[1]:
        while end > start and (text[end - 1].isspace() or text[end - 1] in _CUT_EDGE):
            end -= 1
    return start, end

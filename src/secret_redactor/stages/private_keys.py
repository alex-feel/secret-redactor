"""The stage that finds private key blocks, armor lines included."""

from secret_redactor._intervals import Interval
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.stages._closed_tokens import ClosedTokens
from secret_redactor.stages._escaped_quotes import reads_escaped_quotes
from secret_redactor.stages._key_blocks import holds_begin_line
from secret_redactor.stages._text import TextView
from secret_redactor.stages._typography import plain_quotes

__all__ = ['PrivateKeys']

_CUT_EDGE = '`"\''
"""The characters besides whitespace that end a token and that a cut leaves out of a piece's edge."""


class PrivateKeys:
    """Finds private key blocks: PEM, OpenSSH and OpenPGP armor whose label ends in `PRIVATE KEY`.

    Every BEGIN line whose label ends in `PRIVATE KEY` or `PRIVATE KEY BLOCK` pairs with the next END
    line of the same label, and the block from one to the other, armor lines included, is one
    finding. A BEGIN line with no such END line covers through the base64 body lines that follow it,
    past armor header lines or one blank line before them, so a key pasted without its last line is
    still found. Placeholders of the configured form, and
    the tokens they border, are cut out of a block, each piece without the whitespace, quotes and
    backticks the cut leaves at its edges, and a block whose BEGIN line stands in a token that a
    placeholder borders is not reported. The blocks are the ones the shared text scan reads as one
    line where a shell command starts.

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

    @reads_escaped_quotes
    def detect(self, text: str, /) -> list[Span]:
        """Find the private key blocks in a text.

        The text is read with its typographic quotes as plain ones (`plain_quotes`).

        Args:
            text: The text to search.

        Returns:
            One span per block, or per piece of a block that a placeholder and the tokens it borders
            cut, sorted by start.
        """
        text = plain_quotes(text)
        if not holds_begin_line(text):
            return []
        view = TextView(text, self.placeholder)
        closed = ClosedTokens(view)
        pieces = [_trimmed(text, block, piece) for block in view.key_blocks for piece in closed.open_parts(*block)]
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

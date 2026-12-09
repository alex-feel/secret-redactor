"""The rule every built-in rule stage shares: nothing is reported in a token that a placeholder borders.

Replacing a secret inside a token leaves the rest of that token glued to the placeholder, and the
rest no longer reads as what the whole token was: the rest of a URL holds no scheme, a header name
typed straight after a replaced token stands at a boundary it did not have, and a provider token
that was glued in front of another one now ends where its shape requires. A rule that reported
anything there on redacted text would find what it did not find in the original, so such a token
is closed: no anchor in it anchors anything (`in_cut_token`), and no finding of any built-in rule
stage, a token-shape match, a key block and an entropy candidate included, takes a character of
it.

A token is closed too when a `;` in it could start a parameter name that runs into a placeholder.
A name after a `;` may hold single spaces, so on a first pass it can run across a space into a
secret another rule replaces, and where the `;` starts a parameter decides where the value before
it ends and which tokens after it belong to the connection string. No reading of the redacted
text can tell what the replaced text was, so the tokens of such a name are closed: the one holding
the `;`, those up to the placeholder, and those after it that the name could take in up to its
`=` (`parameter_name_reach`). A `;` whose name reaches its `=` before the placeholder reads as on
the first pass.

Redacting a redacted text again therefore changes nothing. The cost is that what the first pass
leaves of a glued run stays visible on later passes too, and that in a text that already holds a
placeholder, a new secret glued into the same token as the placeholder, or standing in a token of
such a name, is not found by the rules.
"""

from bisect import bisect_left
from bisect import bisect_right
from collections.abc import Iterable
from typing import Self

from secret_redactor._intervals import Interval
from secret_redactor._intervals import intersect
from secret_redactor._intervals import subtract
from secret_redactor._intervals import union
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor.stages._anchors import in_cut_token
from secret_redactor.stages._connection import parameter_name_reach
from secret_redactor.stages._text import TextView

__all__ = ['ClosedTokens']


class ClosedTokens:
    """The closed regions of one text: its placeholders, the tokens they border, and the tokens of a name that runs into one.

    Attributes:
        regions: The closed regions, as a sorted set of intervals that neither overlap nor touch.
    """

    __slots__ = ('_view', 'regions')

    def __init__(self, view: TextView) -> None:
        """Find the closed regions of a scanned text.

        Args:
            view: The scanned text.
        """
        self._view = view
        closed = [*view.placeholders, *(token for token in view.tokens if in_cut_token(view, token[0]))]
        self.regions: tuple[Interval, ...] = tuple(union([*closed, *_name_tokens(view)]))

    @classmethod
    def of(cls, text: str, placeholder: PlaceholderFormat) -> Self:
        """Find the closed regions of a text that a stage reads without a scanned view.

        Args:
            text: The text.
            placeholder: The placeholder form whose placeholders close the tokens they border.

        Returns:
            The closed regions; the text is scanned only when it holds a placeholder.
        """
        if next(placeholder.finditer(text), None) is None:
            return cls(TextView('', placeholder))
        return cls(TextView(text, placeholder))

    def anchors_open(self, anchors: Iterable[int]) -> bool:
        """Tell whether no anchor stands in a closed token, inside a placeholder or right after one.

        Args:
            anchors: The offsets a rule anchored at.

        Returns:
            Whether every anchor is open.
        """
        return not any(in_cut_token(self._view, anchor) or intersect((anchor, anchor + 1), self.regions) for anchor in anchors)

    def is_open(self, start: int, end: int) -> bool:
        """Tell whether an interval holds no closed character and touches no placeholder.

        Args:
            start: The interval's start.
            end: The interval's end.

        Returns:
            Whether a rule may report the interval.
        """
        return not intersect((start, end), self.regions) and not self._view.touches_placeholder(start, end)

    def reportable(self, start: int, end: int, anchors: Iterable[int] = ()) -> bool:
        """Tell whether a rule may report a finding: it and every anchor it rests on are open.

        Args:
            start: The finding's start.
            end: The finding's end.
            anchors: The offsets the rule anchored at to find it.

        Returns:
            Whether the finding is reported.
        """
        return self.is_open(start, end) and self.anchors_open(anchors)

    def open_parts(self, start: int, end: int) -> list[Interval]:
        """Return the parts of an interval that hold no closed character.

        Args:
            start: The interval's start.
            end: The interval's end.

        Returns:
            The parts, sorted.
        """
        return subtract((start, end), self.regions)


def _name_tokens(view: TextView) -> list[Interval]:
    """Find the tokens of every parameter name that could start at a `;` and run into a placeholder.

    Each `;` outside a placeholder is read once, and its name stretch ends at the next `;`, so the scan
    is linear in the length of the text.

    Returns:
        The token holding such a `;`, the tokens up to the placeholder, and the tokens after it that
        the name could reach up to its `=` (`parameter_name_reach`).
    """
    if not view.placeholders:
        return []
    text, starts = view.text, [start for start, _ in view.placeholders]
    found: list[Interval] = []
    semicolon = text.find(';')
    while semicolon >= 0:
        index = bisect_right(starts, semicolon)
        inside = index > 0 and view.placeholders[index - 1][1] > semicolon
        if not inside and index < len(starts):
            cut = starts[index]
            reach = parameter_name_reach(text, semicolon + 1, cut, _word_end(view, index))
            if reach is not None:
                first = bisect_right(view.tokens, (semicolon, len(text) + 1)) - 1
                found += view.tokens[first : bisect_left(view.tokens, (reach, reach), lo=first)]
        semicolon = text.find(';', semicolon + 1)
    return found


def _word_end(view: TextView, index: int) -> int | None:
    """Return where the word that holds a placeholder ends, or `None` when an `=` glued after it ends a name.

    The word runs on through the token characters and further placeholders glued after the placeholder.

    Returns:
        The offset of the whitespace, quote or backtick after the word, or the end of the text.
    """
    text = view.text
    position = view.placeholders[index][1]
    while position < len(text):
        end = view.token_end(position)
        if text.find('=', position, end) >= 0:
            return None
        index = bisect_left(view.placeholders, (end, end), lo=index)
        if index == len(view.placeholders) or view.placeholders[index][0] != end:
            return end
        position = view.placeholders[index][1]
    return position

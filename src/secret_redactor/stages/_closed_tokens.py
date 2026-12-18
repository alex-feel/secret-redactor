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
secret another rule replaces, and that decides whether the `;` starts a parameter and so where the
value before it ends. No reading of the redacted text can tell what the replaced text was, so the
token is closed when the text between the `;` and the placeholder is the beginning of a name that
has not reached its `=` (`could_start_parameter_name`). A `;` whose name reaches its `=` before the
placeholder reads as on the first pass. The redactor reads the same `;` to decide whether a
replacement removed one that a skipped token rested on (`skip_semicolons`).

Redacting a redacted text again therefore changes nothing. The cost is that what the first pass
leaves of a glued run stays visible on later passes too, and that in a text that already holds a
placeholder, a new secret glued into the same token as the placeholder, or standing before a `;`
whose following words could begin a parameter name that runs into it, is not found by the rules.
"""

from bisect import bisect_right
from collections.abc import Iterable
from collections.abc import Sequence
from typing import Self

from secret_redactor._intervals import Interval
from secret_redactor._intervals import intersect
from secret_redactor._intervals import subtract
from secret_redactor._intervals import union
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor.stages._anchors import in_cut_token
from secret_redactor.stages._connection import could_start_parameter_name
from secret_redactor.stages._connection import equals_behind_replaced_text
from secret_redactor.stages._text import TextView

__all__ = ['ClosedTokens', 'name_runs', 'skip_semicolons']


class ClosedTokens:
    """The closed regions of one text: its placeholders and the tokens they close.

    A placeholder closes the tokens it borders and every token holding a `;` that could start a
    parameter name running into it.

    Attributes:
        regions: The closed regions, as a sorted set of intervals that neither overlap nor touch.
        name_runs: Each parameter name that could start at a `;` and run into a placeholder, as the
            offset just past the `;` and the start of the placeholder, sorted
            (`could_start_parameter_name`).
    """

    __slots__ = ('_view', 'name_runs', 'regions')

    def __init__(self, view: TextView) -> None:
        """Find the closed regions of a scanned text.

        Args:
            view: The scanned text.
        """
        self._view = view
        self.name_runs: tuple[Interval, ...] = tuple(name_runs(view.text, view.placeholders))
        closed = [*view.placeholders, *(token for token in view.tokens if in_cut_token(view, token[0]))]
        closed += (view.tokens[bisect_right(view.tokens, (start - 1, len(view.text) + 1)) - 1] for start, _ in self.name_runs)
        self.regions: tuple[Interval, ...] = tuple(union(closed))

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


def name_runs(text: str, placeholders: Sequence[Interval]) -> list[Interval]:
    """Find every parameter name that could start at a `;` and run into a placeholder.

    Each `;` outside a placeholder is read once, and its name stretch ends at the next `;`, so the scan
    is linear in the length of the text.

    Args:
        text: The text.
        placeholders: The placeholders of the text, sorted and never overlapping.

    Returns:
        The offset just past each such `;`, with the start of the placeholder its name runs into,
        sorted.
    """
    if not placeholders:
        return []
    starts = [start for start, _ in placeholders]
    found: list[Interval] = []
    semicolon = text.find(';')
    while semicolon >= 0:
        index = bisect_right(starts, semicolon)
        inside = index > 0 and placeholders[index - 1][1] > semicolon
        if not inside and index < len(starts) and could_start_parameter_name(text, semicolon + 1, starts[index]):
            found.append((semicolon + 1, starts[index]))
        semicolon = text.find(';', semicolon + 1)
    return found


def skip_semicolons(text: str, placeholders: Sequence[Interval]) -> list[int]:
    """Find the `;` whose parameter name could reach a word and its `=` behind a placeholder.

    A token holding such an `=` is skipped by the entropy and password-shape rules, so this is the `;`
    that decision rests on (`equals_behind_replaced_text`).

    Args:
        text: The text.
        placeholders: The placeholders of the text, sorted and never overlapping.

    Returns:
        The offset of each such `;`, sorted.
    """
    replaced = dict(placeholders)
    return sorted(
        start - 1
        for start, cut in name_runs(text, placeholders)
        if equals_behind_replaced_text(text, start, cut, replaced) is not None
    )

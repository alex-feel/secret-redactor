"""The credential values of a text, where a naming word names nothing past the value that holds it.

A credential value is the value of a credential position (`credential_positions`), whatever its
length and whether or not it is a stand-in, and every other occurrence in the same text of the
exact text of such a value that the redactor replaces as a copy once a rule reports the value
alone: no stand-in, also not one with a run of `,`, `;`, `)`, `]`, `}`, `.` and `:` glued after it
(`InertValues.is_inert_before_marks`), at least `min_repeat_length` characters long, with no letter or digit touching
it but the letter of a one-letter option such as the `-p` of `-pVALUE` (`free_occurrences`),
overlapping no placeholder, and, for a value that stands under its own name at one of its credential
positions (`under_own_name`), as in `X-Api-Key: X-Api-Key`, only right after such an option. Whether a
finding covers the value plays no part, so an occurrence counts also where the value is replaced only
as part of a longer finding; the redactor replaces that occurrence as well when a stage reports the
value alone inside the longer finding and its first and last characters are letters or digits, and
otherwise leaves it as written. Only a value that, read alone, holds a naming word beside another
character can hold a word in such an occurrence, so only those values are searched for.
"""

import re
from bisect import bisect_left
from bisect import bisect_right
from collections.abc import Iterable
from itertools import accumulate

from secret_redactor._intervals import Interval
from secret_redactor._occurrences import after_option_letter
from secret_redactor._occurrences import free_occurrences
from secret_redactor.stages._own_names import under_own_name
from secret_redactor.stages._password_option_clients import password_options
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView

__all__ = ['CredentialValues']


class _Intervals:
    """Intervals sorted by start, with the largest end among each prefix, for lookups by start."""

    __slots__ = ('_ends', '_starts')

    def __init__(self, intervals: Iterable[Interval]) -> None:
        ordered = sorted(intervals)
        self._starts = [start for start, _ in ordered]
        self._ends = list(accumulate((end for _, end in ordered), max))

    def largest_end(self, count: int) -> int:
        """Return the largest end among the first `count` intervals, or -1 when `count` is 0."""
        return self._ends[count - 1] if count else -1

    def starting_by(self, offset: int) -> int:
        """Return how many intervals start at or before an offset."""
        return bisect_right(self._starts, offset)

    def starting_before(self, offset: int) -> int:
        """Return how many intervals start before an offset."""
        return bisect_left(self._starts, offset)


def _holds_word(naming: re.Pattern[str], value: str) -> bool:
    """Tell whether a value read alone holds a naming word beside another character.

    Returns:
        Whether some naming word matches inside the value without being all of it.
    """
    return any(match.span() != (0, len(value)) for match in naming.finditer(value))


class CredentialValues:
    """The credential values of one text, asked for the end of the values that hold a naming word."""

    __slots__ = ('_occurrences', '_positions')

    def __init__(self, view: TextView, naming: re.Pattern[str], *, min_repeat_length: int) -> None:
        """Read the credential values of a scanned text.

        Args:
            view: The scanned text.
            naming: The naming-word matcher, run over each value's own text.
            min_repeat_length: The shortest other occurrence of a value that counts.
        """
        text = view.text
        positions = {(position.start, position.end) for position in credential_positions(view)}
        values = {
            text[start:end]
            for start, end in positions
            if end - start >= min_repeat_length
            and not view.inert.is_inert(text, start, end)
            and not view.inert.is_inert_before_marks(text, start, end)
        }
        options = password_options(view.password_option_clients)
        named = {text[start:end] for start, end in positions if under_own_name(text, start, end, password_options=options)}
        occurrences = [
            (at, at + len(value))
            for value, starts in free_occurrences(text, (value for value in values if _holds_word(naming, value))).items()
            for at in starts
            if (at, at + len(value)) not in positions
            and not view.overlaps_placeholder(at, at + len(value))
            and (value not in named or after_option_letter(text, at))
        ]
        self._positions = _Intervals(positions)
        self._occurrences = _Intervals(occurrences)

    def bound(self, start: int, end: int) -> int | None:
        """Return the largest end among the credential values that hold a naming word.

        A position holds the word when the word lies wholly inside it, also when the word is the
        whole value; another occurrence holds it only when it also holds a character beside the word.

        Args:
            start: The offset of the word's first character.
            end: The offset just past the word.

        Returns:
            The offset just past the holding value that ends last, or `None` when no value holds the word.
        """
        bound = -1
        reach = self._positions.largest_end(self._positions.starting_by(start))
        if reach >= end:
            bound = reach
        reach = self._occurrences.largest_end(self._occurrences.starting_by(start))
        if reach > end or (reach == end and self._occurrences.largest_end(self._occurrences.starting_before(start)) >= end):
            bound = max(bound, reach)
        return bound if bound >= 0 else None

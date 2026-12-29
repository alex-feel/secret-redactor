"""The round, square and curly brackets that stand open before an offset of a text, on its line.

A closer or a comma glued to an assigned value belongs to the bracket around the assignment when
that bracket opened before the value on its line (`bracket_closer_end` of `_marks`), and a
`password=` parameter right after a glued comma is read inside a bracket when one stands open there
(`credential_positions`). `OpenBrackets` answers how many of each opener stand open before an
offset with one scan of the text, made on the first question, and a binary search per question, so
a long line costs no rescan from its start for every value on it; the same scan answers how many of
one opener less its closer a stretch of the text holds (`balance`), so a long value costs no count
over its characters either.
"""

import re
from bisect import bisect_left

__all__ = ['OpenBrackets']

_BRACKET_OR_NEWLINE = re.compile(r'[()\[\]{}\n]')

_KIND = {'(': 0, ')': 0, '[': 1, ']': 1, '{': 2, '}': 2}

_STEP = {'(': 1, ')': -1, '[': 1, ']': -1, '{': 1, '}': -1}

OPENERS = '([{'
"""The openers that `OpenBrackets` counts, in the order of its counts."""


class OpenBrackets:
    """The count of each opener, less the count of its closer, between the start of a line and an offset."""

    def __init__(self, text: str) -> None:
        """Index a text; the scan runs on the first question.

        Args:
            text: The text to index.
        """
        self._text = text
        self._positions: list[int] | None = None
        self._counts: list[tuple[int, int, int]] = []
        self._totals: list[tuple[int, int, int]] = []

    def _scan(self) -> list[int]:
        positions: list[int] = []
        counts = [0, 0, 0]
        totals = [0, 0, 0]
        for match in _BRACKET_OR_NEWLINE.finditer(self._text):
            character = match.group()
            if character == '\n':
                counts = [0, 0, 0]
            else:
                counts[_KIND[character]] += _STEP[character]
                totals[_KIND[character]] += _STEP[character]
            positions.append(match.start())
            self._counts.append((counts[0], counts[1], counts[2]))
            self._totals.append((totals[0], totals[1], totals[2]))
        return positions

    def _index(self, offset: int) -> int:
        if self._positions is None:
            self._positions = self._scan()
        return bisect_left(self._positions, offset) - 1

    def counts(self, offset: int) -> tuple[int, int, int]:
        """Return how many `(`, `[` and `{` stand open before an offset on its line.

        Each count is the number of the opener less the number of its closer between the start of
        the offset's line and the offset, the characters before the offset only, so it is negative
        when more closers than openers stand there.

        Args:
            offset: The offset into the text.

        Returns:
            The counts of `(`, `[` and `{`, in that order.
        """
        index = self._index(offset)
        return (0, 0, 0) if index < 0 else self._counts[index]

    def count(self, offset: int, opener: str) -> int:
        """Return how many of one opener stand open before an offset on its line (`counts`).

        Args:
            offset: The offset into the text.
            opener: `(`, `[` or `{`.

        Returns:
            The count of that opener less the count of its closer.
        """
        return self.counts(offset)[OPENERS.index(opener)]

    def any_open(self, offset: int) -> bool:
        """Tell whether a `(`, `[` or `{` stands open before an offset on its line.

        Args:
            offset: The offset into the text.

        Returns:
            Whether one of the counts of `counts` is above zero.
        """
        return max(self.counts(offset)) > 0

    def balance(self, start: int, end: int, opener: str) -> int:
        """Return how many of one opener less its closer stand from one offset to another, across lines too.

        Args:
            start: The offset of the stretch's first character.
            end: The offset just past the stretch.
            opener: `(`, `[` or `{`.

        Returns:
            The number of that opener less the number of its closer in the stretch.
        """
        kind = OPENERS.index(opener)
        first, last = self._index(start), self._index(end)
        before = 0 if first < 0 else self._totals[first][kind]
        through = 0 if last < 0 else self._totals[last][kind]
        return through - before

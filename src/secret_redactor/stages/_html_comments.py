"""The HTML comments of a text, and whether a character lies inside one of a set of intervals.

The `Allowlist` reads the marker a tool leaves in an HTML comment and keeps an assigned hex id
inside a comment unmarked, and `Entropy` and the `Allowlist` read no public verification record
inside a comment; all of them read comments the same way.
"""

from bisect import bisect_right
from collections.abc import Iterator
from collections.abc import Sequence

from secret_redactor._intervals import Interval

__all__ = ['html_comments', 'inside_any']

_COMMENT_OPENER = '<!--'
_COMMENT_CLOSER = '-->'


def html_comments(text: str) -> Iterator[Interval]:
    """Yield the HTML comments of a text, each from its `<!--` through its `-->`.

    A comment ends at the first `-->` that starts at or after the end of its `<!--`, so `<!-->` closes
    nothing. Comments are read from left to right and never overlap: the next one is looked for after
    the `-->` of the one before. A `<!--` that no `-->` follows opens no comment.

    Args:
        text: The text to read.

    Yields:
        The comments, left to right.
    """
    position = 0
    while (start := text.find(_COMMENT_OPENER, position)) != -1:
        closer = text.find(_COMMENT_CLOSER, start + len(_COMMENT_OPENER))
        if closer == -1:
            return
        position = closer + len(_COMMENT_CLOSER)
        yield start, position


def inside_any(intervals: Sequence[Interval], starts: Sequence[int], position: int) -> bool:
    """Tell whether a character lies in one of the sorted, non-overlapping intervals.

    Args:
        intervals: The intervals, sorted by start.
        starts: Their starts, in the same order.
        position: The character tested.

    Returns:
        Whether one of the intervals holds the character.
    """
    index = bisect_right(starts, position) - 1
    return index >= 0 and intervals[index][1] > position

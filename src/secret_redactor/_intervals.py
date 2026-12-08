"""Character-set operations on half-open intervals of text offsets.

An interval `(start, end)` stands for the characters at offsets `start` up to but not including `end`,
with `start < end`. A set of characters is held in normal form: a list of intervals sorted by start,
where each interval ends before the next one starts, so no two overlap or touch. `union` builds the
normal form from any intervals; `subtract` and `intersect` take a set in normal form and look up the
part of it that meets one interval by binary search, so their cost grows with that part only.
"""

from bisect import bisect_right
from collections.abc import Iterable
from collections.abc import Sequence

type Interval = tuple[int, int]


def _end(interval: Interval) -> int:
    return interval[1]


def union(intervals: Iterable[Interval]) -> list[Interval]:
    """Return the characters of the given intervals as a set in normal form.

    Args:
        intervals: Non-empty intervals in any order, overlapping or touching or not.

    Returns:
        The intervals sorted by start, with every overlapping or touching pair merged into one.
    """
    merged: list[Interval] = []
    for start, end in sorted(intervals):
        if merged and start <= merged[-1][1]:
            if end > merged[-1][1]:
                merged[-1] = (merged[-1][0], end)
        else:
            merged.append((start, end))
    return merged


def _meeting(interval: Interval, normal: Sequence[Interval]) -> Sequence[Interval]:
    """Return the intervals of a set in normal form that share a character with one interval."""
    start, end = interval
    first = bisect_right(normal, start, key=_end)
    last = first
    while last < len(normal) and normal[last][0] < end:
        last += 1
    return normal[first:last]


def subtract(interval: Interval, removed: Sequence[Interval]) -> list[Interval]:
    """Return the pieces of an interval that lie outside a set of characters.

    Args:
        interval: The interval to cut.
        removed: The characters to cut out, as a set in normal form.

    Returns:
        The pieces of `interval` holding no character of `removed`, sorted and in normal form.
    """
    start, end = interval
    pieces: list[Interval] = []
    position = start
    for cut_start, cut_end in _meeting(interval, removed):
        if cut_start > position:
            pieces.append((position, cut_start))
        position = cut_end
    if position < end:
        pieces.append((position, end))
    return pieces


def intersect(interval: Interval, kept: Sequence[Interval]) -> list[Interval]:
    """Return the pieces of an interval that lie inside a set of characters.

    Args:
        interval: The interval to cut.
        kept: The characters to keep, as a set in normal form.

    Returns:
        The pieces of `interval` holding only characters of `kept`, sorted and in normal form.
    """
    start, end = interval
    return [(max(start, keep_start), min(end, keep_end)) for keep_start, keep_end in _meeting(interval, kept)]

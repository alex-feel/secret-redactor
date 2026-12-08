"""Tests of the character-set operations on half-open intervals."""

from itertools import pairwise

import pytest
from hypothesis import given
from hypothesis import strategies as st

from secret_redactor._intervals import Interval
from secret_redactor._intervals import intersect
from secret_redactor._intervals import subtract
from secret_redactor._intervals import union


def characters(intervals: list[Interval]) -> set[int]:
    return {position for start, end in intervals for position in range(start, end)}


def is_normalized(intervals: list[Interval]) -> bool:
    if any(start >= end for start, end in intervals):
        return False
    return all(left_end < right_start for (_, left_end), (right_start, _) in pairwise(intervals))


nonempty_intervals = st.tuples(st.integers(0, 60), st.integers(1, 20)).map(lambda pair: (pair[0], pair[0] + pair[1]))
interval_lists = st.lists(nonempty_intervals, max_size=12)


def test_union_of_nothing_is_empty() -> None:
    assert union([]) == []


def test_union_sorts_and_merges_overlapping_intervals() -> None:
    assert union([(8, 12), (0, 3), (2, 5)]) == [(0, 5), (8, 12)]


def test_union_merges_touching_intervals() -> None:
    assert union([(0, 3), (3, 6)]) == [(0, 6)]


def test_union_keeps_intervals_one_character_apart() -> None:
    assert union([(0, 3), (4, 6)]) == [(0, 3), (4, 6)]


def test_union_absorbs_contained_intervals() -> None:
    assert union([(0, 10), (2, 4), (5, 10)]) == [(0, 10)]


def test_union_accepts_any_iterable() -> None:
    assert union(iter([(4, 5), (1, 2)])) == [(1, 2), (4, 5)]


@given(interval_lists)
def test_union_covers_exactly_the_same_characters_in_normal_form(intervals: list[Interval]) -> None:
    merged = union(intervals)

    assert characters(merged) == characters(intervals)
    assert is_normalized(merged)


@pytest.mark.parametrize(
    ('interval', 'removed', 'expected'),
    [
        ((2, 8), [], [(2, 8)]),
        ((2, 8), [(0, 2)], [(2, 8)]),
        ((2, 8), [(8, 10)], [(2, 8)]),
        ((2, 8), [(0, 3)], [(3, 8)]),
        ((2, 8), [(7, 10)], [(2, 7)]),
        ((2, 8), [(4, 5)], [(2, 4), (5, 8)]),
        ((2, 8), [(2, 8)], []),
        ((2, 8), [(0, 10)], []),
        ((2, 8), [(3, 4), (5, 6)], [(2, 3), (4, 5), (6, 8)]),
        ((2, 8), [(0, 1), (9, 10)], [(2, 8)]),
        ((2, 8), [(0, 1), (3, 4), (9, 10)], [(2, 3), (4, 8)]),
    ],
)
def test_subtract_returns_the_pieces_left_outside_the_removed_set(
    interval: Interval, removed: list[Interval], expected: list[Interval]
) -> None:
    assert subtract(interval, removed) == expected


@given(nonempty_intervals, interval_lists)
def test_subtract_leaves_exactly_the_characters_outside_the_removed_set(
    interval: Interval, removed_parts: list[Interval]
) -> None:
    removed = union(removed_parts)

    pieces = subtract(interval, removed)

    assert characters(pieces) == characters([interval]) - characters(removed)
    assert all(interval[0] <= start and end <= interval[1] for start, end in pieces)
    assert is_normalized(pieces)


@pytest.mark.parametrize(
    ('interval', 'kept', 'expected'),
    [
        ((2, 8), [], []),
        ((2, 8), [(0, 2)], []),
        ((2, 8), [(8, 10)], []),
        ((2, 8), [(0, 3)], [(2, 3)]),
        ((2, 8), [(7, 10)], [(7, 8)]),
        ((2, 8), [(4, 5)], [(4, 5)]),
        ((2, 8), [(0, 10)], [(2, 8)]),
        ((2, 8), [(0, 1), (3, 4), (5, 6), (9, 10)], [(3, 4), (5, 6)]),
    ],
)
def test_intersect_returns_the_pieces_inside_the_kept_set(
    interval: Interval, kept: list[Interval], expected: list[Interval]
) -> None:
    assert intersect(interval, kept) == expected


@given(nonempty_intervals, interval_lists)
def test_intersect_keeps_exactly_the_characters_inside_the_kept_set(interval: Interval, kept_parts: list[Interval]) -> None:
    kept = union(kept_parts)

    pieces = intersect(interval, kept)

    assert characters(pieces) == characters([interval]) & characters(kept)
    assert is_normalized(pieces)


@given(nonempty_intervals, interval_lists)
def test_subtract_and_intersect_split_an_interval_in_two(interval: Interval, other_parts: list[Interval]) -> None:
    other = union(other_parts)

    assert union([*subtract(interval, other), *intersect(interval, other)]) == [interval]

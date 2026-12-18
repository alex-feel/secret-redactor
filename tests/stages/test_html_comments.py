"""Tests of how the HTML comments of a text are read."""

import pytest

from secret_redactor.stages._html_comments import html_comments
from secret_redactor.stages._html_comments import inside_any


def comments(text: str) -> list[str]:
    return [text[start:end] for start, end in html_comments(text)]


def test_a_closed_comment_runs_from_its_opener_through_its_closer() -> None:
    assert comments('see <!-- note --> here') == ['<!-- note -->']


def test_a_comment_runs_over_several_lines() -> None:
    assert comments('a <!-- one\ntwo\n--> b') == ['<!-- one\ntwo\n-->']


def test_two_comments_in_a_row_are_read_left_to_right() -> None:
    assert comments('<!-- a --><!-- b --> c <!-- d -->') == ['<!-- a -->', '<!-- b -->', '<!-- d -->']


def test_a_comment_ends_at_the_first_closer_after_its_opener() -> None:
    assert comments('<!-- a --> b --> <!-- c <!-- d -->') == ['<!-- a -->', '<!-- c <!-- d -->']


def test_the_closer_glued_to_the_opener_closes_nothing() -> None:
    assert comments('<!--> still open --> after') == ['<!--> still open -->']


def test_an_opener_no_closer_follows_opens_no_comment() -> None:
    assert comments('<!-- a --> b <!-- left open') == ['<!-- a -->']
    assert comments('<!-- left open') == []


INTERVALS = [(3, 7), (10, 12)]
STARTS = [3, 10]


@pytest.mark.parametrize(
    ('position', 'inside'),
    [(0, False), (2, False), (3, True), (6, True), (7, False), (9, False), (10, True), (11, True), (12, False), (40, False)],
)
def test_inside_any_tells_whether_a_character_lies_in_one_of_the_intervals(position: int, inside: bool) -> None:
    assert inside_any(INTERVALS, STARTS, position) is inside


def test_inside_any_finds_nothing_in_no_interval() -> None:
    assert inside_any([], [], 0) is False

"""Tests of the alignment in `benchmark.external`: reading the replaced spans back from a command's output."""

import re

import pytest

from benchmark import external


def marked(*parts: str) -> str:
    return ''.join(parts)


M1 = 'ZQXJ1JXQZ'
M2 = 'ZQXJ2JXQZ'
BARE = 'ZQXJJXQZ'


def test_spans_are_read_back_between_a_prefix_and_a_suffix() -> None:
    text = 'user ann password: Hunter42x end'
    output = marked('user ann password: ', M1, ' end')
    assert external.align(text, output) == [(19, 28)]
    assert external.align(text, text) == []


def test_the_first_piece_must_be_a_prefix_of_the_text() -> None:
    with pytest.raises(external.AlignmentError, match='prefix'):
        external.align('abc def', marked('xbc ', M1))


def test_the_last_piece_must_be_a_suffix_of_the_text() -> None:
    with pytest.raises(external.AlignmentError, match='no reading'):
        external.align('abc def', marked('abc ', M1, 'x'))


def test_a_repeated_number_stands_for_one_value() -> None:
    text = 'a Kq7wPz b Kq7wPz c'
    assert external.align(text, marked('a ', M1, ' b ', M1, ' c')) == [(2, 8), (11, 17)]
    with pytest.raises(external.AlignmentError, match='no reading'):
        external.align('a Kq7wPz b Rt5vNm c', marked('a ', M1, ' b ', M1, ' c'))
    assert external.align('a Kq7wPz b Rt5vNm c', marked('a ', M1, ' b ', M2, ' c')) == [(2, 8), (11, 17)]


def test_markers_without_digits_bind_nothing() -> None:
    text = 'a Kq7wPz b Rt5vNm c'
    assert external.align(text, marked('a ', BARE, ' b ', BARE, ' c')) == [(2, 8), (11, 17)]


def test_a_marker_never_covers_an_empty_span() -> None:
    with pytest.raises(external.AlignmentError, match='no reading'):
        external.align('ab', marked('a', M1, 'b'))


def test_two_readings_with_different_spans_are_refused() -> None:
    with pytest.raises(external.AlignmentError, match='two readings'):
        external.align('abbb', marked(BARE, 'b', BARE))


def test_readings_that_cover_the_same_characters_are_accepted() -> None:
    spans = external.align('aaaa', marked(BARE, BARE))
    assert len(spans) == 2
    assert spans[0][0] == 0
    assert spans[0][1] == spans[1][0]
    assert spans[1][1] == 4


def test_the_search_stops_at_its_budget() -> None:
    output = marked(*([BARE] * 8), 'b', BARE)
    with pytest.raises(external.AlignmentError, match='budget'):
        external.align('a' * 40 + 'c', output)


def test_output_without_a_marker_must_equal_the_text() -> None:
    with pytest.raises(external.AlignmentError, match='differs'):
        external.align('abc', 'abd')


def test_a_plain_replacement_aligns_as_a_marker_without_digits() -> None:
    marker = external.plain_marker('[X]')
    text = 'a Kq7wPz b Rt5vNm c'
    assert external.align(text, 'a [X] b [X] c', marker) == [(2, 8), (11, 17)]
    assert marker.pattern == re.escape('[X]')

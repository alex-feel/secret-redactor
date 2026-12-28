"""Tests of the form in which the rule stages read typographic quotes, and of the table behind it."""

import functools
import gc
import time

import pytest

from secret_redactor import ConfigurationError
from secret_redactor.stages import Keywords
from secret_redactor.stages._typography import APOSTROPHES
from secret_redactor.stages._typography import SENTENCE_MARKS
from secret_redactor.stages._typography import _marks
from secret_redactor.stages._typography import _sentence_marks
from secret_redactor.stages._typography import plain_quotes

RSQ = '\u2019'
LSQ = '\u2018'
SLOWDOWN = 2
"""How many times its plain twin's reading time a megabyte of typographic lines may take."""


def test_the_table_holds_the_apostrophe_and_the_ellipsis_character() -> None:
    assert sorted(APOSTROPHES) == [RSQ]
    assert sorted(SENTENCE_MARKS) == ['…']


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('plain "x" it\'s', 'plain "x" it\'s'),
        ('“x”', '"x"'),
        (LSQ + 'x' + RSQ, "'x'"),
        ('it' + RSQ + 's', 'it' + RSQ + 's'),
        ('a1' + RSQ + 'b2', 'a1' + RSQ + 'b2'),
        (RSQ + 'tis', "'tis"),
        ('x' + RSQ, "x'"),
        ('x' + RSQ + '_y', "x'_y"),
        ('«x»', '"x"'),
        ('«a»«b»', '"a""b"'),
        ('«a b»', '«a b»'),
        ('x» y', 'x» y'),
        ('«a\nb»', '«a\nb»'),
        ('«»', '«»'),
        ('„x“', '„x"'),
        ('»x«', '»x«'),
        ('the password…', 'the password…'),
    ],
)
def test_plain_quotes_writes_each_typographic_quote_as_its_plain_quote(text: str, expected: str) -> None:
    read = plain_quotes(text)

    assert read == expected
    assert len(read) == len(text)


def test_an_ascii_text_comes_back_as_it_is() -> None:
    text = 'password = "x" and it\'s fine'

    assert plain_quotes(text) is text


@pytest.mark.parametrize(
    'table',
    [{'quotes': {'““': '"'}}, {'quotes': {'“': '`'}}, {'quotes': ['“']}, {'quotes': {'“': 'x'}}],
    ids=['two characters', 'no plain quote', 'no mapping', 'a letter'],
)
def test_a_quote_group_that_maps_no_single_character_to_a_plain_quote_is_refused(table: dict[str, object]) -> None:
    with pytest.raises(ConfigurationError, match='quotes'):
        _marks(table, 'quotes')


@pytest.mark.parametrize('marks', [['..'], '…', [1]], ids=['two characters', 'no list', 'no string'])
def test_sentence_marks_that_are_no_list_of_single_characters_are_refused(marks: object) -> None:
    with pytest.raises(ConfigurationError, match='sentence_marks'):
        _sentence_marks({'sentence_marks': marks})


def test_an_absent_group_is_empty() -> None:
    assert _marks({}, 'quotes') == {}
    assert _sentence_marks({}) == frozenset()


MEGABYTE_LINES = 9_000


def lines(opener: str, closer: str, apostrophe: str, dots: str) -> str:
    line = (
        f'Click {opener}Reset password{closer} and the password {opener}immediately{closer} then; '
        f'the password shouldn{apostrophe}t expire{dots} token {opener}Kq7vR2{closer}{dots}'
    )
    return '\n'.join([line] * MEGABYTE_LINES)


def seconds_to_detect(text: str) -> float:
    """Return the fewest seconds of three readings of a text, each right after a collection."""
    stage = Keywords()
    timings = []
    for _ in range(3):
        gc.collect()
        started = time.perf_counter()
        stage.detect(text)
        timings.append(time.perf_counter() - started)
    return min(timings)


@functools.cache
def plain_seconds() -> float:
    return seconds_to_detect(lines('"', '"', "'", '...'))


def test_a_megabyte_of_typographic_lines_is_read_about_as_fast_as_its_plain_twin() -> None:
    text = lines('“', '”', RSQ, '…')

    assert len(text) > 900_000
    assert seconds_to_detect(text) < SLOWDOWN * plain_seconds()


def test_the_reading_form_of_a_megabyte_dense_in_marks_takes_under_a_second() -> None:
    text = ('“a” ' + LSQ + 'b' + RSQ + ' «c» d' + RSQ + 'e f… ') * 70_000

    timings = []
    for _ in range(3):
        gc.collect()
        started = time.perf_counter()
        plain_quotes(text)
        timings.append(time.perf_counter() - started)

    assert len(text) > 900_000
    assert min(timings) < 1

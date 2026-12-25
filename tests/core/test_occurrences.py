"""Tests of the search for the occurrences of values that no letter or digit touches but the letter of a one-letter option."""

import pytest

from secret_redactor._occurrences import DEFAULT_MIN_REPEAT_LENGTH
from secret_redactor._occurrences import after_option_letter
from secret_redactor._occurrences import free_occurrences
from secret_redactor._occurrences import glued


def test_the_occurrences_of_several_values_come_from_one_call() -> None:
    text = 'abc-1 then xyz-22, abc-1; and xyz-22.'
    assert free_occurrences(text, ['abc-1', 'xyz-22']) == {'abc-1': [0, 19], 'xyz-22': [11, 30]}


def test_occurrences_may_overlap() -> None:
    assert free_occurrences('a-a-a-a', ['a-a']) == {'a-a': [0, 2, 4]}


@pytest.mark.parametrize('text', ['xab-1 ok', 'ab-1x ok', 'жab-1 ok', 'ab-1ж ok', '7ab-1 ok', 'ab-17 ok'])
def test_a_letter_or_digit_of_any_alphabet_touching_leaves_the_occurrence_out(text: str) -> None:
    assert free_occurrences(text, ['ab-1']) == {'ab-1': []}


@pytest.mark.parametrize('text', ['ab-1', '_ab-1_', '-ab-1.', 'ab-1\n'])
def test_the_start_and_end_of_the_text_and_marks_touch_nothing(text: str) -> None:
    assert free_occurrences(text, ['ab-1']) == {'ab-1': [text.index('ab-1')]}


@pytest.mark.parametrize(
    'text',
    [
        '-pab-1',
        'x -pab-1',
        'x\t-Pab-1',
        'x\xa0-pab-1',
        'x\n-pab-1',
        '"-pab-1"',
        "'-pab-1'",
        '`-pab-1`',
        '(-pab-1)',
        '[-pab-1]',
        '{-pab-1}',
        'x -pab-1.',
    ],
)
def test_an_occurrence_right_after_a_one_letter_option_at_a_token_start_is_found(text: str) -> None:
    assert free_occurrences(text, ['ab-1']) == {'ab-1': [text.index('ab-1')]}


@pytest.mark.parametrize(
    'text',
    [
        'x -xpab-1',
        'x --pab-1',
        'x -1ab-1',
        'x -жab-1',
        'x a-pab-1',
        'x =-pab-1',
        'x ,-pab-1',
        'x <-pab-1',
        'x »-pab-1',
        'x -pab-1x',
        'x -pab-17',
    ],
)
def test_an_occurrence_after_anything_but_a_one_letter_option_at_a_token_start_is_left_out(text: str) -> None:
    assert free_occurrences(text, ['ab-1']) == {'ab-1': []}


def test_the_occurrence_after_an_option_is_found_where_the_option_letter_opens_a_value_of_its_own() -> None:
    assert free_occurrences('ab1b -aab1b', ['ab1b']) == {'ab1b': [0, 7]}


@pytest.mark.parametrize(
    'text', ['-pab-1', 'x -pab-1', 'x\t-pab-1', 'x\n-pab-1', '"-pab-1', "'-pab-1", '`-pab-1', '(-pab-1', '[-pab-1', '{-pab-1']
)
def test_an_offset_right_after_a_one_letter_option_at_a_token_start_follows_an_option_letter(text: str) -> None:
    assert after_option_letter(text, text.index('ab-1'))


@pytest.mark.parametrize(
    ('text', 'at'),
    [('ab-1', 0), ('-ab-1', 1), ('x x-pab-1', 5), ('x --pab-1', 5), ('x -1ab-1', 4), ('x -жab-1', 4), ('x -p ab-1', 5)],
)
def test_an_offset_after_anything_but_such_an_option_follows_no_option_letter(text: str, at: int) -> None:
    assert not after_option_letter(text, at)


def test_no_values_find_nothing() -> None:
    assert free_occurrences('anything', []) == {}


@pytest.mark.parametrize(
    ('text', 'start', 'end', 'expected'),
    [
        ('ab-1', 0, 4, False),
        ('xab-1', 1, 5, True),
        ('ab-1x', 0, 4, True),
        ('жab-1', 1, 5, True),
        ('_ab-1_', 1, 5, False),
        (' ab-1 ', 1, 5, False),
    ],
)
def test_glued_tells_whether_a_letter_or_digit_touches(text: str, start: int, end: int, expected: bool) -> None:
    assert glued(text, start, end) is expected


def test_the_default_repeat_length_is_four() -> None:
    assert DEFAULT_MIN_REPEAT_LENGTH == 4

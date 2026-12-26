"""Tests of the quoted prompt that the shared value-shape test rejects."""

import pytest

from secret_redactor.stages._inert import DEFAULT_INERT_VALUES
from secret_redactor.stages._prompts import is_prompt
from secret_redactor.stages._text import TextView
from secret_redactor.stages._value_shapes import has_value_shape
from secret_redactor.stages._written_forms import builtin_written_forms

PHRASE = 'purple monkey ' + 'dishwasher: '
"""A made-up password of words that ends in a colon and a blank, built from parts."""

COMBINED = '\u041f\u0430\u0440\u043e\u043b\u0438' + '\u0306: '
"""A prompt whose last letter is written as a base letter and a combining mark."""

PROMPTS = (
    '"Password: "',
    "'Password: '",
    '`Password: `',
    '"PASSWORD: "',
    '"Пароль: "',
    '"é: "',
    '"Ab: "',
    '"Enter your password: "',
    '"Password for the admin account: "',
    '"API key: "',
    '"' + PHRASE + '"',
)
"""Values written inside their quotes whose inside is a quoted prompt."""

NOT_PROMPTS = (
    '"Password: \'',
    '"Password: )',
    '"Password: ',
    'Password: ',
    '"Password for %s: "',
    '"Password (again): "',
    '"Pass-word: "',
    '"Pass_word: "',
    '"Pass2word: "',
    '"{user} password: "',
    '"[user] password: "',
    '"Enter  password: "',
    '"Password : "',
    '"Mot de passe : "',
    '"Password:"',
    '"Password:  "',
    '"Password:\t"',
    '" Password: "',
    '"Password: x"',
    '": "',
    '" "',
)
"""Values whose inside, or whose whole text when it opens with no quote, is no quoted prompt."""


def inside(value: str) -> tuple[int, int]:
    """Return the range inside the quote a value opens with, to the matching quote or the text's end."""
    if value[:1] in '"\'`':
        close = value.find(value[0], 1)
        return 1, close if close != -1 else len(value)
    return 0, len(value)


@pytest.mark.parametrize('value', PROMPTS)
def test_a_quoted_prompt_is_a_prompt(value: str) -> None:
    assert is_prompt(value, *inside(value))


@pytest.mark.parametrize('value', PROMPTS)
def test_a_quoted_prompt_inside_a_longer_text_is_a_prompt(value: str) -> None:
    text = 'x = input(' + value + ') y'
    start, end = inside(value)
    assert is_prompt(text, 10 + start, 10 + end)


def test_a_value_that_ends_at_a_quote_is_quoted_whatever_follows_it() -> None:
    assert is_prompt('"Password: "x', 1, 11)


@pytest.mark.parametrize('value', NOT_PROMPTS)
def test_a_value_outside_the_bound_is_no_prompt(value: str) -> None:
    assert not is_prompt(value, *inside(value))


@pytest.mark.parametrize(
    ('text', 'start', 'end'),
    [
        ('"Password: "', 0, 11),
        ('"Password: "', 1, 12),
        ('"Password: "', 2, 11),
        ('"Password: "', 1, 10),
        ('x = input("Password: ") y', 10, 21),
        ('x = input("Password: ") y', 11, 22),
        ('x = input("Password: ") y', 12, 21),
        ('x = input("Password: ") y', 11, 20),
    ],
)
def test_a_range_wider_or_narrower_than_the_inside_is_no_prompt(text: str, start: int, end: int) -> None:
    assert not is_prompt(text, start, end)


def test_a_value_that_is_the_whole_text_is_no_prompt() -> None:
    assert not is_prompt('Password: ', 0, 10)


def test_the_last_character_of_the_text_is_never_read_as_the_one_before_the_range() -> None:
    assert not is_prompt('Password: "', 0, 10)


@pytest.mark.parametrize(('text', 'start', 'end'), [('x Password:  y', 2, 12), ('|Password: |', 1, 11)])
def test_a_range_between_two_equal_characters_that_are_no_quote_is_no_prompt(text: str, start: int, end: int) -> None:
    assert not is_prompt(text, start, end)


@pytest.mark.parametrize('quote', ['"', "'", '`'])
def test_each_quote_kind_opens_and_closes_a_prompt(quote: str) -> None:
    assert is_prompt(quote + 'Password: ' + quote, 1, 11)


@pytest.mark.parametrize(
    ('text', 'end'),
    [
        ('"Password: \'', 11),
        ('\'Password: "', 11),
        ('"Password: )', 11),
        ('"Password: \'', 12),
        ('\'Password: "', 12),
        ('"Password: )', 12),
    ],
)
def test_two_unequal_marks_around_the_range_make_no_prompt(text: str, end: int) -> None:
    assert not is_prompt(text, 1, end)


@pytest.mark.parametrize(('text', 'start', 'end'), [('"Password: ', 1, 11), ('Password: "', 0, 10), ('x Password: "', 2, 12)])
def test_a_missing_closer_or_opener_makes_no_prompt(text: str, start: int, end: int) -> None:
    assert not is_prompt(text, start, end)


@pytest.mark.parametrize(('opener', 'closer'), [('\u201c', '\u201d'), ('\u2018', '\u2019'), ('\u00ab', '\u00bb')])
def test_curly_quotes_and_guillemets_make_no_prompt(opener: str, closer: str) -> None:
    assert not is_prompt(opener + 'Password: ' + closer, 1, 11)


@pytest.mark.parametrize('words', ['Password: ', 'Enter password: ', 'Enter the new password: '])
def test_one_two_and_four_words_make_a_prompt(words: str) -> None:
    assert is_prompt('"' + words + '"', 1, 1 + len(words))


@pytest.mark.parametrize('words', ['PASSWORD: ', 'Пароль: ', 'κωδικός: ', '密码: '])
def test_a_capital_run_and_another_alphabet_make_a_prompt(words: str) -> None:
    assert is_prompt('"' + words + '"', 1, 1 + len(words))


def test_a_letter_written_as_a_base_letter_and_a_combining_mark_makes_no_prompt() -> None:
    assert not is_prompt('"' + COMBINED + '"', 1, 1 + len(COMBINED))


@pytest.mark.parametrize('mark', ['2', '%', '(', '-', '_', '{', '[', "'"])
def test_a_digit_or_a_mark_inside_makes_no_prompt(mark: str) -> None:
    words = 'Pass' + mark + 'word: '
    assert not is_prompt('"' + words + '"', 1, 1 + len(words))


@pytest.mark.parametrize(('gap', 'prompt'), [(' ', True), ('  ', False), ('\t', False), ('\u00a0', False), ('\n', False)])
def test_only_one_blank_joins_two_words(gap: str, prompt: bool) -> None:
    words = 'Enter' + gap + 'password: '
    assert is_prompt('"' + words + '"', 1, 1 + len(words)) is prompt


def test_a_blank_before_the_colon_makes_no_prompt() -> None:
    assert not is_prompt('"Password : "', 1, 12)


@pytest.mark.parametrize(('ending', 'prompt'), [(' ', True), ('', False), ('  ', False), ('\t', False), ('\u00a0', False)])
def test_exactly_one_blank_ends_a_prompt_after_its_colon(ending: str, prompt: bool) -> None:
    words = 'Password:' + ending
    assert is_prompt('"' + words + '"', 1, 1 + len(words)) is prompt


@pytest.mark.parametrize('words', [' Password: ', ': ', ':Password: '])
def test_a_value_that_opens_with_a_blank_or_a_colon_is_no_prompt(words: str) -> None:
    assert not is_prompt('"' + words + '"', 1, 1 + len(words))


@pytest.mark.parametrize('value', PROMPTS)
def test_the_value_shape_test_rejects_a_quoted_prompt(value: str) -> None:
    view = TextView(value)
    start, end = inside(value)
    assert not has_value_shape(view.text, start, end, min_length=1, forms=builtin_written_forms(), inert=DEFAULT_INERT_VALUES)
    assert not view.is_value_shaped(start, end, min_length=1, forms=builtin_written_forms())


@pytest.mark.parametrize('value', NOT_PROMPTS)
def test_the_value_shape_test_keeps_a_value_outside_the_bound(value: str) -> None:
    view = TextView(value)
    start, end = inside(value)
    assert has_value_shape(view.text, start, end, min_length=1, forms=builtin_written_forms(), inert=DEFAULT_INERT_VALUES)
    assert view.is_value_shaped(start, end, min_length=1, forms=builtin_written_forms())

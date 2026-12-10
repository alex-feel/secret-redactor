"""Tests of how a parameter name of several words is read when it runs into replaced text."""

import re
import time

import pytest

from secret_redactor.stages._connection import _word_end
from secret_redactor.stages._connection import equals_behind_replaced_text


def equals_behind(text: str) -> str | None:
    """Read a parameter name that runs from the first `;` into the first `#` run, each `#` run standing for replaced text.

    Returns:
        The rest of the text from the `=` the name could reach behind the replaced text, or `None`.
    """
    replaced = {match.start(): match.end() for match in re.finditer('#+', text)}
    start = text.index(';') + 1
    cut = min(offset for offset in replaced if offset >= start)
    equals = equals_behind_replaced_text(text, start, cut, replaced)
    return None if equals is None else text[equals:]


@pytest.mark.parametrize(
    'text',
    [
        'X;h ## Source=v',
        'X;## Source=v',
        'X;h ## Info Source=v',
        'X;h ## ## Source=v',
        'X;h So## Source=v',
        'X;h ##ab Source=v',
        'X;h ##ab## Source=v',
        'X;h ## Ab## Source=v',
        'X;h ## ##b Source=v',
        'X;A B ## Source=v',
        'X;A ## C Source=v;more=1',
        'X;_a## Source=v',
    ],
)
def test_a_parameter_name_could_go_on_behind_replaced_text_to_a_capitalized_word_and_its_equals_sign(text: str) -> None:
    assert equals_behind(text) == text[text.index('Source=') + len('Source') :]


@pytest.mark.parametrize(
    'text',
    [
        'X;h ## info Source=v',
        'X;h ## ab## Source=v',
        'X;h ## 1a Source=v',
        'X;h ## _a Source=v',
        'X;A B C ## Source=v',
        'X;A B ## Info Source=v',
        'X;A ## ## ## Source=v',
        'X;h ##  Source=v',
        'X;h ## Source =v',
        'X;h ## Source',
        'X;h ##=v Source=v',
        'X;h ##, Source=v',
        'X;h ##\nSource=v',
        'X;h lo## Source=v',
        'X;persist security ## Info=v',
        'X;User ID=## Source=v',
        'X; h ## Source=v',
        'X;h ## So-urce;x=v',
    ],
)
def test_a_name_goes_on_behind_replaced_text_only_by_the_name_grammar(text: str) -> None:
    assert equals_behind(text) is None


def test_the_word_after_replaced_text_ends_where_the_next_word_starts() -> None:
    text = 'X;h ## Info Data Source=v'

    assert equals_behind(text) is None
    assert equals_behind(text.replace('Info ', '')) == '=v'


def test_reading_behind_many_runs_of_replaced_text_stays_linear() -> None:
    text = 'X;h ' + '##a' * 200_000 + ' Source=v'
    started = time.perf_counter()
    assert equals_behind(text) == '=v'
    assert time.perf_counter() - started < 5


WORDY = 'Redactedapi keyNo1x'
"""Replaced text made of word characters with a space among them, as a placeholder form may render a kind word."""


def fill(template: str, replaced_text: str = WORDY) -> tuple[str, dict[int, int]]:
    """Put replaced text into every `{}` of a template.

    Returns:
        The text, and the start of every stretch of replaced text in it with its end.
    """
    first, *rest = template.split('{}')
    text = first
    replaced: dict[int, int] = {}
    for part in rest:
        replaced[len(text)] = len(text) + len(replaced_text)
        text += replaced_text + part
    return text, replaced


def equals_behind_filled(template: str, replaced_text: str = WORDY) -> str | None:
    """Read a parameter name that runs from the first `;` into the first replaced text put into a template.

    Returns:
        The rest of the text from the `=` the name could reach behind the replaced text, or `None`.
    """
    text, replaced = fill(template, replaced_text)
    start = text.index(';') + 1
    cut = min(offset for offset in replaced if offset >= start)
    equals = equals_behind_replaced_text(text, start, cut, replaced)
    return None if equals is None else text[equals:]


@pytest.mark.parametrize(
    'template',
    [
        'X;h {} Source=v',
        'X;{} Source=v',
        'X;h So{} Source=v',
        'X;h {}ab Source=v',
        'X;h {}ab{} Source=v',
        'X;h {} {} Source=v',
        'X;h {} Ab{} Source=v',
        'X;h {} Info Source=v',
    ],
)
def test_replaced_text_whose_own_text_holds_word_characters_and_a_space_counts_as_one_word(template: str) -> None:
    assert equals_behind_filled(template) == '=v'


@pytest.mark.parametrize(
    'template',
    [
        'X;h {} info Source=v',
        'X;h {} ab{} Source=v',
        'X;A B {} Info Source=v',
        'X;A {} {} {} Source=v',
        'X;h {} Source',
        'X;h {}, Source=v',
    ],
)
def test_replaced_text_whose_own_text_holds_word_characters_and_a_space_follows_the_name_grammar(template: str) -> None:
    assert equals_behind_filled(template) is None


def test_no_character_inside_replaced_text_is_read_as_a_space_a_capital_letter_or_an_equals_sign() -> None:
    assert equals_behind_filled('X;h {} Source=v', 'Ra Bc=d') == '=v'
    assert equals_behind_filled('X;h {} info=v', 'Ra Bc=d') is None


@pytest.mark.parametrize(
    ('template', 'start', 'rest'),
    [
        ('{} Source=v', 0, ' Source=v'),
        ('ab{}cd ef', 0, ' ef'),
        ('ab{}cd{}e=f', 0, '=f'),
        ('{}{} x', 0, ' x'),
        ('ab{}', 0, ''),
        ('a b{}c', 2, ''),
    ],
)
def test_a_word_ends_past_its_word_characters_and_replaced_text_whatever_the_replaced_text_holds(
    template: str, start: int, rest: str
) -> None:
    text, replaced = fill(template)

    assert text[_word_end(text, start, replaced) :] == rest


def test_reading_behind_many_runs_of_replaced_text_of_word_characters_stays_linear() -> None:
    template = 'X;h ' + '{}a' * 100_000 + ' Source=v'
    started = time.perf_counter()
    assert equals_behind_filled(template) == '=v'
    assert time.perf_counter() - started < 5

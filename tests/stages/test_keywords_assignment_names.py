"""Tests of the name of an assignment after a naming phrase, which `Keywords` reads as the assignment reading and the
connection-string reading do.
"""

import random
import string

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import PlaceholderFormat
from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._naming_values import NamingValues
from secret_redactor.stages._text import TextView
from secret_redactor.stages._written_forms import builtin_written_forms
from tests.stages import russian


def found(text: str, stage: Keywords | None = None) -> list[tuple[str, str]]:
    return [(text[span.start : span.end], span.kind) for span in (stage or Keywords()).detect(text)]


NAME_RNG = random.Random(43)
SHORT = synth.random_string(NAME_RNG, string.ascii_letters, 6) + '7'
"""Seven letters and digits: shorter than `min_length`, and as long as it with the `;` behind it."""
NAMED = synth.random_string(NAME_RNG, synth.ALNUM, 11) + '7'
"""Twelve letters and digits, reported with or without the `;` behind them."""
ASSIGNMENT_SEPARATORS = ['=', ': ', ':=', ' := ', ' = ']


@pytest.mark.parametrize('separator', ASSIGNMENT_SEPARATORS)
@pytest.mark.parametrize(
    ('phrase', 'kind'),
    [
        ('access token', Kind.TOKEN),
        ('api key', Kind.API_KEY),
        ('Access Token', Kind.TOKEN),
        ('client secret', Kind.SECRET),
        (russian.ACCESS_KEY, Kind.API_KEY),
    ],
)
def test_after_a_semicolon_a_naming_phrase_reads_as_after_a_space(phrase: str, kind: Kind, separator: str) -> None:
    after_a_space = found(f'abc {phrase}{separator}{SHORT};')

    assert found(f'abc;{phrase}{separator}{SHORT};') == after_a_space == [(f'{SHORT};', kind)]


@pytest.mark.parametrize('separator', ASSIGNMENT_SEPARATORS)
@pytest.mark.parametrize(('word', 'kind'), [('token', Kind.TOKEN), (russian.PASSWORD, Kind.PASSWORD)])
def test_a_name_of_one_word_after_a_semicolon_keeps_its_connection_string_reading(
    word: str, kind: Kind, separator: str
) -> None:
    assert found(f'Server=db.example.com;{word}{separator}{NAMED};') == [(NAMED, kind)]
    assert found(f'abc;{word}{separator}{SHORT};') == []
    assert found(f'abc {word}{separator}{SHORT};') == [(f'{SHORT};', kind)]


def test_a_separator_with_no_word_glued_to_it_names_no_connection_string_parameter() -> None:
    assert found(f'password for the x; = {NAMED};') == [(f'{NAMED};', Kind.PASSWORD)]


def test_a_placeholder_ends_the_name_glued_to_a_separator() -> None:
    form = PlaceholderFormat('<{kind} {n}-')
    text = f'x <token 1-password={NAMED};'
    values = NamingValues(NamingWords.builtin(), max_gap=40, min_length=8, forms=builtin_written_forms()).find(
        TextView(text, form)
    )

    assert [text[value.start : value.end] for value in values] == [NAMED]


@pytest.mark.parametrize(
    'template',
    [
        'Server=db.example.com;User Password={v};',
        ';password={v};',
        'host=db.example.com user password={v};',
        'host=db.example.com password={v};',
        'Server=db.example.com;Pwd={v};',
    ],
)
def test_the_connection_string_password_names_keep_their_reading(template: str) -> None:
    assert found(template.format(v=NAMED)) == [(NAMED, Kind.PASSWORD)]


@pytest.mark.parametrize('lead', [';', ' '])
@pytest.mark.parametrize('separator', ['=', ': ', ':=', ' := '])
@pytest.mark.parametrize(
    ('phrase', 'name'),
    [
        ('access token', 'token'),
        ('token', 'token'),
        ('api key', 'key'),
        ('password', 'password'),
        ('db-token', 'db-token'),
        ('db.password', 'db.password'),
        ('password for db;pin', 'pin'),
    ],
)
def test_keywords_reads_the_value_of_an_assignment_as_the_assignment_reading_does(
    lead: str, separator: str, phrase: str, name: str
) -> None:
    text = f'Server=db.example.com{lead}{phrase}{separator}{NAMED};'
    view = TextView(text)

    values = [text[slice(*item.value)] for item in assignments(view) if text[slice(*item.name)] == name]

    assert [value for value, _ in found(text)] == values
    assert values[0] in {NAMED, f'{NAMED};'}

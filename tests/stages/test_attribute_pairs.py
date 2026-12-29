"""Tests of the `key="NAME" value="VALUE"` attribute pair of an XML element as an assignment, and of its names."""

import random

import pytest

from benchmark import synth
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._assignments import attribute_names
from secret_redactor.stages._text import TextView

NAME = 'ClearText' + 'Password'
VALUE = synth.random_string(random.Random(20261222), synth.ALNUM, 20)
FIRST_LINE = synth.random_string(random.Random(1), synth.ALNUM, 10)
SECOND_LINE = synth.random_string(random.Random(2), synth.ALNUM, 10)
HIDDEN = PlaceholderFormat('hidden_{kind}_{n}_')
"""A placeholder form made of name characters, so a placeholder can stand where a name or a value does."""


def view_of(text: str, placeholder: PlaceholderFormat | None) -> TextView:
    return TextView(text) if placeholder is None else TextView(text, placeholder)


def assigned(text: str, placeholder: PlaceholderFormat | None = None) -> list[tuple[str, str]]:
    return [(text[slice(*item.name)], text[slice(*item.value)]) for item in assignments(view_of(text, placeholder))]


def quoted_names(text: str, placeholder: PlaceholderFormat | None = None) -> list[str]:
    """Return the assignment names that stand between quotes, as the name of a pair does.

    Returns:
        The names.
    """
    return [
        text[start:end]
        for start, end in (item.name for item in assignments(view_of(text, placeholder)))
        if text[start - 1 : start] in {'"', "'"} and text[end : end + 1] in {'"', "'"}
    ]


def names(text: str, placeholder: PlaceholderFormat | None = None) -> list[str]:
    return [text[start:end] for start, end in attribute_names(view_of(text, placeholder))]


@pytest.mark.parametrize(
    'text',
    [
        f'<add key="{NAME}" value="{VALUE}" />',
        f"<add key='{NAME}' value='{VALUE}' />",
        f'<add key = "{NAME}" value = "{VALUE}" />',
        f'<add key="{NAME}"\n     value="{VALUE}" />',
        f'<add key="{NAME}"\r\n   value="{VALUE}" />',
        f'<add key="{NAME}"\tvalue="{VALUE}" />',
        f'<setting key="{NAME}" value="{VALUE}"/>',
        f'key="{NAME}" value="{VALUE}"',
        f'<!-- <add key="{NAME}" value="{VALUE}" /> -->',
        f'<add key="{NAME}" value=\'{VALUE}\' />',
        f'<add key=\'{NAME}\' value="{VALUE}" />',
        f'<add app.key="{NAME}" value="{VALUE}" />',
    ],
)
def test_the_pair_is_an_assignment_of_the_name_with_the_value_without_its_quotes(text: str) -> None:
    assert (NAME, VALUE) in assigned(text)
    assert names(text) == [NAME]


def test_a_quoted_value_with_blanks_is_read_whole() -> None:
    text = f'<add key="{NAME}" value="correct horse battery staple" />'

    assert (NAME, 'correct horse battery staple') in assigned(text)


def test_of_a_value_written_over_two_lines_the_first_line_is_read() -> None:
    text = f'<add key="{NAME}" value="{FIRST_LINE}\n{SECOND_LINE}" />'

    assert (NAME, FIRST_LINE) in assigned(text)


def test_the_words_key_and_value_stay_assignments_of_their_own() -> None:
    text = f'<add key="{NAME}" value="{VALUE}" />'

    assert assigned(text) == [('key', NAME), (NAME, VALUE), ('value', VALUE)]


@pytest.mark.parametrize('value', ['', '[redacted password 1]'])
def test_an_empty_or_placeholder_value_gives_no_assignment_of_the_name_and_keeps_the_name(value: str) -> None:
    text = f'<add key="{NAME}" value="{value}" />'

    assert quoted_names(text) == []
    assert ('key', NAME) in assigned(text)
    assert names(text) == [NAME]


def test_the_names_of_two_pairs_come_in_text_order() -> None:
    text = f'<add key="Username" value="dev" />\n<add key="{NAME}" value="" />'

    assert names(text) == ['Username', NAME]


@pytest.mark.parametrize(
    'text',
    [
        f'<add value="{VALUE}" key="{NAME}" />',
        f'<add data-key="{NAME}" value="{VALUE}" />',
        f'<add apikey="{NAME}" value="{VALUE}" />',
        f'<add key="{NAME}" id="x" value="{VALUE}" />',
        f'<add key="{NAME}"value="{VALUE}" />',
        f'<add key="" value="{VALUE}" />',
        f'<add key="1{NAME}" value="{VALUE}" />',
        f'<add key="Movies:Service{NAME}" value="{VALUE}" />',
        f'<add key="{NAME}é" value="{VALUE}" />',
        f'<add key="Пароль" value="{VALUE}" />',
        f'<add key="{NAME}\' value="{VALUE}" />',
    ],
)
def test_no_pair_is_read_outside_its_form(text: str) -> None:
    assert ('value', VALUE) in assigned(text) or ('Value', VALUE) in assigned(text) or 'value=' + VALUE in text
    assert quoted_names(text) == []
    assert names(text) == []


@pytest.mark.parametrize(
    'text',
    [
        f'<add name="{NAME}" value="{VALUE}" />',
        f'<add x:key="{NAME}" value="{VALUE}" />',
        f'<add KEY="{NAME}" value="{VALUE}" />',
        f'<add key="{NAME}" Value="{VALUE}" />',
        f'<add key="{NAME}" value={VALUE} />',
    ],
)
def test_a_pair_of_fields_outside_the_attribute_form_is_an_assignment_and_gives_no_attribute_name(text: str) -> None:
    assert (NAME, VALUE) in assigned(text)
    assert names(text) == []


def test_a_pair_whose_name_is_a_placeholder_gives_no_assignment_and_no_name() -> None:
    text = f'<add key="hidden_password_1_" value="{VALUE}" />'

    assert quoted_names(text, HIDDEN) == []
    assert ('value', VALUE) in assigned(text, HIDDEN)
    assert names(text, HIDDEN) == []


def test_a_pair_whose_value_is_a_placeholder_gives_its_name_and_no_assignment() -> None:
    text = f'<add key="{NAME}" value="hidden_password_2_" />'

    assert quoted_names(text, HIDDEN) == []
    assert names(text, HIDDEN) == [NAME]

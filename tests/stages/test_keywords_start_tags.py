"""Tests of how `Keywords` passes over an HTML start tag that stands after a naming word on the same line."""

import pytest

from secret_redactor import Kind
from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords
from secret_redactor.stages._naming_values import DEFAULT_MAX_GAP
from secret_redactor.stages._naming_values import DEFAULT_MIN_LENGTH
from secret_redactor.stages._naming_values import NamingValues
from secret_redactor.stages._text import TextView
from secret_redactor.stages._written_forms import builtin_written_forms

TOK = 'a8F3kQ9z' + 'L2mX7pW4'
"""Sixteen letters and digits, as a token is written."""
PW = 'Xk9#mPq2' + 'vL7wQ'
"""A generated password with a mark."""
GREEN = 'color: #1a7f37; font-weight: 600'
STYLE = 'color: #1a7f37'
LONG = 'x y ' * 125
"""A quoted attribute value of 500 characters."""
UNQUOTED = 'a1' * 250
"""An unquoted attribute value of 500 characters."""
MEGABYTE = 1 << 20


def found(text: str) -> list[str]:
    return [text[span.start : span.end] for span in Keywords().detect(text)]


def cell(tag: str) -> str:
    return f'| Token | {tag}x</span> |'


@pytest.mark.parametrize(
    'text',
    [
        f'| Token | <span style="{GREEN}">active</span> |',
        f"| Token | <span style='{STYLE}'>ok</span> |",
        '| Token | <span style=color:#1a7f37>ok</span> |',
        '| API key | <td align="center" style="width: 120px">v2</td> |',
        '| Token | <input disabled class="status-badge status-ok"> |',
        '| Token | <img alt="status badge ok" /> |',
        f'| Token | <SPAN STYLE="{GREEN}">active</SPAN> |',
        '| Token | <h2 class="status-badge status-ok">x</h2> |',
        '| Token | <span title="step 2 > step 3: done">x</span> |',
        f'The secret store is <span style="{GREEN}">healthy</span> today.',
        f'Token: <span style="{GREEN}">active</span>',
    ],
)
def test_a_start_tag_after_a_naming_word_is_passed_over(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    'tag',
    [
        '<span' + ' ' * 8 + f'style="{STYLE}">',
        '<span style' + ' ' * 8 + f'="{STYLE}">',
        '<span style=' + ' ' * 8 + f'"{STYLE}">',
        f'<span\tstyle="{STYLE}">',
        f'<span title="{LONG}">',
        f"<span title='{LONG}'>",
        f'<span title={UNQUOTED}>',
        f'<status-badge style="{STYLE}">',
        f'<span :style="{STYLE}">',
        f'<span _style="{STYLE}">',
        f'<span v-bind:style.camel="{STYLE}">',
    ],
)
def test_a_start_tag_within_its_bounds_is_passed_over(tag: str) -> None:
    assert found(cell(tag)) == []


def test_a_last_attribute_name_of_sixty_one_characters_is_passed_over() -> None:
    assert found(f'token <a b="{STYLE}" ' + 'c' * 61 + '>') == []


def test_a_start_tag_glued_to_the_word_before_it_is_passed_over() -> None:
    assert found('token a<b c="' + TOK + '">') == []


def test_the_search_goes_on_past_a_tag_whose_value_ended_it() -> None:
    assert found('API token <img src="https://example.com/a.png"> "' + TOK + '"') == [TOK]


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'token {TOK} <span style="{GREEN}">x</span>', TOK),
        ('Token: <textarea class="status-badge status-ok">x</textarea>', '<textarea'),
        (f'Token: <code>{TOK}</code>', f'<code>{TOK}</code>'),
        (f'<input type="password" value="{PW}">', PW),
        (f'token <input name="password" value="{PW}">', PW),
        ('| Token | <span style="color: #1a7f37; font-weight: 600"', GREEN),
        ('| Token | <span style="color: #1a7f37;\nfont-weight: 600">x</span> |', '#1a7f37;'),
        (f'token </span> "{TOK}"', TOK),
        (f'token <!-- note --> "{TOK}"', TOK),
        (f'token <your api key> "{TOK}"', TOK),
        (f'token a < b "{TOK}"', TOK),
    ],
)
def test_what_is_no_start_tag_after_the_naming_word_or_stands_before_it_is_read_as_before(text: str, value: str) -> None:
    assert found(text) == [value]


@pytest.mark.parametrize(
    ('tag', 'value'),
    [
        ('<span' + ' ' * 9 + f'style="{STYLE}">', STYLE),
        ('<span style' + ' ' * 9 + f'="{STYLE}">', STYLE),
        ('<span style=' + ' ' * 9 + f'"{STYLE}">', STYLE),
        (f'<span title="{LONG}x">', f'{LONG}x'),
        (f"<span title='{LONG}x'>", f'{LONG}x'),
        (f'<span title={UNQUOTED}a>', f'{UNQUOTED}a>x</span>'),
        (f'<2a style="{STYLE}">', STYLE),
        (f'<span @style="{STYLE}">', STYLE),
        ('<span style=color=#1a7f37;x>', 'color=#1a7f37;x>x</span>'),
        (f'<span style=`{STYLE}`>', STYLE),
    ],
)
def test_a_tag_outside_the_bounds_keeps_its_reading(tag: str, value: str) -> None:
    assert found(cell(tag)) == [value]


def test_a_last_attribute_name_of_sixty_two_characters_keeps_the_reading() -> None:
    assert found(f'token <a b="{STYLE}" ' + 'c' * 62 + '>') == [STYLE]


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('token <div class="container"> see `the setup guide` </div>', 'the setup guide'),
        ('api_key VARCHAR(64) is set by `the caller id` here', 'the caller id'),
        ('api_key VARCHAR(64) is `' + TOK + '` here', TOK),
    ],
)
def test_a_value_after_a_passed_tag_or_a_rejected_column_type_is_read(text: str, value: str) -> None:
    assert found(text) == [value]


def test_a_naming_word_inside_a_tag_gives_its_kind_to_the_value_it_names() -> None:
    text = 'token <add key="Main" value="' + TOK + '"/>'

    assert [(text[span.start : span.end], span.kind) for span in Keywords().detect(text)] == [(TOK, Kind.SECRET)]


@pytest.mark.parametrize(
    'text',
    [
        'token <a b="c"> ' * (MEGABYTE // 16),
        'token <a b="' * (MEGABYTE // 12),
        'token <a' + ' x="token <a"' * (MEGABYTE // 13) + '>',
    ],
    ids=['closed-tags', 'open-values', 'one-open-tag'],
)
def test_the_search_finishes_on_a_megabyte_of_tags(text: str) -> None:
    search = NamingValues(
        NamingWords.builtin(), max_gap=DEFAULT_MAX_GAP, min_length=DEFAULT_MIN_LENGTH, forms=builtin_written_forms()
    )

    assert all(value.end <= len(text) for value in search.find(TextView(text)))

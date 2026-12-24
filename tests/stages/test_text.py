"""Tests of the text scanning that the built-in deterministic stages share."""

from itertools import pairwise

import pytest
from hypothesis import given
from hypothesis import strategies as st

from secret_redactor._intervals import Interval
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor.stages._marks import strip_trailing_mark
from secret_redactor.stages._text import TextView
from secret_redactor.stages._written_forms import builtin_written_forms
from tests.stages.text_reading import PLACEHOLDER
from tests.stages.text_reading import interval_of
from tests.stages.text_reading import texts

# The token scan


def test_tokens_are_runs_between_whitespace_backticks_and_quotes() -> None:
    text = 'run `make` with "a b"\tand \'c\'\nnext'

    assert texts(text, TextView(text).tokens) == ['run', 'make', 'with', 'a', 'b', 'and', 'c', 'next']


def test_tokens_keep_punctuation_and_angle_brackets() -> None:
    text = 'pass <a>b(c)!d;e&f=g:h, end.'

    assert texts(text, TextView(text).tokens) == ['pass', '<a>b(c)!d;e&f=g:h,', 'end.']


def test_unicode_whitespace_ends_a_token() -> None:
    text = 'left\u00a0right\u2003end'

    assert texts(text, TextView(text).tokens) == ['left', 'right', 'end']


def test_placeholders_are_hard_delimiters_of_tokens() -> None:
    text = f'ab{PLACEHOLDER}cd {PLACEHOLDER}'
    view = TextView(text)

    assert texts(text, view.tokens) == ['ab', 'cd']
    assert view.placeholders == (interval_of(text, PLACEHOLDER), interval_of(text, PLACEHOLDER, 1))


def test_back_to_back_placeholders_leave_no_token() -> None:
    text = PLACEHOLDER * 3

    assert TextView(text).tokens == ()


def test_tokens_use_the_configured_placeholder_form() -> None:
    form = PlaceholderFormat('<<{kind}#{n}>>')
    text = 'a<<token#2>>b [redacted token 1]'

    assert texts(text, TextView(text, form).tokens) == ['a', 'b', '[redacted', 'token', '1]']


def test_token_end_stops_at_a_delimiter_or_a_placeholder() -> None:
    text = f'abc def gh{PLACEHOLDER}'
    view = TextView(text)

    assert view.token_end(0) == 3
    assert view.token_end(1) == 3
    assert view.token_end(3) == 3
    assert view.token_end(8) == 10
    assert view.token_end(9) == 10
    assert view.token_end(10) == 10
    assert view.token_end(15) == 15
    assert view.token_end(len(text) - 1) == len(text) - 1
    assert view.token_end(len(text)) == len(text)


def test_command_start_is_the_line_start_without_continuations() -> None:
    text = 'one\ntwo\n\nthree'
    view = TextView(text)

    assert [view.command_start(offset) for offset in (0, 2, 3, 4, 6, 8, 9, 12, len(text))] == [0, 0, 0, 4, 4, 8, 9, 9, 9]


def test_command_start_follows_backslash_continuations() -> None:
    text = 'a \\\nb \\\r\nc\nd \\ \ne\\'
    view = TextView(text)

    assert view.command_start(text.index('c')) == 0
    assert view.command_start(text.index('d')) == text.index('d')
    assert view.command_start(text.index('e')) == text.index('e')
    assert view.command_start(len(text)) == text.index('e')
    assert TextView('\\\nx').command_start(2) == 0


# Placeholder lookups


def test_touches_placeholder_counts_overlap_and_adjacency() -> None:
    text = f'ab {PLACEHOLDER} cd'
    view = TextView(text)
    start, end = interval_of(text, PLACEHOLDER)

    assert view.touches_placeholder(0, start)
    assert view.touches_placeholder(end, end + 2)
    assert view.touches_placeholder(start + 2, start + 4)
    assert not view.touches_placeholder(0, start - 1)
    assert not view.touches_placeholder(end + 1, end + 3)


def test_overlaps_placeholder_ignores_adjacency() -> None:
    text = f'ab {PLACEHOLDER} cd'
    view = TextView(text)
    start, end = interval_of(text, PLACEHOLDER)

    assert not view.overlaps_placeholder(0, start)
    assert not view.overlaps_placeholder(end, end + 2)
    assert view.overlaps_placeholder(start - 1, start + 1)
    assert view.overlaps_placeholder(end - 1, end + 1)


def test_a_text_without_placeholders_touches_none() -> None:
    view = TextView('plain text')

    assert not view.touches_placeholder(0, 5)
    assert not view.overlaps_placeholder(0, 5)


# The value end


def test_unquoted_value_runs_to_whitespace_backtick_or_quote() -> None:
    text = 'k=abc def k=ghi`x k=jkl"y'
    view = TextView(text)

    assert view.value_at(2) == (2, 5)
    assert texts(text, [view.value_at(12)]) == ['ghi']
    assert texts(text, [view.value_at(20)]) == ['jkl']


def test_unquoted_value_keeps_inner_punctuation() -> None:
    text = 'k=a&b;c=d<e>/f:g.'

    assert texts(text, [TextView(text).value_at(2)]) == ['a&b;c=d<e>/f:g.']


def test_quoted_value_runs_to_its_closing_quote_across_spaces() -> None:
    for quote in '"\'`':
        text = f'k={quote}a b;c{quote} rest'

        assert texts(text, [TextView(text).value_at(2)]) == ['a b;c']


def test_quoted_value_is_empty_when_the_quotes_hold_nothing() -> None:
    text = 'k="" rest'

    assert TextView(text).value_at(2) == (3, 3)


def test_unclosed_quote_reads_the_value_unquoted() -> None:
    text = 'k="abc def'

    assert texts(text, [TextView(text).value_at(2)]) == ['abc']


def test_quoted_value_never_crosses_a_line_break() -> None:
    text = 'k="abc\nnext" more'

    assert texts(text, [TextView(text).value_at(2)]) == ['abc']


def test_parameter_value_ends_only_before_the_next_parameter() -> None:
    text = 'Server=db;Password=p&ss;w0rd&x;Database=main&Mode=ro'
    view = TextView(text)
    start = text.index('p&ss')

    assert texts(text, [view.value_at(start, parameters=True)]) == ['p&ss;w0rd&x']
    assert texts(text, [view.value_at(start)]) == ['p&ss;w0rd&x;Database=main&Mode=ro']


def test_parameter_value_needs_a_name_and_equals_sign_to_end() -> None:
    text = 'pwd=a;b;-c=d;e f'

    assert texts(text, [TextView(text).value_at(4, parameters=True)]) == ['a;b;-c=d;e']


def test_value_stops_at_a_placeholder() -> None:
    text = f'k=abc{PLACEHOLDER}def'

    assert texts(text, [TextView(text).value_at(2)]) == ['abc']


def test_quoted_value_stops_at_a_placeholder_inside_the_quotes() -> None:
    text = f'k="abc{PLACEHOLDER}def" more'

    assert texts(text, [TextView(text).value_at(2)]) == ['abc']


def test_value_at_a_placeholder_is_empty() -> None:
    text = f'k={PLACEHOLDER}rest'
    view = TextView(text)

    assert view.value_at(2) == (2, 2)
    assert view.value_at(5) == (5, 5)


def test_value_at_a_quote_inside_a_placeholder_is_empty() -> None:
    form = PlaceholderFormat('<<"{kind} {n}>>')
    text = f'k={form.render("token", 1)} "rest" more'
    quote = text.index('"')

    assert TextView(text, form).value_at(quote) == (quote, quote)


def test_value_at_the_end_of_the_text_is_empty() -> None:
    text = 'k='

    assert TextView(text).value_at(2) == (2, 2)


# Linear time on hostile inputs

MEGABYTE = 1 << 20


@pytest.mark.parametrize(
    'unit',
    [
        'a',
        'a=',
        'x://',
        'k="a ',
        '[',
        '](',
        ';a',
        '@:',
        PLACEHOLDER,
        '(',
        '-a',
        '/a',
        'n=s://h;',
        'n=s://a:b/;',
        'n=s://a:b/@;',
        'n=s://a:b@!/@h;',
        's://a:b@!/@h',
        's://a:b@!/@h,',
        's://a:b@!/@h;',
        'n=s://a:b/@,s://c:d/@h;',
        ',a:',
        's://a?,',
        's://a:b@h/?x=1,',
        's://a:b/@h#x;',
        's://h?n=s://a,',
        's://h?x=1,s://h&a=b,',
        's://a:b/@h?x=1;s://h&a=b,',
        'n=s://a/,s://b/;k=v;',
        ';a:/',
    ],
)
def test_every_scan_finishes_on_a_megabyte_of_repetition(unit: str) -> None:
    text = unit * (MEGABYTE // len(unit))
    view = TextView(text)
    shaped = sum(view.is_value_shaped(start, end, min_length=1, forms=builtin_written_forms()) for start, end in view.tokens)

    assert sum(end - start for start, end in view.tokens) <= len(text)
    assert shaped <= len(view.tokens)
    assert all(view.value_at(position)[1] <= len(text) for position in range(0, len(text), 4099))


# Properties

FRAGMENTS = [
    'a',
    'Z9',
    ' ',
    '\n',
    '"',
    "'",
    '`',
    '=',
    ':',
    ';',
    ',',
    '&',
    '?',
    '#',
    '@',
    '/',
    '[',
    ']',
    '(',
    ')',
    '.',
    'https://',
    'password=',
    PLACEHOLDER,
    '[redacted token 12]',
]
hostile_texts = st.lists(st.sampled_from(FRAGMENTS), max_size=40).map(''.join)


def is_normal(intervals: list[Interval] | tuple[Interval, ...]) -> bool:
    if any(start >= end for start, end in intervals):
        return False
    return all(left_end <= right_start for (_, left_end), (right_start, _) in pairwise(intervals))


def covered(intervals: list[Interval] | tuple[Interval, ...]) -> set[int]:
    return {position for start, end in intervals for position in range(start, end)}


@given(hostile_texts)
def test_tokens_cover_every_character_outside_delimiters_and_placeholders(text: str) -> None:
    view = TextView(text)
    in_placeholder = covered(view.placeholders)
    expected = {
        position
        for position, character in enumerate(text)
        if not character.isspace() and character not in '`"\'' and position not in in_placeholder
    }

    assert is_normal(view.tokens)
    assert covered(view.tokens) == expected


@given(hostile_texts)
def test_tokens_are_maximal(text: str) -> None:
    view = TextView(text)
    inside = covered(view.tokens)

    for start, end in view.tokens:
        assert start - 1 not in inside
        assert end not in inside


@given(hostile_texts, st.data())
def test_values_never_overlap_a_placeholder(text: str, data: st.DataObject) -> None:
    view = TextView(text)
    position = data.draw(st.integers(0, len(text)))
    for parameters in (False, True):
        start, end = view.value_at(position, parameters=parameters)

        assert position <= start <= end <= len(text)
        assert not view.overlaps_placeholder(start, end)


@given(hostile_texts)
def test_urls_and_their_parts_lie_inside_tokens(text: str) -> None:
    view = TextView(text)
    in_tokens = covered(view.tokens)

    for url in view.urls:
        assert set(range(url.start, url.end)) <= in_tokens
        parts = [url.scheme, *url.path]
        parts += [part for part in (url.user, url.password, url.host, url.port) if part is not None]
        for parameter in (*url.parameters, *url.query, *url.fragment_parameters):
            parts.append(parameter.name)
            if parameter.value is not None:
                parts.append(parameter.value)
        assert all(url.start <= start <= end <= url.end for start, end in parts)


@given(hostile_texts, st.data())
def test_strip_removes_at_most_one_character(text: str, data: st.DataObject) -> None:
    start = data.draw(st.integers(0, len(text)))
    end = data.draw(st.integers(start, len(text)))

    assert strip_trailing_mark(text, start, end) in {end, max(start, end - 1)}

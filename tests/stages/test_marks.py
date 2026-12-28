"""Tests of how the built-in deterministic stages read the punctuation a sentence puts after a value."""

import time

import pytest

from secret_redactor.stages._marks import bracket_closer_end
from secret_redactor.stages._marks import bracketed_core
from secret_redactor.stages._marks import changes_open_brackets
from secret_redactor.stages._marks import named_value_ends
from secret_redactor.stages._marks import sentence_tail_start
from secret_redactor.stages._marks import span_tail_start
from secret_redactor.stages._marks import strip_trailing_mark
from secret_redactor.stages._marks import strip_trailing_marks
from secret_redactor.stages._marks import trailing_mark_end
from secret_redactor.stages._open_brackets import OpenBrackets

# The trailing-mark strip


@pytest.mark.parametrize('mark', ['.', ',', ';', ':', '!', '?'])
def test_one_sentence_mark_before_whitespace_is_stripped(mark: str) -> None:
    text = f'Xy7#mQ2{mark}{mark} next'

    assert strip_trailing_mark(text, 0, 9) == 8


@pytest.mark.parametrize('closer', [')', ']', '}', '>'])
def test_an_unbalanced_closer_at_the_end_of_text_is_stripped(closer: str) -> None:
    text = f'(see Xy7#mQ2{closer}'

    assert strip_trailing_mark(text, 5, len(text)) == len(text) - 1


@pytest.mark.parametrize(('opener', 'closer'), [('(', ')'), ('[', ']'), ('{', '}'), ('<', '>')])
def test_a_balanced_closer_is_kept(opener: str, closer: str) -> None:
    text = f'Xy7{opener}mQ2{closer}'

    assert strip_trailing_mark(text, 0, len(text)) == len(text)


def test_no_mark_is_stripped_before_other_characters() -> None:
    text = 'Xy7#mQ2.`'

    assert strip_trailing_mark(text, 0, 8) == 8


def test_other_trailing_characters_are_kept() -> None:
    text = 'Xy7#mQ2# Xy7#mQ2='

    assert strip_trailing_mark(text, 0, 8) == 8
    assert strip_trailing_mark(text, 9, len(text)) == len(text)


def test_strip_of_an_empty_range_changes_nothing() -> None:
    assert strip_trailing_mark('a', 1, 1) == 1


# The trailing-mark end


def test_trailing_mark_end_prefers_the_stripped_form() -> None:
    text = 'Xy7#mQ2!vL. next'

    assert trailing_mark_end(text, 0, 11, min_length=10) == 10


def test_trailing_mark_end_keeps_the_mark_when_the_stripped_form_is_too_short() -> None:
    text = 'Xy7#mQ2!vL. next'

    assert trailing_mark_end(text, 0, 11, min_length=11) == 11


def test_trailing_mark_end_without_a_mark_is_the_end() -> None:
    text = 'Xy7#mQ2!vL next'

    assert trailing_mark_end(text, 0, 10, min_length=4) == 10


# The two-character tail: an unbalanced closer and a sentence mark, in either order


@pytest.mark.parametrize('tail', [').', '),', '].', '}!', '>?', '.)', ',]'])
def test_a_closer_and_a_mark_after_a_value_are_both_recognized(tail: str) -> None:
    text = f'Xy7#mQ2{tail} next'

    assert strip_trailing_marks(text, 0, 9) == 7
    assert strip_trailing_marks(f'Xy7#mQ2{tail}', 0, 9) == 7


@pytest.mark.parametrize('tail', ['.,', '))', ',;', ']]'])
def test_two_marks_or_two_closers_lose_one_character_only(tail: str) -> None:
    text = f'Xy7#mQ2{tail} next'

    assert strip_trailing_marks(text, 0, 9) == 8


@pytest.mark.parametrize('tail', ['.', ')', ']', ','])
def test_one_mark_or_one_closer_alone_is_stripped(tail: str) -> None:
    text = f'Xy7#mQ2{tail} next'

    assert strip_trailing_marks(text, 0, 8) == 7


@pytest.mark.parametrize(('opener', 'closer'), [('(', ')'), ('[', ']'), ('{', '}'), ('<', '>')])
def test_a_balanced_closer_before_a_mark_is_kept(opener: str, closer: str) -> None:
    text = f'f{opener}x{closer}. next'

    assert strip_trailing_marks(text, 0, 5) == 4


def test_a_mark_before_a_balanced_closer_strips_nothing() -> None:
    text = 'f(x.) next'

    assert strip_trailing_marks(text, 0, 5) == 5


@pytest.mark.parametrize('after', ['x', '`', '='])
def test_no_tail_is_stripped_before_other_characters(after: str) -> None:
    text = f'Xy7#mQ2).{after}'

    assert strip_trailing_marks(text, 0, 9) == 9


@pytest.mark.parametrize('after', ['x', '`', '"', ' ', ''])
@pytest.mark.parametrize(('tail', 'kept'), [(').', 7), ('.)', 7), ('.', 7), (')', 7), ('.,', 8), ('))', 8), ('f(x).', 11)])
def test_the_sentence_tail_start_reads_the_tail_whatever_follows_it(after: str, tail: str, kept: int) -> None:
    text = f'Xy7#mQ2{tail}{after}'

    assert sentence_tail_start(text, 0, 7 + len(tail)) == kept
    assert strip_trailing_marks(text, 0, 7 + len(tail)) == (kept if after in {' ', ''} else 7 + len(tail))


@pytest.mark.parametrize('quote', ['"', "'", '`'])
@pytest.mark.parametrize('tail', ['.', ')', ').', '.)'])
def test_a_tail_before_a_closing_quote_or_backtick_is_part_of_the_value(quote: str, tail: str) -> None:
    text = f'see {quote}Xy7#mQ2{tail}{quote} next'
    start = len('see ') + 1
    end = start + 7 + len(tail)

    assert strip_trailing_mark(text, start, end) == end
    assert strip_trailing_marks(text, start, end) == end


def test_an_empty_candidate_and_one_made_only_of_the_tail() -> None:
    assert strip_trailing_marks('a', 1, 1) == 1
    assert strip_trailing_marks('see ). next', 4, 6) == 4
    assert strip_trailing_marks('see . next', 4, 5) == 4
    assert strip_trailing_marks('see a.) next', 6, 7) == 6


# The sentence tail after a named value

VALUE = 'Xy7#mQ2w'


def ends(text: str, value: str = VALUE, *, min_length: int = 4) -> tuple[int, int, int, int]:
    """Return the value's end, `named_value_ends` and `span_tail_start` for the first occurrence of the value."""
    start = text.index(value)
    end = start + len(value)
    inert_end, span_end = named_value_ends(text, start, end, min_length=min_length)
    return end, inert_end, span_end, span_tail_start(text, start, end)


@pytest.mark.parametrize(('before', 'tail'), [('', '.'), ('«', '.'), ('«', '»'), ('«', '».'), ('«', '.»')])
def test_a_period_or_a_paired_closing_guillemet_before_more_words_is_set_aside(before: str, tail: str) -> None:
    value = VALUE + tail
    end, inert_end, span_end, tail_start = ends(f'{before}see {value} next', value)

    assert inert_end == span_end == tail_start == end - len(tail)


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        *[(f'see {VALUE}{mark} next', VALUE + mark) for mark in ',;!)'],
        (f'see {VALUE}» next', VALUE + '»'),
        (f'«x» see {VALUE}» next', VALUE + '»'),
        ('see Xy7«mQ2w» next', 'Xy7«mQ2w»'),
        (f'see "{VALUE}." next', VALUE + '.'),
        (f'see `{VALUE}.` next', VALUE + '.'),
        ('see . next', '.'),
        (f'«see\n{VALUE}» next', VALUE + '»'),
    ],
)
def test_other_marks_and_unpaired_closers_are_no_sentence_tail(text: str, value: str) -> None:
    end, inert_end, span_end, tail_start = ends(text, value, min_length=1)

    assert inert_end == span_end == tail_start == end


@pytest.mark.parametrize(('before', 'tail'), [('', '..'), ('«', '»»')])
def test_two_periods_or_two_closers_lose_one_character(before: str, tail: str) -> None:
    value = VALUE + tail
    end, inert_end, span_end, _ = ends(f'{before}see {value} next', value)

    assert inert_end == span_end == end - 1


@pytest.mark.parametrize('after', [' next', '\tnext', '  \t next'])
def test_spaces_or_tabs_and_another_character_on_the_line_end_the_span_before_the_tail(after: str) -> None:
    value = VALUE + '.'
    end, inert_end, span_end, tail_start = ends(f'see {value}{after}', value)

    assert inert_end == span_end == tail_start == end - 1


@pytest.mark.parametrize('after', ['', '\nnext', '\r\nnext', '   \nnext', '   ', ' \t'])
def test_at_the_end_of_a_line_or_of_the_text_only_the_inert_end_leaves_the_tail_out(after: str) -> None:
    value = VALUE + '.'
    end, inert_end, span_end, tail_start = ends(f'see {value}{after}', value)

    assert inert_end == end - 1
    assert span_end == tail_start == end


@pytest.mark.parametrize(('before', 'tail'), [('', '.'), ('«', '».')])
def test_the_tail_stays_whole_when_the_value_without_it_is_shorter_than_min_length(before: str, tail: str) -> None:
    value = VALUE + tail
    end, inert_end, span_end, _ = ends(f'{before}see {value} next', value, min_length=len(VALUE) + 1)

    assert inert_end == span_end == end


@pytest.mark.parametrize('assignment', ['NAME=', 'NAME = ', 'NAME:=', 'NAME\t=\t'])
def test_a_value_assigned_with_equals_keeps_its_tail(assignment: str) -> None:
    value = VALUE + '.'
    end, inert_end, span_end, tail_start = ends(f'{assignment}{value} next', value)

    assert inert_end == span_end == end
    assert tail_start == end - 1


BT = '`'
FENCE = BT * 3


@pytest.mark.parametrize(('before', 'tail'), [('', '.'), ('«', '.'), ('«', '»'), ('«', '».'), ('«', '.»')])
@pytest.mark.parametrize('after', ['', '\nnext', '\r\nnext', ' next', '\tnext', ' ', '\u00a0next'])
@pytest.mark.parametrize('run', [BT, BT * 2, FENCE])
def test_a_tail_before_closing_backticks_is_set_aside_for_the_inert_end_only(
    run: str, after: str, before: str, tail: str
) -> None:
    value = VALUE + tail
    end, inert_end, span_end, tail_start = ends(f'{before}see {value}{run}{after}', value)

    assert inert_end == end - len(tail)
    assert span_end == tail_start == end


@pytest.mark.parametrize('after', [BT + 'x', BT + '.', BT + ',', BT + ')', BT + '|', FENCE + 'x'])
def test_a_tail_before_backticks_and_another_character_is_no_tail(after: str) -> None:
    value = VALUE + '.'
    end, inert_end, span_end, tail_start = ends(f'see {value}{after}', value)

    assert inert_end == span_end == tail_start == end


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'see {BT}{VALUE}.{BT}', VALUE + '.'),
        (f'see {BT}{VALUE}.{BT} next', VALUE + '.'),
        (f'see {BT}{VALUE}.{BT * 3}', VALUE + '.'),
        (f'« see {BT}{VALUE}».{BT}', VALUE + '».'),
    ],
)
def test_a_backticked_value_keeps_its_tail_before_its_closing_backtick(text: str, value: str) -> None:
    end, inert_end, span_end, _ = ends(text, value)

    assert inert_end == span_end == end


@pytest.mark.parametrize('assignment', ['NAME=', 'NAME = ', 'NAME:='])
def test_a_value_assigned_with_equals_keeps_its_tail_before_backticks(assignment: str) -> None:
    value = VALUE + '.'
    end, inert_end, span_end, _ = ends(f'{assignment}{value}{BT}', value)

    assert inert_end == span_end == end


def test_the_tail_before_backticks_stays_whole_when_the_value_without_it_is_shorter_than_min_length() -> None:
    value = VALUE + '.'
    end, inert_end, span_end, _ = ends(f'see {value}{BT}', value, min_length=len(VALUE) + 1)

    assert inert_end == span_end == end


# The inside of a value written in brackets


@pytest.mark.parametrize(
    ('value', 'inside'),
    [
        ('(/a/b)', '/a/b'),
        ('[~/x]', '~/x'),
        ('(/a/b).', '/a/b'),
        ('(/a/b):', '/a/b'),
        ('[C:\\x\\y]!', 'C:\\x\\y'),
    ],
)
@pytest.mark.parametrize(('before', 'after'), [('', ''), ('see ', ' next')])
def test_the_inside_of_a_value_in_brackets_is_read_without_the_pair_and_one_mark(
    value: str, inside: str, before: str, after: str
) -> None:
    text = before + value + after
    start = len(before)

    core = bracketed_core(text, start, start + len(value))

    assert core is not None
    assert text[slice(*core)] == inside


@pytest.mark.parametrize(
    'value',
    [
        '{/a/b}',
        '</a/b>',
        '"/a/b"',
        "'/a/b'",
        '`/a/b`',
        'a/b)',
        '()',
        '().',
        '(/a/b):,',
        '(/a/b)x',
        '(/a/b',
        '((/a/b))',
        '(/a(b)/c)',
        '[/a]b]',
        '(/a/b]',
    ],
)
def test_a_value_that_is_not_written_in_one_bracket_pair_has_no_inside(value: str) -> None:
    assert bracketed_core(f'see {value} next', 4, 4 + len(value)) is None


# The closer and the comma of a bracket around a value assigned with `=`


def closer_end(text: str, value: str) -> int:
    """Return where `bracket_closer_end` ends the last occurrence of a value that runs to the end of the text."""
    start = text.rindex(value)
    return bracket_closer_end(text, start, len(text), OpenBrackets(text))


@pytest.mark.parametrize(
    ('text', 'value', 'kept'),
    [
        pytest.param('f(a=))', ')', ')', id='one-character'),
        pytest.param('token=Pa55(w0rd)', 'Pa55(w0rd)', 'Pa55(w0rd)', id='opener-inside-the-value'),
        pytest.param('f(auth=handler))', 'handler))', 'handler)', id='two-closers-one-bracket'),
        pytest.param('mount(Adapter(auth=handler))', 'handler))', 'handler', id='two-closers-two-brackets'),
        pytest.param('[auth=creds)', 'creds)', 'creds)', id='round-closer-in-a-square-bracket'),
        pytest.param('(auth=creds]', 'creds]', 'creds]', id='square-closer-in-a-round-bracket'),
        pytest.param('{auth=creds}', 'creds}', 'creds', id='curly'),
        pytest.param('run(token := creds)', 'creds)', 'creds', id='walrus-with-blanks'),
        pytest.param('f(auth = creds)', 'creds)', 'creds', id='blanks-around-equals'),
        pytest.param('call(auth: creds)', 'creds)', 'creds)', id='colon'),
        pytest.param('f(a="xy)', 'xy)', 'xy)', id='quoted'),
        pytest.param('fetch(url, auth=basic,', 'basic,', 'basic', id='comma-inside-a-bracket'),
        pytest.param('f(g(auth=creds),', 'creds),', 'creds', id='closer-before-the-comma'),
        pytest.param('auth=creds,', 'creds,', 'creds,', id='comma-outside-a-bracket'),
        pytest.param('f(auth=creds,)', 'creds,)', 'creds,', id='comma-before-the-closer'),
        pytest.param('client(\n  auth=creds)', 'creds)', 'creds)', id='bracket-on-an-earlier-line'),
        pytest.param('login(auth=creds);', 'creds);', 'creds);', id='closer-before-another-character'),
    ],
)
def test_the_closer_and_comma_of_a_bracket_opened_before_the_value_are_set_aside(text: str, value: str, kept: str) -> None:
    start = text.rindex(value)

    assert text[start : closer_end(text, value)] == kept


@pytest.mark.parametrize(
    ('text', 'value', 'expected'),
    [
        pytest.param('x = Wrap(key1, mode=fast)', 'Wrap(key1', True, id='round'),
        pytest.param('x = Wrap[key1, mode=fast]', 'Wrap[key1', True, id='square'),
        pytest.param('x = Wrap{key1, mode=fast}', 'Wrap{key1', True, id='curly'),
        pytest.param('x = Wrap(key1, fast)', 'Wrap(key1', False, id='no-equals-after-it'),
        pytest.param('x = Wrap(key1,\nmode=fast)', 'Wrap(key1', False, id='equals-on-the-next-line'),
        pytest.param('x = Wrap(key1) mode=fast', 'Wrap(key1)', False, id='opener-and-closer-in-the-stretch'),
        pytest.param('x = key1) run(mode=fast', 'key1)', True, id='round-closer-alone'),
        pytest.param('x = key1] run[mode=fast', 'key1]', True, id='square-closer-alone'),
        pytest.param('x = key1} run{mode=fast', 'key1}', True, id='curly-closer-alone'),
        pytest.param('x = key1)) Wrap(mode=fast', 'key1))', True, id='two-closers'),
        pytest.param('x = (key1)) mode=fast', '(key1))', True, id='one-closer-more-than-openers'),
        pytest.param('x = key1) fast', 'key1)', False, id='closer-alone-no-equals-after-it'),
        pytest.param('x = key1)\nrun(mode=fast', 'key1)', False, id='closer-alone-equals-on-the-next-line'),
    ],
)
def test_a_replaced_stretch_that_holds_a_bracket_without_its_pair_before_an_equals_sign_changes_the_open_brackets(
    text: str, value: str, expected: bool
) -> None:
    start = text.index(value)

    assert changes_open_brackets(text, [(start, start + len(value))]) is expected


SLOWDOWN = 20
"""How many times longer reading the values of one long line may take than reading the same values one per line.

With every count read from one index of the text the work per value is constant; a count from the
start of the line, or one over the characters of the value, grows with the line and passes it.
"""

MEGABYTE = 1 << 20


def seconds_to_end_values(text: str, values: list[tuple[int, int]]) -> float:
    """Return the fewest seconds of three readings of every value's end with one index of the text."""
    timings = []
    for _ in range(3):
        started = time.perf_counter()
        brackets = OpenBrackets(text)
        for start, end in values:
            bracket_closer_end(text, start, end, brackets)
        timings.append(time.perf_counter() - started)
    return min(timings)


def test_the_values_of_one_long_line_end_about_as_fast_as_the_same_values_one_per_line() -> None:
    unit = 'f(a=b)'
    count = MEGABYTE // len(unit)
    line = unit * count
    lines = (unit + '\n') * count
    long_values = [(index * len(unit) + 4, len(line)) for index in range(count)]
    short_values = [(index * (len(unit) + 1) + 4, index * (len(unit) + 1) + 6) for index in range(count)]

    assert seconds_to_end_values(line, long_values) < SLOWDOWN * seconds_to_end_values(lines, short_values)

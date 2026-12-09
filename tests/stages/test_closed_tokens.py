"""Tests of the rule every built-in rule stage shares: nothing is reported in a token a placeholder borders."""

import time

import pytest

from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor.stages._closed_tokens import ClosedTokens
from secret_redactor.stages._connection import parameter_name_reach
from secret_redactor.stages._text import TextView

PLACEHOLDER = '[redacted token 1]'


def test_the_tokens_a_placeholder_borders_and_the_placeholders_are_closed() -> None:
    text = f'ab cd{PLACEHOLDER}ef gh'
    closed = ClosedTokens(TextView(text))

    assert closed.regions == ((text.index('cd'), text.index('ef') + 2),)
    assert closed.is_open(0, 2)
    assert closed.is_open(text.index('gh'), len(text))
    assert not closed.is_open(text.index('cd'), text.index('cd') + 1)
    assert not closed.is_open(text.index('ef') + 1, text.index('ef') + 2)
    assert not closed.is_open(text.index(PLACEHOLDER) + 1, text.index(PLACEHOLDER) + 3)


def test_a_token_of_one_character_beside_a_placeholder_is_closed() -> None:
    text = f'a x{PLACEHOLDER}y b'
    closed = ClosedTokens(TextView(text))

    assert closed.regions == ((2, len(text) - 2),)


def test_every_piece_of_a_token_cut_by_placeholders_is_closed() -> None:
    text = f'x {PLACEHOLDER}ab{PLACEHOLDER}cd y'
    closed = ClosedTokens(TextView(text))

    assert closed.regions == ((2, len(text) - 2),)


def test_a_token_set_apart_from_a_placeholder_by_a_space_or_a_quote_stays_open() -> None:
    text = f'ab {PLACEHOLDER} "cd"{PLACEHOLDER}\'ef\''
    closed = ClosedTokens(TextView(text))

    for word in ('ab', 'cd', 'ef'):
        start = text.index(word)
        assert closed.is_open(start, start + 2), word


def test_an_interval_touching_a_placeholder_from_outside_every_token_is_not_open() -> None:
    text = f'a {PLACEHOLDER} b'
    closed = ClosedTokens(TextView(text))

    assert not closed.is_open(1, 2)
    assert not closed.is_open(len(text) - 2, len(text) - 1)
    assert closed.is_open(0, 1)


def test_the_open_parts_of_an_interval_leave_out_every_closed_region() -> None:
    text = f'one two{PLACEHOLDER}three four'
    closed = ClosedTokens(TextView(text))

    assert closed.open_parts(0, len(text)) == [(0, 4), (text.index(' four'), len(text))]
    assert closed.open_parts(0, 3) == [(0, 3)]


def test_an_anchor_in_a_closed_token_inside_a_placeholder_or_right_after_one_is_closed() -> None:
    text = f'ab {PLACEHOLDER}"cd" password{PLACEHOLDER}'
    closed = ClosedTokens(TextView(text))

    assert closed.anchors_open([0])
    assert closed.anchors_open([0, text.index('cd')])
    assert not closed.anchors_open([0, text.index('"')])
    assert not closed.anchors_open([text.index('password')])
    assert not closed.anchors_open([text.index('token')])
    assert closed.anchors_open([])


def test_a_finding_is_reportable_only_when_it_and_all_its_anchors_are_open() -> None:
    text = f'Password=Xy7#mQ2 {PLACEHOLDER}Password=Ab9#kL4'
    closed = ClosedTokens(TextView(text))
    first, second = text.index('Xy7'), text.index('Ab9')

    assert closed.reportable(first, first + 7, [0])
    assert not closed.reportable(second, second + 7, [second - 9])
    assert not closed.reportable(first, first + 7, [second - 9])
    assert not closed.reportable(second, second + 7, [0])


def test_a_text_without_placeholders_has_nothing_closed() -> None:
    text = 'Password=Xy7#mQ2 and more'
    for closed in (ClosedTokens(TextView(text)), ClosedTokens.of(text, DEFAULT_PLACEHOLDER)):
        assert closed.regions == ()
        assert closed.reportable(0, len(text), [0, 3])
        assert closed.open_parts(0, len(text)) == [(0, len(text))]


def test_a_closed_rule_built_from_a_text_matches_one_built_from_its_view() -> None:
    form = PlaceholderFormat('<<{kind}#{n}>>')
    text = 'ab<<token#1>>cd ef <<secret#2>> gh'

    from_text = ClosedTokens.of(text, form)

    assert from_text.regions == ClosedTokens(TextView(text, form)).regions == ((0, 15), (19, 31))
    assert not from_text.anchors_open([text.index('cd')])
    assert from_text.anchors_open([text.index('gh')])


def is_open(text: str, word: str, form: PlaceholderFormat = DEFAULT_PLACEHOLDER) -> bool:
    start = text.index(word)
    return ClosedTokens(TextView(text, form)).is_open(start, start + len(word))


@pytest.mark.parametrize(
    'text',
    [
        f'Pass=chae;h {PLACEHOLDER}=',
        f'Pass=chae;h {PLACEHOLDER}=x',
        f'Pass=chae;h {PLACEHOLDER}',
        f'Pass=chae;h Source {PLACEHOLDER}=',
        f'Pass=chae;h Source Data {PLACEHOLDER}=x',
        f'Pass=chae;h So{PLACEHOLDER}rce=',
        f'Pass=chae;persist security {PLACEHOLDER}',
        f'Pass=chae;Multiple Active Result {PLACEHOLDER}=true',
        f'"Server=db.example.com;Pass=chae;h {PLACEHOLDER}=x"',
    ],
)
def test_a_token_whose_semicolon_could_start_a_name_that_runs_into_a_placeholder_is_closed(text: str) -> None:
    assert not is_open(text, 'Pass=chae')


@pytest.mark.parametrize(
    'text',
    [
        f'Pass=chae;User ID={PLACEHOLDER}',
        f'Pass=chae;User ID= {PLACEHOLDER}',
        f'Pass=chae;h lower {PLACEHOLDER}=',
        f'Pass=chae;h A B C {PLACEHOLDER}=',
        f'Pass=chae;h  {PLACEHOLDER}=',
        f'Pass=chae; h {PLACEHOLDER}=',
        f'Pass=chae;h, {PLACEHOLDER}=',
        f'Pass=chae;h\n{PLACEHOLDER}=',
        f'Pass=chae;h "{PLACEHOLDER}"=',
        f'Pass=chae {PLACEHOLDER}=',
    ],
)
def test_a_semicolon_whose_name_reaches_its_equals_sign_or_cannot_reach_the_placeholder_closes_nothing(text: str) -> None:
    assert is_open(text, 'Pass=chae')


def test_the_words_between_the_semicolon_and_the_placeholder_are_closed() -> None:
    text = f'Pass=chae;h Source Data {PLACEHOLDER}= rest'

    assert not is_open(text, 'Source')
    assert not is_open(text, 'Data')
    assert is_open(text, 'rest')


@pytest.mark.parametrize(
    ('text', 'word', 'closed'),
    [
        (f'Pass=chae;h {PLACEHOLDER} Source=x4abcdef', 'Source=x4abcdef', True),
        (f'Pass=chae;h {PLACEHOLDER} Data Source=x4abcdef', 'Data', True),
        (f'Pass=chae;h {PLACEHOLDER} Data Source=x4abcdef', 'Source=x4abcdef', True),
        (f'Pass=chae;persist {PLACEHOLDER} info=x4abcdef', 'info=x4abcdef', True),
        (f'Pass=chae;h {PLACEHOLDER} lower=x4abcdef', 'lower=x4abcdef', False),
        (f'Pass=chae;h {PLACEHOLDER} Source x4abcdef', 'x4abcdef', False),
        (f'Pass=chae;h {PLACEHOLDER} Source', 'Source', False),
        (f'Pass=chae;A B {PLACEHOLDER} C D=x4abcdef', 'D=x4abcdef', False),
        (f'Pass=chae;h {PLACEHOLDER}= Source=x4abcdef', 'Source=x4abcdef', False),
        (f'Pass=chae;h {PLACEHOLDER} Source=x4abcdef Data=1', 'Data=1', False),
        (f'Pass=chae;User ID={PLACEHOLDER} Source=x4abcdef', 'Source=x4abcdef', False),
    ],
)
def test_the_words_that_could_continue_the_name_after_the_placeholder_up_to_its_equals_sign_are_closed(
    text: str, word: str, closed: bool
) -> None:
    assert is_open(text, word) is not closed


@pytest.mark.parametrize(
    ('text', 'glued_equals', 'reach'),
    [
        ('X;h ## Source=v', False, 'past the equals sign'),
        ('X;h ## Data Source=v', False, 'past the equals sign'),
        ('X;persist ## info=v', False, 'past the equals sign'),
        ('X;h ## Source=v', True, 'to the unknown word'),
        ('X;h ## Source', False, 'to the unknown word'),
        ('X;h ## lower=v', False, 'to the unknown word'),
        ('X;A B C ## D=v', False, 'to the unknown word'),
        ('X;##', False, 'to the unknown word'),
        ('X;allow ## local=v', False, 'to the unknown word'),
        ('X;allow ## local infile=v', False, 'past the equals sign'),
        ('X;h  ## Source=v', False, 'nowhere'),
        ('X; h ## Source=v', False, 'nowhere'),
        ('X;A b ## C=v', False, 'nowhere'),
        ('X;h=1 ## C=v', False, 'nowhere'),
    ],
)
def test_a_parameter_name_reaches_past_the_unknown_word_only_up_to_an_equals_sign_it_could_take_in(
    text: str, glued_equals: bool, reach: str
) -> None:
    cut = text.index('#')
    expected = {
        'past the equals sign': text.find('=', cut) + 1,
        'to the unknown word': cut,
        'nowhere': None,
    }[reach]

    assert parameter_name_reach(text, 2, cut, None if glued_equals else cut + 2) == expected


def test_a_placeholder_is_a_hard_end_for_the_name_whatever_its_form() -> None:
    form = PlaceholderFormat('Redacted{kind}No{n}x')
    text = f'Pass=chae;h {form.render("token", 1)}='

    assert not is_open(text, 'Pass=chae', form)
    assert is_open(text, 'Pass=chae', DEFAULT_PLACEHOLDER)


def test_a_semicolon_inside_a_placeholder_starts_no_name() -> None:
    form = PlaceholderFormat('<{kind}#{n};')
    text = f'ab {form.render("token", 1)}Data {form.render("token", 2)}'

    assert is_open(text, 'ab', form)
    assert not is_open(text, 'Data', form)


def test_a_text_without_placeholders_closes_no_semicolon_token() -> None:
    assert is_open('Pass=chae;h Source=', 'Pass=chae')


def test_many_semicolons_before_a_far_placeholder_are_read_in_linear_time() -> None:
    text = 'x;A B ' * 50_000 + 'y;' + 'Cd ' * 50_000 + PLACEHOLDER
    started = time.perf_counter()
    closed = ClosedTokens(TextView(text))
    assert time.perf_counter() - started < 5
    assert closed.is_open(0, 3)

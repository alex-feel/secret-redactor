"""Tests of the rule every built-in rule stage shares: nothing is reported in a token a placeholder borders."""

import time

import pytest

from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor.stages._closed_tokens import ClosedTokens
from secret_redactor.stages._closed_tokens import name_runs
from secret_redactor.stages._closed_tokens import skip_semicolons
from secret_redactor.stages._connection import could_start_parameter_name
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
        f'Pass=chae;h lo{PLACEHOLDER}=',
        f'Pass=chae;initial cx{PLACEHOLDER}',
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


def test_only_the_token_that_holds_the_semicolon_is_closed() -> None:
    text = f'Pass=chae;h Source Data {PLACEHOLDER}= Source=x4abcdef rest'

    assert not is_open(text, 'Pass=chae')
    assert is_open(text, 'Source')
    assert is_open(text, 'Data')
    assert is_open(text, 'Source=x4abcdef')


@pytest.mark.parametrize(
    ('text', 'could'),
    [
        ('X;h ##', True),
        ('X;h Data Source ##', True),
        ('X;h Da##', True),
        ('X;##', True),
        ('X;persist security ##', True),
        ('X;allow load local infile in ##', True),
        ('X;persist sec##', True),
        ('X;PERSIST sec##', True),
        ('X;initial ##', True),
        ('X;A B C Dx##', True),
        ('X;_a##', True),
        ('X;h lo##', False),
        ('X;h So lo##', False),
        ('X;1a##', False),
        ('X;-a##', False),
        ('X;persist sx##', False),
        ('X;initial cx##', False),
        ('X;h lower ##', False),
        ('X;A B C D ##', False),
        ('X;h  ##', False),
        ('X; h ##', False),
        ('X;h=1 ##', False),
        ('X;h, ##', False),
    ],
)
def test_a_name_could_run_into_replaced_text_when_the_text_before_it_begins_a_name(text: str, *, could: bool) -> None:
    assert could_start_parameter_name(text, 2, text.index('#')) is could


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


def test_each_parameter_name_that_runs_into_a_placeholder_is_kept_with_the_placeholder_it_runs_into() -> None:
    text = f'Pass=chae;h {PLACEHOLDER} Source=x;User ID={PLACEHOLDER} a;Data So{PLACEHOLDER}'
    second = text.rindex(PLACEHOLDER)

    runs = ClosedTokens(TextView(text)).name_runs

    assert runs == ((text.index(';h') + 1, text.index(PLACEHOLDER)), (text.index(';Data') + 1, second))
    assert ClosedTokens(TextView('Pass=chae;h Source=x')).name_runs == ()


PASSWORD_PLACEHOLDER = '[redacted ' + 'password 1]'
VALUE = 'Rt5%kLm' + 'Np2;'
OTHER = 'Wz8&uVb' + 'Hq4!Ys'
SKIPPED_TOKEN_TEXTS = {
    'reduced': 'Pwd=' + VALUE + PASSWORD_PLACEHOLDER + ' Password=' + OTHER + ' Pwd=' + VALUE + ',',
    'no placeholder': 'Pwd=' + VALUE + ' Password=' + OTHER + ' Pwd=' + VALUE + ',',
    'blank': 'Pwd=' + VALUE + ' ' + PASSWORD_PLACEHOLDER + ' Password=' + OTHER + ' Pwd=' + VALUE + ',',
    'lowercase': 'Pwd=' + VALUE + PASSWORD_PLACEHOLDER + ' password=' + OTHER + ' Pwd=' + VALUE + ',',
    'colon': 'Pwd=' + VALUE + PASSWORD_PLACEHOLDER + ' Password: ' + OTHER + ' Pwd=' + VALUE + ',',
    'glued': 'Pwd=' + VALUE + PASSWORD_PLACEHOLDER + 'Password=' + OTHER + ' Pwd=' + VALUE + ',',
    'three': ' '.join(f'k{i};[redacted password {i}] Password=v{i}' for i in (1, 2, 3)),
}
"""Texts whose `;` a skipped token may rest on, and texts that each lack one property of such a `;`."""


def placeholder_intervals(text: str) -> list[tuple[int, int]]:
    return [(start, end) for start, end, _, _ in DEFAULT_PLACEHOLDER.finditer(text)]


@pytest.mark.parametrize(
    ('name', 'expected'),
    [
        ('reduced', [14]),
        ('no placeholder', []),
        ('blank', []),
        ('lowercase', []),
        ('colon', []),
        ('glued', []),
        ('three', [2, 39, 76]),
    ],
)
def test_the_semicolons_a_skipped_token_rests_on_are_those_whose_name_reaches_an_equals_sign(
    name: str, expected: list[int]
) -> None:
    text = SKIPPED_TOKEN_TEXTS[name]

    assert skip_semicolons(text, placeholder_intervals(text)) == expected


@pytest.mark.parametrize(
    ('name', 'expected'),
    [('no placeholder', []), ('blank', []), ('lowercase', [(15, 15)]), ('colon', [(15, 15)]), ('glued', [(15, 15)])],
)
def test_a_name_run_that_reaches_no_equals_sign_holds_no_semicolon_a_token_rests_on(
    name: str, expected: list[tuple[int, int]]
) -> None:
    text = SKIPPED_TOKEN_TEXTS[name]

    assert name_runs(text, placeholder_intervals(text)) == expected


@pytest.mark.parametrize('name', sorted(SKIPPED_TOKEN_TEXTS))
def test_the_name_runs_of_a_text_are_those_its_closed_tokens_read(name: str) -> None:
    view = TextView(SKIPPED_TOKEN_TEXTS[name])

    assert tuple(name_runs(view.text, view.placeholders)) == ClosedTokens(view).name_runs

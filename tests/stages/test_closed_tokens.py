"""Tests of the rule every built-in rule stage shares: nothing is reported in a token a placeholder borders."""

from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor.stages._closed_tokens import ClosedTokens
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

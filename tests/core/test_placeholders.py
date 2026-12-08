"""Tests of the placeholder form: its template rules, rendering and recognizer."""

import dataclasses

import pytest
from hypothesis import given
from hypothesis import strategies as st

from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Kind
from secret_redactor.errors import ConfigurationError

# Literals built from characters that could blur the two fields if the recognizer were careless:
# lowercase letters and spaces like a kind, digits like a number, and regular-expression syntax.
hostile_literals = st.text(alphabet='az 019[]().*+?|^$\\-:', min_size=1, max_size=6)
kind_words = st.lists(st.text(alphabet='abcxyz', min_size=1, max_size=5), min_size=1, max_size=3).map(' '.join)
numbers = st.integers(min_value=1, max_value=10**6)

ROUND_TRIP_TEMPLATES = ['[redacted {kind} {n}]', '<#{n}: {kind}>', '«{kind}»-{n}.', 'a{kind} a{n}a', '[{kind} 7{n}0]']


def template_from(before: str, between: str, after: str, *, kind_first: bool) -> str:
    first, second = ('{kind}', '{n}') if kind_first else ('{n}', '{kind}')
    return f'{before}{first}{between}{second}{after}'


def test_the_default_form_is_redacted_kind_and_number_in_brackets() -> None:
    assert PlaceholderFormat() == DEFAULT_PLACEHOLDER
    assert DEFAULT_PLACEHOLDER.template == '[redacted {kind} {n}]'


@pytest.mark.parametrize(
    ('kind', 'n', 'expected'),
    [
        (Kind.PASSWORD, 1, '[redacted password 1]'),
        (Kind.API_KEY, 12, '[redacted api key 12]'),
        ('database password', 3, '[redacted database password 3]'),
    ],
)
def test_render_fills_the_kind_and_the_number(kind: str, n: int, expected: str) -> None:
    assert DEFAULT_PLACEHOLDER.render(kind, n) == expected


def test_render_follows_the_field_order_of_the_template() -> None:
    assert PlaceholderFormat('<#{n}: {kind}>').render(Kind.TOKEN, 7) == '<#7: token>'


def test_render_keeps_the_literals_exactly() -> None:
    form = PlaceholderFormat('%s \\d+ {kind}.* {n} $1')

    assert form.render(Kind.SECRET, 2) == '%s \\d+ secret.* 2 $1'


@pytest.mark.parametrize(
    'template',
    [
        '[redacted {kind}]',
        '[redacted {n}]',
        '[redacted]',
        '[{kind} {kind} {n}]',
        '[{kind} {n} {n}]',
        '{kind} {n}]',
        '[{kind} {n}',
        '[{kind}{n}]',
        '{n} {kind}]',
        '[{n} {kind}',
        '[{n}{kind}]',
        '[{kind} {n}]}',
        '{[{kind} {n}]',
        '[{{kind}} {n}]',
        '[{kind} {n} {x}]',
        '[{Kind} {n}]',
        '[{kind} {N}]',
        '',
    ],
)
def test_an_invalid_template_is_rejected(template: str) -> None:
    with pytest.raises(ConfigurationError):
        PlaceholderFormat(template)


@pytest.mark.parametrize(
    ('template', 'rule'),
    [
        ('[redacted {kind}]', r'\{n\} exactly once'),
        ('[redacted {n}]', r'\{kind\} exactly once'),
        ('[{kind} {kind} {n}]', r'\{kind\} exactly once'),
        ('[{kind} {n} {n}]', r'\{n\} exactly once'),
        ('{kind} {n}]', 'before'),
        ('[{kind}{n}]', 'between'),
        ('[{kind} {n}', 'after'),
        ('[{kind} {n}]}', 'brace'),
    ],
)
def test_the_rejection_names_the_rule_that_failed(template: str, rule: str) -> None:
    with pytest.raises(ConfigurationError, match=rule):
        PlaceholderFormat(template)


def test_a_form_whose_placeholders_do_not_read_back_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    # A kind grammar that admits digits lets the kind absorb the literal `1` and the first digit of the
    # number, so `a{kind}1{n}a` renders `apassword1123a` and reads it back as `password1` and 23.
    monkeypatch.setattr('secret_redactor._placeholders.KIND_GRAMMAR', r'[a-z0-9]+(?: [a-z0-9]+)*')

    with pytest.raises(ConfigurationError, match='read back'):
        PlaceholderFormat('a{kind}1{n}a')


@pytest.mark.parametrize('template', ROUND_TRIP_TEMPLATES)
def test_a_valid_template_is_accepted(template: str) -> None:
    assert PlaceholderFormat(template).template == template


def test_finditer_finds_every_placeholder_with_its_kind_and_number() -> None:
    text = 'a [redacted password 2] b [redacted api key 10] c'

    assert list(DEFAULT_PLACEHOLDER.finditer(text)) == [(2, 23, 'password', 2), (26, 47, 'api key', 10)]


def test_finditer_recognizes_custom_kind_words() -> None:
    assert list(DEFAULT_PLACEHOLDER.finditer('[redacted foo 3]')) == [(0, 16, 'foo', 3)]


def test_finditer_reports_the_number_as_an_integer() -> None:
    ((_, _, _, n),) = DEFAULT_PLACEHOLDER.finditer('[redacted token 123]')

    assert n == 123
    assert isinstance(n, int)


def test_finditer_recognizes_a_placeholder_glued_to_other_text() -> None:
    assert list(DEFAULT_PLACEHOLDER.finditer('x[redacted token 1]y')) == [(1, 19, 'token', 1)]


def test_finditer_finds_nothing_in_text_without_placeholders() -> None:
    assert list(DEFAULT_PLACEHOLDER.finditer('')) == []
    assert list(DEFAULT_PLACEHOLDER.finditer('the password is redacted')) == []


@pytest.mark.parametrize(
    'text',
    [
        '[redacted token 0]',
        '[redacted token 01]',
        '[redacted token]',
        '[redacted 1]',
        '[redacted Token 1]',
        '[redacted token2 1]',
        '[redacted api  key 1]',
        '[redacted  token 1]',
        '[redacted token -1]',
        '[redacted token 1',
        'redacted token 1]',
        '[redacted пароль 1]',
        '[redacted token \N{ARABIC-INDIC DIGIT ONE}]',
        '[redacted token ²]',
        '<#1: token>',
    ],
)
def test_finditer_ignores_text_that_is_not_a_placeholder_of_its_form(text: str) -> None:
    assert list(DEFAULT_PLACEHOLDER.finditer(text)) == []


@pytest.mark.parametrize('template', ['.*{kind}|{n}>', '<{kind}.*{n}>', '<{kind}|{n}.*'])
def test_finditer_matches_regular_expression_syntax_in_literals_literally(template: str) -> None:
    form = PlaceholderFormat(template)
    placeholder = form.render(Kind.TOKEN, 1)
    lookalike = placeholder.replace('.*', 'xyz')

    assert list(form.finditer(lookalike)) == []
    assert list(form.finditer(placeholder)) == [(0, len(placeholder), 'token', 1)]


def test_finditer_recognizes_only_its_own_form() -> None:
    form = PlaceholderFormat('<#{n}: {kind}>')

    assert list(form.finditer('[redacted token 1] <#4: api key>')) == [(19, 32, 'api key', 4)]


@pytest.mark.parametrize('template', ROUND_TRIP_TEMPLATES)
@pytest.mark.parametrize('kind', list(Kind))
@pytest.mark.parametrize('n', [1, 9, 10, 123])
def test_every_rendered_placeholder_is_recognized_whole(template: str, kind: Kind, n: int) -> None:
    form = PlaceholderFormat(template)
    placeholder = form.render(kind, n)

    assert list(form.finditer(placeholder)) == [(0, len(placeholder), kind, n)]


@given(hostile_literals, hostile_literals, hostile_literals, st.booleans(), kind_words, numbers)
def test_any_valid_template_round_trips(before: str, between: str, after: str, kind_first: bool, kind: str, n: int) -> None:
    form = PlaceholderFormat(template_from(before, between, after, kind_first=kind_first))
    placeholder = form.render(kind, n)

    assert list(form.finditer(placeholder)) == [(0, len(placeholder), kind, n)]


def test_a_placeholder_form_is_an_immutable_value() -> None:
    form = PlaceholderFormat('<{kind} {n}>')
    field = 'template'

    assert form == PlaceholderFormat('<{kind} {n}>')
    assert hash(form) == hash(PlaceholderFormat('<{kind} {n}>'))
    assert form != DEFAULT_PLACEHOLDER
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(form, field, '[{kind} {n}]')


def test_the_repr_shows_only_the_template() -> None:
    assert repr(DEFAULT_PLACEHOLDER) == "PlaceholderFormat(template='[redacted {kind} {n}]')"

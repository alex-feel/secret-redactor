"""Tests of the `;` at which a parameter name of several words starts, which ends every value and splits every candidate.

The candidate scan reads such a `;` as the start of a connection-string parameter and carries the
name on to the token that holds its `=`, so every reader ends a value that runs to the end of its
token before that `;`: the shared value end, the header value, the value after a naming word, the
URL reading and the pieces of the candidate scan. A quoted value keeps its quoted end, and a `;`
before a name of one word or before words that make no name stays inside the value.
"""

import random

import pytest

from benchmark import synth
from secret_redactor._types import Kind
from secret_redactor.stages import Entropy
from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords
from secret_redactor.stages import PasswordShapes
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._candidates import token_candidates
from secret_redactor.stages._connection import starts_capitalized_spaced_name
from secret_redactor.stages._connection import starts_spaced_name
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView

VALUE = 'Xy7pQ2wR9z'
"""A value with no mark in it, which ends before the `;` in every reading below."""


def long_value(length: int) -> str:
    return synth.random_string(random.Random(length), synth.ALNUM, length)


def found(text: str) -> list[tuple[str, Kind, CredentialSource]]:
    return [(text[p.start : p.end], p.kind, p.source) for p in credential_positions(TextView(text))]


def assigned(text: str) -> list[tuple[str, str]]:
    return [(text[slice(*item.name)], text[slice(*item.value)]) for item in assignments(TextView(text))]


def pieces(text: str) -> list[tuple[str, str | None]]:
    result: list[tuple[str, str | None]] = []
    for token in token_candidates(TextView(text), NamingWords.builtin()):
        for candidate in token.pieces:
            value = None if candidate.value is None else text[slice(*candidate.value)]
            result.append((text[slice(*candidate.piece)], value))
    return result


def wholes(text: str) -> list[str]:
    tokens = token_candidates(TextView(text), NamingWords.builtin())
    return [text[slice(*token.whole.piece)] for token in tokens if token.whole is not None]


def detected(stage: Entropy | Keywords | PasswordShapes, text: str) -> list[str]:
    return [text[span.start : span.end] for span in stage.detect(text)]


# the one definition


@pytest.mark.parametrize(
    'text',
    [
        'a;data source=x',
        'a;DATA SOURCE=x',
        'a;Initial Catalog=x',
        'a;user id=x',
        'a;persist security info=x',
        'a;App Name Info=x',
        'a;Access Token=x',
        'a;h Source=x',
    ],
)
def test_a_semicolon_before_a_parameter_name_of_several_words_starts_a_spaced_name(text: str) -> None:
    assert starts_spaced_name(text, 1)


@pytest.mark.parametrize(
    'text',
    [
        'a;Name=x',
        'a;x dbname=x',
        'a;data source',
        'a; data source=x',
        'a;data  source=x',
        'a;B C D E F=x',
        'a;data "source=x',
        'a,data source=x',
        'a&data source=x',
    ],
)
def test_a_name_of_one_word_or_words_that_make_no_name_start_no_spaced_name(text: str) -> None:
    assert not starts_spaced_name(text, 1)


@pytest.mark.parametrize(
    ('text', 'capitalized'), [('a;Initial Catalog=x', True), ('a;h Source=x', True), ('a;user id=x', False)]
)
def test_a_spaced_name_is_capitalized_when_its_second_word_is(text: str, capitalized: bool) -> None:
    assert starts_capitalized_spaced_name(text, 1) is capitalized


def test_the_text_view_lists_the_spaced_names_of_a_text() -> None:
    text = 'a=1;Data Source=db;User ID=app;Port=1 b;Name=2 c;x dbname=3'
    view = TextView(text)

    assert view.spaced_name_start(0, len(text)) == text.index(';Data')
    assert view.spaced_name_start(text.index(';Data') + 1, len(text)) == text.index(';User')
    assert view.spaced_name_start(text.index(';User') + 1, len(text)) is None


# the shared value end


@pytest.mark.parametrize(
    ('template', 'expected'),
    [
        ('{v};data source=x', '{v}'),
        ('{v};Initial Catalog=x', '{v}'),
        ('{v}&x=1;Initial Catalog=x', '{v}&x=1'),
        ('{v};Port=1;user id=x', '{v};Port=1'),
        ('{v};Name=x', '{v};Name=x'),
        ('{v};x dbname=orders', '{v};x'),
        ('"{v};Data Source=x"', '{v};Data Source=x'),
        ("'{v};user id=x", '{v}'),
    ],
)
def test_a_value_ends_before_a_semicolon_at_which_a_parameter_name_of_several_words_starts(
    template: str, expected: str
) -> None:
    text = template.format(v=VALUE)
    view = TextView(text)

    assert text[slice(*view.value_at(0))] == expected.format(v=VALUE)


def test_a_parameter_value_ends_there_as_well() -> None:
    text = f'{VALUE}&x;user id=x'

    assert text[slice(*TextView(text).value_at(0, parameters=True))] == f'{VALUE}&x'


def test_the_unquoted_value_end_is_the_token_end_or_the_semicolon_of_a_spaced_name() -> None:
    text = f'{VALUE};data source=x {VALUE};Name=y'
    view = TextView(text)

    assert view.value_end(0) == len(VALUE)
    assert view.value_end(text.rindex(' ') + 1) == len(text)


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'token={VALUE}&x=1;Initial Catalog=x', [('token', f'{VALUE}&x=1'), ('x', '1'), ('Catalog', 'x')]),
        (f'secret={VALUE}&b=2;persist security info=x', [('secret', f'{VALUE}&b=2'), ('b', '2'), ('info', 'x')]),
        (f'password={VALUE};x dbname=orders', [('password', f'{VALUE};x'), ('dbname', 'orders')]),
    ],
)
def test_an_assigned_value_ends_before_a_spaced_name_and_nowhere_else(text: str, expected: list[tuple[str, str]]) -> None:
    assert assigned(text) == expected


# the header value


@pytest.mark.parametrize('name', ['X-Api-Key: ', 'Authorization: Bearer ', '"X-Auth-Token": "'])
def test_a_header_value_ends_before_a_spaced_name(name: str) -> None:
    text = f'{name}{VALUE};data source=x'

    assert [value for value, _, source in found(text) if source is CredentialSource.HEADER] == [VALUE]


def test_a_header_value_holding_a_name_of_one_word_runs_to_the_end_of_its_token() -> None:
    text = f'X-Api-Key: {VALUE};Name=x'

    assert found(text) == [(f'{VALUE};Name=x', Kind.API_KEY, CredentialSource.HEADER)]


def test_a_curl_password_ends_before_a_spaced_name() -> None:
    text = f'curl https://example.com -u admin:{VALUE};user id=x'

    assert (VALUE, Kind.PASSWORD, CredentialSource.CURL_USER) in found(text)


# the value after a naming word


@pytest.mark.parametrize(
    'template',
    ['password {v};user id=x', 'the token is {v};Data Source=x', 'secret: {v};data source=x', 'creds admin:{v};User ID=x'],
)
def test_a_value_after_a_naming_word_ends_before_a_spaced_name(template: str) -> None:
    assert detected(Keywords(), template.format(v=VALUE)) == [VALUE]


@pytest.mark.parametrize(
    ('template', 'expected'),
    [
        ('password {v};Name=x', '{v};Name=x'),
        ('password "{v};Data Source=x"', '{v};Data Source=x'),
        ('password {v};x dbname=y', '{v};x'),
    ],
)
def test_a_value_after_a_naming_word_keeps_a_semicolon_that_starts_no_spaced_name(template: str, expected: str) -> None:
    assert detected(Keywords(), template.format(v=VALUE)) == [expected.format(v=VALUE)]


# the URL reading


@pytest.mark.parametrize(
    ('template', 'source', 'kind'),
    [
        ('https://example.com/cb?token={v};data source=x', CredentialSource.QUERY, Kind.TOKEN),
        ('https://example.com/cb#access_token={v};Data Source=x', CredentialSource.QUERY, Kind.TOKEN),
        ('https://api.example.org/bot123456:{v};user id=x', CredentialSource.BOT_PATH, Kind.TOKEN),
    ],
)
def test_a_url_ends_before_a_spaced_name(template: str, source: CredentialSource, kind: Kind) -> None:
    text = template.format(v=VALUE)
    view = TextView(text)

    assert view.urls[0].end == text.index(';')
    assert [(value, kind_found) for value, kind_found, found_source in found(text) if found_source is source] == [
        (VALUE if source is CredentialSource.QUERY else f'123456:{VALUE}', kind)
    ]


def test_a_url_keeps_a_semicolon_before_a_name_of_one_word() -> None:
    text = f'https://example.com/cb?token={VALUE};Name=x'

    assert TextView(text).urls[0].end == len(text)


# the candidate scan


def test_a_piece_that_is_no_connection_string_splits_at_a_spaced_name_into_ordinary_pieces() -> None:
    value = long_value(20)
    text = f'LONG_SETTING_NAME={value}&x=1;data source=x'

    assert pieces(text) == [(f'LONG_SETTING_NAME={value}&x=1', f'{value}&x=1'), ('data', None), ('x', None)]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'X-Api-Key: {VALUE};data source=x', [('X-Api-Key:', None), (VALUE, None), ('data', None), ('x', None)]),
        (f'token={VALUE}&x=1;initial catalog=x', [(f'token={VALUE}&x=1', f'{VALUE}&x=1'), ('initial', None), ('x', None)]),
        (f'https://example.com/?a={VALUE};user id=x', [('user', None), ('x', None)]),
    ],
)
def test_the_scan_splits_a_piece_at_a_spaced_name(text: str, expected: list[tuple[str, str | None]]) -> None:
    assert pieces(text) == expected


def test_a_piece_keeps_a_semicolon_before_a_name_of_one_word_or_words_that_make_no_name() -> None:
    assert pieces(f'{VALUE};Name=x') == [(f'{VALUE};Name=x', None)]
    assert pieces(f'{VALUE};x dbname=y') == [(f'{VALUE};x', None), ('dbname=y', 'y')]


def test_the_whole_token_of_link_syntax_with_no_link_around_it_ends_before_a_spaced_name() -> None:
    text = f'Xy7](mQ2{VALUE};data source=x'

    assert wholes(text) == [f'Xy7](mQ2{VALUE}']


def test_entropy_scores_a_value_before_a_spaced_name_without_the_semicolon() -> None:
    value = long_value(36)

    assert detected(Entropy(), f'{value};data source=x') == [value]
    assert detected(Entropy(), f'see {value};Name=x here') == [f'{value};Name=x']


def test_password_shapes_tests_a_value_before_a_spaced_name_without_the_semicolon() -> None:
    assert detected(PasswordShapes(), 'Ab1!xyzw;data source=x') == ['Ab1!xyzw']
    assert detected(PasswordShapes(), 'Ab1xyzwq;Name=x') == ['Ab1xyzwq;Name=x']

"""Tests of the shared value-shape test and the Shannon entropy."""

import math

import pytest
from hypothesis import given
from hypothesis import strategies as st

from secret_redactor.stages._inert import DEFAULT_INERT_VALUES
from secret_redactor.stages._text import TextView
from secret_redactor.stages._value_shapes import has_value_shape
from secret_redactor.stages._value_shapes import shannon_entropy
from secret_redactor.stages._written_forms import builtin_written_forms
from tests.stages.code_values import CODE_CALLS
from tests.stages.code_values import NO_CODE_CALLS
from tests.stages.code_values import NO_QUERY_CLAUSES
from tests.stages.code_values import QUERY_CLAUSES
from tests.stages.text_reading import PLACEHOLDER
from tests.stages.text_reading import interval_of

ADMINISTRATOR_RU = '\u0430\u0434\u043c\u0438\u043d\u0438\u0441\u0442\u0440\u0430\u0442\u043e\u0440\u0430'
"""The Russian word for 'of the administrator', written with escapes so the source holds only ASCII."""


# The value-shape test


@pytest.mark.parametrize(
    'value',
    [
        'Xy7#mQ2!vL9p',
        '-Xy7#mQ2!vL9',
        '/Xy7#mQ2!vL9',
        '-1a=b c d',
        'abc123def456',
        'letters-and-1',
    ],
)
def test_value_shaped_values_pass(value: str) -> None:
    text = f'k={value}'
    view = TextView(text)

    assert view.is_value_shaped(2, len(text), min_length=6, forms=builtin_written_forms())


def test_value_shorter_than_min_length_fails() -> None:
    view = TextView('k=Xy7#mQ')

    assert not view.is_value_shaped(2, 8, min_length=7, forms=builtin_written_forms())
    assert view.is_value_shaped(2, 8, min_length=6, forms=builtin_written_forms())


@pytest.mark.parametrize(
    'value',
    [
        'changeme',
        '********',
        'xxxxxxxx',
        '<password>',
        '${DB_PASSWORD}',
        '{{ secrets.token }}',
        '$PASSWORD',
        '{.data.password}',
    ],
)
def test_inert_value_fails(value: str) -> None:
    view = TextView(value)

    assert not view.is_value_shaped(0, len(value), min_length=1, forms=builtin_written_forms())


@pytest.mark.parametrize('flag', ['--verbose', '-v', '--dry-run', '--output-file=report.txt', '-o=Xy7#mQ2!'])
def test_cli_flag_fails(flag: str) -> None:
    view = TextView(flag)

    assert not view.is_value_shaped(0, len(flag), min_length=1, forms=builtin_written_forms())


@pytest.mark.parametrize('value', ['--dry--run', '-verbose-', '--a-=x', '---v', '-9v'])
def test_dashes_that_join_no_two_letters_make_no_flag(value: str) -> None:
    view = TextView(value)

    assert view.is_value_shaped(0, len(value), min_length=1, forms=builtin_written_forms())


@pytest.mark.parametrize(
    'path',
    [
        '/etc/ssl/certs',
        './build/out.txt',
        '../shared/lib-1.2',
        '~/.config/tool_rc',
        'C:\\Users\\me\\keys\\sa.json',
        'C:/ProgramData/app/db_password.txt',
        'd:\\tools\\cli\\token',
        'E:\\',
    ],
)
def test_path_fails(path: str) -> None:
    view = TextView(path)

    assert not view.is_value_shaped(0, len(path), min_length=1, forms=builtin_written_forms())


@pytest.mark.parametrize(
    'value',
    [
        '/etc/ssl?Xy7',
        'C:\\Keys\\sa!x7',
        '\\\\fileserver\\keys\\sa.json',
        'CD:\\x',
        'C:x7',
    ],
)
def test_value_starting_like_a_path_with_other_characters_passes(value: str) -> None:
    view = TextView(value)

    assert view.is_value_shaped(0, len(value), min_length=1, forms=builtin_written_forms())


@pytest.mark.parametrize('value', ['keys/sa.json', 'config\\token.txt', 'config/keys/server.pem', 'src/.../app.ts'])
def test_relative_file_path_fails(value: str) -> None:
    view = TextView(value)

    assert not view.is_value_shaped(0, len(value), min_length=1, forms=builtin_written_forms())


@pytest.mark.parametrize(
    'value', ['7/K_x3m8' + 'qrtvw.Q', '7/K_x3m8' + 'qrtvw.q', 'dir/.env', 'lib/Secrets.R', 'iOS/keys.json']
)
def test_relative_path_that_is_not_written_as_words_passes(value: str) -> None:
    view = TextView(value)

    assert view.is_value_shaped(0, len(value), min_length=1, forms=builtin_written_forms())


@pytest.mark.parametrize(
    'url',
    [
        'https://example.com/x',
        'postgres://example.net',
        'git+ssh://example.org/repo',
        'jdbc:postgresql://app:pw@example.com/main',
        'jdbc:jtds:sqlserver://example.com:1433/main',
    ],
)
def test_url_fails(url: str) -> None:
    view = TextView(url)

    assert not view.is_value_shaped(0, len(url), min_length=1, forms=builtin_written_forms())


@pytest.mark.parametrize(
    'value',
    ['reset', 'X-Request-Id', 'snake_case_name', 'secret_redactor.stages', 'camelCaseName', ADMINISTRATOR_RU],
)
def test_letters_joined_by_separators_fail(value: str) -> None:
    view = TextView(value)

    assert not view.is_value_shaped(0, len(value), min_length=1, forms=builtin_written_forms())


@pytest.mark.parametrize('method', ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])
@pytest.mark.parametrize(
    'path',
    [
        '/api/v1/widgetsets/V2/gadgetrecords',
        '/api/v1/gadgets/1234',
        '/',
        'C:/data/widgets',
        'C:\\data\\widgets',
        '/api/{tenantId}/tokens/{tokenId}',
        '/api/{tenantId}/',
    ],
)
def test_an_http_method_one_space_and_a_path_fail(method: str, path: str) -> None:
    value = f'{method} {path}'
    view = TextView(value)

    assert not view.is_value_shaped(0, len(value), min_length=1, forms=builtin_written_forms())


@pytest.mark.parametrize('value', QUERY_CLAUSES + CODE_CALLS)
def test_a_query_clause_or_a_code_call_fails(value: str) -> None:
    view = TextView(value)

    assert not view.is_value_shaped(0, len(value), min_length=1, forms=builtin_written_forms())
    assert not has_value_shape(
        view.text, 0, len(value), min_length=1, forms=builtin_written_forms(), inert=DEFAULT_INERT_VALUES
    )


@pytest.mark.parametrize('value', NO_QUERY_CLAUSES + NO_CODE_CALLS)
def test_a_value_that_is_neither_a_query_clause_nor_a_code_call_keeps_its_shape(value: str) -> None:
    view = TextView(value)

    assert view.is_value_shaped(0, len(value), min_length=1, forms=builtin_written_forms())
    assert has_value_shape(view.text, 0, len(value), min_length=1, forms=builtin_written_forms(), inert=DEFAULT_INERT_VALUES)


@pytest.mark.parametrize(
    'value',
    [
        'post /api/v1/widgetsets',
        'Post /api/v1/widgetsets',
        'POST  /api/v1/widgetsets',
        'POST\t/api/v1/widgetsets',
        'POST/api/v1/widgetsets',
        'FETCH /api/v1/widgetsets',
        'POSTS /api/v1/widgetsets',
        'POST Xy7#mQ2!vL9p',
        'POST https://api.example.com/v1/widgets',
        'GET /api/v1/widgets?limit=10',
        'GET /api/v1/widgets/{id:int}',
        'GET /api/v1/widgets/v{version}',
        'GET /api/v1/widgets now',
        'POST ',
    ],
    ids=[
        'lowercase method',
        'capitalized method',
        'two spaces',
        'tab',
        'no space',
        'capital word that is no method',
        'method word with a letter after it',
        'value that is no path',
        'URL',
        'path with a query',
        'template that holds a colon',
        'template inside a segment',
        'path and another word',
        'nothing after the space',
    ],
)
def test_a_value_that_is_no_method_one_space_and_a_path_passes(value: str) -> None:
    view = TextView(value)

    assert view.is_value_shaped(0, len(value), min_length=1, forms=builtin_written_forms())


def test_value_touching_a_placeholder_fails() -> None:
    text = f'Xy7#mQ2!vL9p{PLACEHOLDER}Xy7#mQ2!vL9p'
    view = TextView(text)
    start, end = interval_of(text, PLACEHOLDER)

    assert not view.is_value_shaped(0, start, min_length=1, forms=builtin_written_forms())
    assert not view.is_value_shaped(end, len(text), min_length=1, forms=builtin_written_forms())


def test_value_shape_reads_only_the_given_range() -> None:
    text = 'reset Xy7#mQ2!vL9p reset'

    assert view_shapes(text, 'Xy7#mQ2!vL9p')
    assert not view_shapes(text, 'reset')


def test_the_inert_clause_reads_a_value_up_to_the_given_inert_end() -> None:
    view = TextView('password: <password>! next')
    start, end = interval_of(view.text, '<password>!')

    assert not has_value_shape(
        view.text, start, end, min_length=1, forms=builtin_written_forms(), inert_end=end - 1, inert=DEFAULT_INERT_VALUES
    )
    assert has_value_shape(view.text, start, end, min_length=1, forms=builtin_written_forms(), inert=DEFAULT_INERT_VALUES)


def test_a_stand_in_before_glued_code_marks_is_rejected_with_or_without_an_inert_end() -> None:
    view = TextView('password: <password>. next')
    start, end = interval_of(view.text, '<password>.')

    assert not has_value_shape(
        view.text, start, end, min_length=1, forms=builtin_written_forms(), inert_end=end - 1, inert=DEFAULT_INERT_VALUES
    )
    assert not has_value_shape(view.text, start, end, min_length=1, forms=builtin_written_forms(), inert=DEFAULT_INERT_VALUES)


def test_every_other_clause_reads_the_value_with_its_tail() -> None:
    view = TextView('password: Sunshine. next')
    start, end = interval_of(view.text, 'Sunshine.')

    assert has_value_shape(
        view.text, start, end, min_length=1, forms=builtin_written_forms(), inert_end=end - 1, inert=DEFAULT_INERT_VALUES
    )
    assert view.is_value_shaped(start, end, min_length=1, forms=builtin_written_forms(), inert_end=end - 1)


def view_shapes(text: str, part: str) -> bool:
    start, end = interval_of(text, part)
    return TextView(text).is_value_shaped(start, end, min_length=1, forms=builtin_written_forms())


# Shannon entropy


@pytest.mark.parametrize(('value', 'bits'), [('', 0.0), ('aaaa', 0.0), ('abab', 1.0), ('abcd', 2.0), ('abcdefgh', 3.0)])
def test_shannon_entropy_in_bits_per_character(value: str, bits: float) -> None:
    assert shannon_entropy(value) == pytest.approx(bits)


def test_shannon_entropy_of_an_uneven_distribution() -> None:
    expected = -(0.75 * math.log2(0.75) + 0.25 * math.log2(0.25))

    assert shannon_entropy('aaab') == pytest.approx(expected)


# Properties


@given(st.text(max_size=40))
def test_shannon_entropy_lies_between_zero_and_the_log_of_the_length(value: str) -> None:
    bits = shannon_entropy(value)

    assert bits >= 0.0
    assert bits <= math.log2(max(len(value), 1)) + 1e-9

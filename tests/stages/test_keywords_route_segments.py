"""Tests of a naming word written as the last segment of a route right before a query field, which names nothing."""

import pytest

from secret_redactor import Kind
from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords
from secret_redactor.stages._naming_values import NamingValues
from secret_redactor.stages._text import TextView
from secret_redactor.stages._written_forms import builtin_written_forms
from tests.stages.route_segment_values import HEX32
from tests.stages.route_segment_values import QUERY
from tests.stages.route_segment_values import QUERY_VALUE
from tests.stages.route_segment_values import R14
from tests.stages.route_segment_values import R20
from tests.stages.route_segment_values import R24


def found(text: str) -> list[tuple[str, str]]:
    return [(text[span.start : span.end], span.kind) for span in Keywords().detect(text)]


def found_texts(text: str) -> list[str]:
    return [value for value, _ in found(text)]


@pytest.mark.parametrize(
    'text',
    [
        f'GET /api/v1/tokens?{QUERY} returns the list',
        f'GET /api/tokens?{QUERY}',
        f'GET /tokens?{QUERY}',
        f'GET /api/v1/Tokens?{QUERY}',
        f'GET /api/v1/token?{QUERY}',
        f'GET /api/v1/api key?{QUERY}',
        f'GET /api/v1/api-key?{QUERY}',
        f'GET /api/v1/пароль?{QUERY}',
        'GET /api/v1/secrets?page=2&per_page=50',
        'GET /api/v1/tokens?a=20&offset=40',
        'GET /api/v1/tokens?page.size=20&offset=40',
        'GET /api/v1/tokens?filter[name]=a&offset=40',
    ],
    ids=[
        'three segments',
        'two segments',
        'one segment',
        'capital letter',
        'singular',
        'form with a blank',
        'form with a hyphen',
        'another language',
        'page query',
        'one-letter field',
        'dotted field',
        'bracketed field',
    ],
)
def test_the_query_after_a_naming_segment_is_no_value(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    'text',
    [
        f'GET /api/v1/tokens?t={R24}',
        f'GET /api/v1/secrets?value={R14}',
        f'GET /api/v1/password?p={R14}',
        f'GET /api/v1/secrets?ref={HEX32}',
        f'Try the user/password?x={R14} form',
    ],
    ids=['random under t', 'random under value', 'password under p', 'hex under ref', 'field after a sentence word'],
)
def test_the_stated_cost_a_value_under_a_plain_query_name_is_left(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'Forgot the user/password? It is "{R14}" for now.', [R14]),
        (f'What is the login/password? admin: {R14}', [R14]),
        (f'Forgot the password? It is "{R14}" for now.', [R14]),
        (f'Is it the user/password?"{R14}"', [R14]),
        (f'the user/password?:{R14}', [R14]),
        (f'GET /api/v1/tokens?={R24}', [R24]),
        (f'GET /api/v1/tokens?&{QUERY}', [QUERY_VALUE]),
        (f'GET /api/v1/tokens??{QUERY}', [QUERY_VALUE]),
        ('GET /api/v1/tokens?`limit`=20&offset=40', [QUERY_VALUE]),
        ('GET /api/v1/tokens?"limit"=20&offset=40', [QUERY_VALUE]),
        ("GET /api/v1/tokens?'limit'=20&offset=40", [QUERY_VALUE]),
        ('GET /api/v1/tokens?lim it=20&offset=40', [QUERY_VALUE]),
    ],
    ids=[
        'sentence with a quoted value',
        'sentence with a pair',
        'sentence without the slash',
        'quote after the question mark',
        'no equals sign',
        'empty field name',
        'ampersand first',
        'second question mark',
        'backticked name',
        'double-quoted name',
        'single-quoted name',
        'name with a blank',
    ],
)
def test_without_a_query_field_after_the_question_mark_the_word_reads_as_before(text: str, expected: list[str]) -> None:
    assert found_texts(text) == expected


def test_a_hash_before_the_field_name_leaves_the_word_reading() -> None:
    assert found(f'GET /api/v1/tokens?#x={R14}') != []


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'GET /api/v1/tokens/?{QUERY}', [QUERY_VALUE]),
        (f'GET /api/v1/tokens.json?{QUERY}', [QUERY_VALUE]),
        (f'GET /api/v1/tokens#{QUERY}', [QUERY_VALUE]),
        (f'GET /api/tokens/list?{QUERY}', [QUERY_VALUE]),
        (f'GET /api/v1/access-tokens?{QUERY}', [QUERY_VALUE]),
        (f'GET /api/v1/v2.tokens?{QUERY}', [QUERY_VALUE]),
        (f'tokens?{QUERY}/', [QUERY_VALUE + '/']),
        ('Which token?page=2&per_page=50 was used', ['2&per_page=50']),
        (f'https://example.com/api/v1/tokens?{QUERY}', []),
        (f'The token: {R20} for /api/v1/tokens?limit=20', [R20]),
    ],
    ids=[
        'slash after the word',
        'file suffix',
        'fragment in place of the query',
        'not the last segment',
        'word after a hyphen',
        'word after a dot',
        'word at the start of the text',
        'no slash before the word',
        'url with a scheme',
        'naming word in prose',
    ],
)
def test_a_word_that_is_no_whole_last_segment_reads_as_before(text: str, expected: list[str]) -> None:
    assert found_texts(text) == expected


def test_a_query_name_that_names_a_secret_keeps_its_own_reading() -> None:
    text = f'GET /api/v1/tokens?api_key={R20}&limit=5'

    assert found(text) == [(f'{R20}&limit=5', Kind.API_KEY)]


@pytest.mark.parametrize(
    'text',
    [f'GET /api/v1/login?user=admin:{R14}', f'GET /api/v1/creds?admin:{R14}'],
    ids=['login with a query field', 'creds without a query field'],
)
def test_a_pair_word_as_the_last_segment_keeps_its_reading(text: str) -> None:
    assert found_texts(text) == [R14]


class TestTheArgumentOfFind:
    @staticmethod
    def read(text: str, **arguments: bool) -> list[str]:
        values = NamingValues(NamingWords.builtin(), max_gap=40, min_length=8, forms=builtin_written_forms()).find(
            TextView(text), **arguments
        )
        return [text[value.start : value.end] for value in values]

    def test_by_default_the_query_after_a_naming_segment_is_read(self) -> None:
        assert self.read(f'GET /api/v1/tokens?{QUERY}') == [QUERY_VALUE]

    def test_without_route_queries_it_is_not(self) -> None:
        assert self.read(f'GET /api/v1/tokens?{QUERY}', route_queries=False) == []

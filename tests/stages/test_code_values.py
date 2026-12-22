"""Tests of the two shapes of code that the shared value-shape test rejects: a query clause and a code call."""

import pytest

from secret_redactor.stages._code_values import is_code_call
from secret_redactor.stages._code_values import is_query_clause
from tests.stages.code_values import CODE_CALLS
from tests.stages.code_values import CODE_READINGS
from tests.stages.code_values import NO_CODE_CALLS
from tests.stages.code_values import NO_QUERY_CLAUSES
from tests.stages.code_values import QUERY_CLAUSES
from tests.stages.code_values import QUERY_READINGS

KEYWORDS = (
    'AND',
    'OR',
    'NOT',
    'IS',
    'NULL',
    'IN',
    'LIKE',
    'BETWEEN',
    'WHERE',
    'SELECT',
    'FROM',
    'JOIN',
    'ON',
    'AS',
    'SET',
    'UPDATE',
    'INSERT',
    'INTO',
    'VALUES',
    'DELETE',
    'ORDER',
    'GROUP',
    'BY',
    'HAVING',
    'LIMIT',
    'CASE',
    'WHEN',
    'THEN',
    'ELSE',
    'END',
    'EXISTS',
    'DISTINCT',
    'TRUE',
    'FALSE',
)
OPERATORS = ('=', '==', '!=', '<>', '<', '>', '<=', '>=', '&&', '||')


def query_clause(value: str) -> bool:
    """Return the verdict on the whole text, after asserting the same verdict on the value inside a longer text."""
    text = f'see `{value}` here'
    start = text.index(value)
    inside = is_query_clause(text, start, start + len(value))
    assert is_query_clause(value, 0, len(value)) is inside, value
    return inside


def code_call(value: str) -> bool:
    """Return the verdict on the whole text, after asserting the same verdict on the value inside a longer text."""
    text = f'see `{value}` here'
    start = text.index(value)
    inside = is_code_call(text, start, start + len(value))
    assert is_code_call(value, 0, len(value)) is inside, value
    return inside


@pytest.mark.parametrize('value', QUERY_CLAUSES + QUERY_READINGS)
def test_a_query_clause_is_one(value: str) -> None:
    assert query_clause(value)


@pytest.mark.parametrize('value', NO_QUERY_CLAUSES)
def test_a_value_with_blanks_that_is_no_query_clause_is_none(value: str) -> None:
    assert not query_clause(value)


@pytest.mark.parametrize('value', ['partition=3', 'NOT', 'f (x)', '( )', 'a and b', 'SELECT * FROM tokens'])
def test_no_blank_no_part_a_lowercase_keyword_or_a_star_make_no_query_clause(value: str) -> None:
    assert not query_clause(value)


@pytest.mark.parametrize('keyword', KEYWORDS)
def test_each_keyword_in_capitals_makes_a_query_clause_and_in_any_other_case_none(keyword: str) -> None:
    assert len(KEYWORDS) == 34
    assert query_clause(f'x {keyword} y')
    assert not query_clause(f'x {keyword.lower()} y')
    assert not query_clause(f'x {keyword.title()} y')


@pytest.mark.parametrize('operator', OPERATORS)
def test_each_operator_written_apart_makes_a_query_clause(operator: str) -> None:
    assert query_clause(f'a {operator} b')


@pytest.mark.parametrize('sign', ['===', '+', '*', '-', '!', '=>'])
def test_a_sign_that_is_no_operator_keeps_the_value(sign: str) -> None:
    assert not query_clause(f'a {sign} b')


@pytest.mark.parametrize('value', ['(a = 1)', '((a = 1))', 'a = 1,', 'a = b;', 'f(a = 1));', 'a = 1),'])
def test_opening_parentheses_and_closing_parentheses_commas_and_semicolons_are_read_away(value: str) -> None:
    assert query_clause(value)


@pytest.mark.parametrize('value', ['a = 1(', 'a = ,1', 'a = ;b', 'a = 1;x'])
def test_only_the_opening_and_closing_marks_are_read_away(value: str) -> None:
    assert not query_clause(value)


@pytest.mark.parametrize(
    ('value', 'is_clause'),
    [
        ('x = -1.5', True),
        ('x = 15', True),
        ('x = 1.5', True),
        ('a = 1.', False),
        ('a = .5', False),
        ('a = 1e5', False),
        ('a = 0x1f', False),
        ('a = --1', False),
    ],
)
def test_a_number_is_an_optional_minus_digits_and_an_optional_decimal_part(value: str, is_clause: bool) -> None:
    assert query_clause(value) is is_clause


@pytest.mark.parametrize('value', ['цена = 3', 'x = ٣', 'x = é', 'é(x) = 1'])
def test_names_and_digits_are_ascii(value: str) -> None:
    assert not query_clause(value)


@pytest.mark.parametrize('value', ['used + spare', 'a - b', 'a * b'])
def test_an_arithmetic_sign_written_apart_keeps_the_value(value: str) -> None:
    assert not query_clause(value)


@pytest.mark.parametrize(
    ('value', 'is_clause'),
    [
        ("status = 'active'", True),
        ("status = ''", True),
        ('status = "active"', False),
        ("status = 'act ive'", False),
        ("status = 'it's'", False),
    ],
)
def test_a_literal_is_single_quoted_without_blanks(value: str, is_clause: bool) -> None:
    assert query_clause(value) is is_clause


@pytest.mark.parametrize('value', ['count(*) > 0', 'x IN (1, 2, 3)', 'blue(moon) river 42', 'ab(c!d ef', 'Now(x) y'])
def test_a_call_part_takes_every_character_up_to_the_next_blank(value: str) -> None:
    assert query_clause(value)


@pytest.mark.parametrize('value', ['Blue Moon 5255 Rising', 'BLUE MOON 5255 RISING', 'x y', 'a 1 b'])
def test_names_and_numbers_alone_are_no_query_clause(value: str) -> None:
    assert not query_clause(value)


@pytest.mark.parametrize('value', CODE_CALLS + CODE_READINGS)
def test_a_code_call_is_one(value: str) -> None:
    assert code_call(value)


@pytest.mark.parametrize('value', NO_CODE_CALLS)
def test_a_value_that_is_no_code_call_is_none(value: str) -> None:
    assert not code_call(value)


@pytest.mark.parametrize(
    ('value', 'is_call'),
    [
        ('abc(', True),
        ('_priv(x)', True),
        ('a.b(c)', True),
        ('Get(x)', False),
        ('Summer(2024)', False),
        ('9x(1)', False),
        ('.a(1)', False),
    ],
)
def test_a_call_opens_with_a_lowercase_letter_or_an_underscore(value: str, is_call: bool) -> None:
    assert code_call(value) is is_call


@pytest.mark.parametrize('value', ['hello()world7', 'x::int', 'Summer()2024', 'Dragon::Fire99', '1()', '9::a'])
def test_empty_parentheses_or_a_cast_anywhere_make_a_code_call(value: str) -> None:
    assert code_call(value)


@pytest.mark.parametrize('value', ['Summer:2024', 'Summer(x)y', 'Dragon:Fire99', '(x)', 'x'])
def test_a_value_without_a_call_start_and_without_empty_parentheses_or_a_cast_is_no_code_call(value: str) -> None:
    assert not code_call(value)


@pytest.mark.parametrize('value', ['f(a-b)', 'get-token()', 'a-b(c)', 'f(x)!', 'f(x*y)', 'f(x)$', 'f(x)/'])
def test_a_mark_outside_the_set_keeps_the_value(value: str) -> None:
    assert not code_call(value)


@pytest.mark.parametrize('value', ['é(x)', 'f(é)', 'f(٣)', 'x::é'])
def test_letters_and_digits_of_a_code_call_are_ascii(value: str) -> None:
    assert not code_call(value)


@pytest.mark.parametrize(('value', 'is_call'), [('f(x);', True), ('f(x);;', False), ('f(x);y', False), (';f(x)', False)])
def test_one_semicolon_is_allowed_at_the_end_only(value: str, is_call: bool) -> None:
    assert code_call(value) is is_call


@pytest.mark.parametrize('value', ['f (x)', 'f(x) ', 'a() b', 'x ::int'])
def test_a_value_with_a_blank_is_no_code_call(value: str) -> None:
    assert not is_code_call(value, 0, len(value))


@pytest.mark.parametrize('value', QUERY_CLAUSES + QUERY_READINGS + NO_QUERY_CLAUSES)
def test_no_value_with_blanks_is_a_code_call(value: str) -> None:
    assert not code_call(value)


@pytest.mark.parametrize('value', CODE_CALLS + CODE_READINGS + NO_CODE_CALLS)
def test_no_value_without_a_blank_is_a_query_clause(value: str) -> None:
    assert not query_clause(value)


def test_each_function_reads_only_the_given_range() -> None:
    text = 'x = 1 AND y'

    assert is_query_clause(text, 0, 5)
    assert not is_query_clause(text, 0, 1)
    assert is_code_call('ab()cd', 0, 4)
    assert not is_code_call('ab()cd', 4, 6)
    assert not is_code_call('review2024 get()', 0, 10)
    assert not is_code_call('review2024 x::y', 0, 10)
    assert not is_code_call('build_ref(1)', 0, 9)

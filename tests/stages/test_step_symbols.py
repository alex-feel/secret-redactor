"""Tests of how the stages read a step symbol written for a password.

The symbol is a capital letter and one or two digits or `x`, a capital letter, a lowercase letter
and one or two digits, or two capital letters.
"""

import pytest

from secret_redactor import Kind
from secret_redactor.stages import Allowlist
from secret_redactor.stages import AuthHeaders
from secret_redactor.stages import TokenShape
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import UrlCredentials


def found(stage: UrlCredentials | AuthHeaders | TokenShapes, text: str) -> list[str]:
    return [text[span.start : span.end] for span in stage.detect(text)]


@pytest.mark.parametrize(
    'line',
    [
        'password=P2',
        'password=P12 next',
        'password=Px',
        'pwd=P2',
        'PWD=P2',
        'password=P2;',
        'password="P2"',
        'password=`P2`',
        '--password=P4',
        'mysql -u app --password=P4 app',
        'postgresql://app:P2@db.example.com/app',
        'postgresql://app:A1@db.example.com/app',
        'Server=db.example.com;Uid=app;Pwd=P2;',
        'Server=db.example.com;Database=app;User Id=app;Password=Px;',
        'cache.example.com:6379,password=P2,ssl=true',
        'curl -u admin:P2 https://example.com',
        'https://example.com/api?password=P2',
        'https://example.com/api?token=P2',
        'https://example.com/api?api_key=K7&page=2',
        'https://example.com/#password=P2',
        'login=L2, password=P2',
        'user=U1 password=P1 host=db.example.com',
    ],
)
def test_url_credentials_leave_a_step_symbol(line: str) -> None:
    assert UrlCredentials().detect(line) == []


@pytest.mark.parametrize(
    'line',
    [
        'Authorization: Bearer P2',
        'Authorization: Token P2',
        'Authorization: Basic P2',
        'X-Api-Key: K7',
        'Private-Token: P2',
    ],
)
def test_auth_headers_leave_a_step_symbol(line: str) -> None:
    assert AuthHeaders().detect(line) == []


def test_a_shape_of_the_callers_own_leaves_a_bare_step_symbol() -> None:
    stage = TokenShapes([TokenShape('made-up', r'K\S+', Kind.TOKEN)])

    assert found(stage, 'K12 next') == []
    assert found(stage, 'K123 next') == ['K123']


@pytest.mark.parametrize('value', ['tok_A1', 'tok_P12', 'tok_Px'])
def test_a_shape_of_the_callers_own_leaves_a_step_symbol_after_its_declared_prefix(value: str) -> None:
    stage = TokenShapes([TokenShape('made-up', r'tok_[A-Za-z0-9]{2,}', Kind.TOKEN, prefixes=('tok_',))])

    assert found(stage, f'{value} next') == []


@pytest.mark.parametrize('value', ['tok_a1', 'tok_A1b2'])
def test_a_shape_of_the_callers_own_reports_a_value_beside_the_form(value: str) -> None:
    stage = TokenShapes([TokenShape('made-up', r'tok_[A-Za-z0-9]{2,}', Kind.TOKEN, prefixes=('tok_',))])

    assert found(stage, f'{value} next') == [value]


@pytest.mark.parametrize(
    'value',
    [
        'p2',
        'P123',
        'P2x9',
        '1A',
        'pX',
        '\u04202',
        'P123,',
        'P123.',
        'P123)',
        'pw1',
        'PAB',
        'Pwd1',
        'Pw123',
        'pA',
        'PA1',
        'Pa',
        'Pw123,',
        'Pw123.',
        'PAB.',
        'PAB)',
    ],
)
def test_url_credentials_report_a_value_beside_the_form(value: str) -> None:
    assert found(UrlCredentials(), f'password={value}') == [value]


@pytest.mark.parametrize(
    'line',
    [
        'password=Pw1',
        'password=Pq12',
        'password=PA',
        'pwd=Pw1',
        'PWD=PA',
        'password=Pw1;',
        'password="Pw1"',
        'password=`PA`',
        '--password=Pw1',
        '--pwd=PA',
        'mysql -u app --password=Pw1 app',
        'postgresql://app:Pw1@db.example.com/app',
        'postgresql://app:PA@db.example.com/app',
        'redis://:Pq12@cache.example.com:6379/0',
        'Server=db.example.com;Uid=app;Pwd=Pw1;',
        'Server=db.example.com;Database=app;User Id=app;Password=PA;',
        'cache.example.com:6379,password=PA,ssl=true',
        'curl -u admin:Pw1 https://example.com',
        'https://example.com/api?password=Pw1',
        'https://example.com/api?token=PA',
        'https://example.com/api?api_key=Pw1&page=2',
        'https://example.com/#password=Pw1',
        'login=L2, password=Pw1, region=eu1',
        'user=U1 password=PA host=db.example.com',
    ],
)
def test_url_credentials_leave_a_wider_step_symbol(line: str) -> None:
    assert UrlCredentials().detect(line) == []


@pytest.mark.parametrize(
    'line',
    [
        'Authorization: Bearer Pw1',
        'Authorization: Token PA',
        'Authorization: Basic Pw1',
        'X-Api-Key: PA',
        'X-Auth-Token: Pq12',
    ],
)
def test_auth_headers_leave_a_wider_step_symbol(line: str) -> None:
    assert AuthHeaders().detect(line) == []


def test_a_shape_of_the_callers_own_leaves_a_bare_wider_step_symbol() -> None:
    stage = TokenShapes([TokenShape('made-up', r'K\S+', Kind.TOKEN)])

    assert found(stage, 'Ka12 next') == []
    assert found(stage, 'KA next') == []
    assert found(stage, 'K123 next') == ['K123']


@pytest.mark.parametrize(
    ('value', 'expected'),
    [('tok_Pw1', []), ('tok_PA', []), ('tok_pa', ['tok_pa']), ('tok_Pw1x', ['tok_Pw1x'])],
)
def test_a_shape_of_the_callers_own_reads_a_wider_step_symbol_after_its_declared_prefix(
    value: str, expected: list[str]
) -> None:
    stage = TokenShapes([TokenShape('made-up', r'tok_[A-Za-z0-9]{2,}', Kind.TOKEN, prefixes=('tok_',))])

    assert found(stage, f'{value} next') == expected


def test_url_credentials_keep_a_semicolon_after_an_option_value() -> None:
    assert found(UrlCredentials(), '--password=P123;') == ['P123;']


def test_auth_headers_report_a_value_beside_the_form_with_a_glued_comma() -> None:
    assert found(AuthHeaders(), 'Authorization: Bearer P123,') == ['P123,']


@pytest.mark.parametrize(
    ('line', 'symbol'),
    [
        ('postgresql://app:P2@db.example.com/app', 'P2'),
        ('https://example.com/api?password=P2', 'P2'),
        ('https://example.com/api?token=P2', 'P2'),
        ('https://example.com/api?api_key=K7&page=2', 'K7'),
        ('https://example.com/#password=P2', 'P2'),
        ('curl -u admin:P2 https://example.com', 'P2'),
        ('postgresql://app:Pw1@db.example.com/app', 'Pw1'),
        ('https://example.com/api?token=PA', 'PA'),
        ('curl -u admin:Pw1 https://example.com', 'Pw1'),
    ],
)
def test_the_allowlist_marks_no_step_symbol(line: str, symbol: str) -> None:
    start = line.index(symbol)
    end = start + len(symbol)

    assert all(span.end <= start or span.start >= end for span in Allowlist().detect(line))

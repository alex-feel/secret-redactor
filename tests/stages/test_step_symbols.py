"""Tests of how the stages read a step symbol, a capital letter and one or two digits or `x`, written for a password."""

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
    ['p2', 'PA', 'Pw1', 'P123', 'P2x9', '1A', 'PX', 'pX', '\u04202', 'P2,', 'P2.', 'P2)'],
)
def test_url_credentials_report_a_value_beside_the_form(value: str) -> None:
    assert found(UrlCredentials(), f'password={value}') == [value]


def test_url_credentials_keep_a_semicolon_after_an_option_value() -> None:
    assert found(UrlCredentials(), '--password=P4;') == ['P4;']


def test_auth_headers_report_a_symbol_with_a_glued_comma() -> None:
    assert found(AuthHeaders(), 'Authorization: Bearer P2,') == ['P2,']


@pytest.mark.parametrize(
    ('line', 'symbol'),
    [
        ('postgresql://app:P2@db.example.com/app', 'P2'),
        ('https://example.com/api?password=P2', 'P2'),
        ('https://example.com/api?token=P2', 'P2'),
        ('https://example.com/api?api_key=K7&page=2', 'K7'),
        ('https://example.com/#password=P2', 'P2'),
        ('curl -u admin:P2 https://example.com', 'P2'),
    ],
)
def test_the_allowlist_marks_no_step_symbol(line: str, symbol: str) -> None:
    start = line.index(symbol)
    end = start + len(symbol)

    assert all(span.end <= start or span.start >= end for span in Allowlist().detect(line))

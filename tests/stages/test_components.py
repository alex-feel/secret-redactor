"""Tests of the components a widened finding may grow to."""

import pytest

from secret_redactor.stages._components import token_components
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView
from tests.stages.position_reading import PLACEHOLDER
from tests.stages.position_reading import components
from tests.stages.position_reading import generated_bot_token

# Widening components


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('one two', ['one', 'two']),
        (
            'https://alice:pw@example.com:8443/a/b?token=t&q=1#access_token=f&s=2',
            ['https', 'alice', 'pw', 'example.com', '8443', 'a', 'b', 'token', 't', 'q', '1', 'access_token', 'f', 's', '2'],
        ),
        ('[label](https://example.com/x)', ['label', 'https', 'example.com', 'x']),
        ('export DB_PASS=Xy7!pw', ['export', 'DB_PASS', 'Xy7!pw']),
        ('conf=Xy7=kP9q', ['conf', 'Xy7=kP9q']),
        ('conf = Xy7=kP9q', ['conf', '=', 'Xy7', 'kP9q']),
        ('conf: Xy7=kP9q', ['conf', 'Xy7', 'kP9q']),
        ('Cookie: session=abc', ['Cookie', 'session', 'abc']),
        ('Server=db;Password=p&ss;w0rd;Database=main', ['Server', 'db', 'Password', 'p&ss;w0rd', 'Database', 'main']),
        ('curl -u alice@example.com:Xy7!pw', ['curl', '-u', 'alice@example.com', 'Xy7!pw']),
        ('NAME=postgres://u:p@example.com/db', ['NAME', 'postgres', 'u', 'p', 'example.com', 'db']),
        (f'ab{PLACEHOLDER}cd', ['ab', 'cd']),
        ('(Xy7!pw).', ['Xy7!pw).']),
        ('see Xy7!pw. next', ['see', 'Xy7!pw', 'next']),
        ('see Xy7!pw.', ['see', 'Xy7!pw.']),
        ('id=Xy7!pw. next', ['id', 'Xy7!pw.', 'next']),
        ('x = Xy7!pw. next', ['x', '=', 'Xy7!pw', 'next']),
        ('NAME:=v x:y', ['NAME', 'v', 'x', 'y']),
        (
            'jdbc:sqlserver://db:1433;user=app;password=Xy7!pw',
            ['jdbc', 'sqlserver', 'db', '1433', 'user', 'app', 'password', 'Xy7!pw'],
        ),
        (
            'jdbc:jtds:sqlserver://db/main;password=Xy7;w&x',
            ['jdbc', 'jtds:', 'sqlserver', 'db', 'main', 'password', 'Xy7;w&x'],
        ),
        ('https://example.com/page#section-2', ['https', 'example.com', 'page', 'section-2']),
        (
            '127.0.0.1:6379,password=Xy7!pw,ssl=True,abortConnect=False',
            ['127.0.0.1:6379', 'password', 'Xy7!pw', 'ssl', 'True', 'abortConnect', 'False'],
        ),
        ('192.168.1.20:6380,password=Xy7!pw', ['192.168.1.20:6380', 'password', 'Xy7!pw']),
        (
            'DRIVER={ODBC Driver 18 for SQL Server};SERVER=db;UID=app;PWD=Xy7!pw',
            ['DRIVER', '{ODBC', 'Driver', '18', 'for', 'SQL', 'Server}', 'SERVER', 'db', 'UID', 'app', 'PWD', 'Xy7!pw'],
        ),
        ('Server};Uid=app;Pwd=Xy7!pw;Encrypt=yes;', ['Server}', 'Uid', 'app', 'Pwd', 'Xy7!pw', 'Encrypt', 'yes;']),
    ],
)
def test_token_components(text: str, expected: list[str]) -> None:
    assert components(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('PASSWORD=Xy=7q#abc', ['PASSWORD', 'Xy=7q#abc']),
        ('config=a=Xy7#mQ2', ['config', 'a=Xy7#mQ2']),
        ('KEY=abc==', ['KEY', 'abc==']),
    ],
)
def test_a_value_holding_an_equals_sign_stays_one_component(text: str, expected: list[str]) -> None:
    assert components(text) == expected


@pytest.mark.parametrize(
    'text',
    [
        'jdbc:sqlserver://db:1433;user=app;password=Xy7;w&x;encrypt=true',
        'jdbc:jtds:sqlserver://db:1433/main;user=app;password=Xy7!pw',
    ],
)
def test_a_connection_password_inside_a_url_is_its_own_component(text: str) -> None:
    view = TextView(text)
    [position] = credential_positions(view)

    assert position.source == CredentialSource.CONNECTION_STRING
    assert (position.start, position.end) in token_components(view)


GLUED = 'Xy7' + 'kQ2'
CURL_PASSWORD = 'Pq4' + 'wZ8'


def test_the_p_of_a_client_splits_from_its_glued_password() -> None:
    assert components(f'mysql -u app -p{GLUED} shop') == ['mysql', '-u', 'app', '-p', GLUED, 'shop']


def test_a_client_password_and_a_curl_password_on_one_line_both_split() -> None:
    text = f'curl -u admin:{CURL_PASSWORD} https://example.com/ && mysql -u app -p{GLUED}'
    parts = components(text)

    assert parts[:4] == ['curl', '-u', 'admin', CURL_PASSWORD]
    assert parts[-2:] == ['-p', GLUED]


def test_a_client_port_stays_one_component_unless_the_view_leaves_no_port() -> None:
    text = 'mysql -h db -p3306'
    view = TextView(text, client_ports=frozenset())

    assert components(text)[-1] == '-p3306'
    assert [text[start:end] for start, end in token_components(view)][-2:] == ['-p', '3306']


def test_the_p_of_another_command_stays_one_component() -> None:
    """A control on both trees."""
    assert components(f'sshpass -p{GLUED} ssh host')[1] == f'-p{GLUED}'


def test_bot_path_segment_is_one_component() -> None:
    token = generated_bot_token(2)

    assert components(f'https://example.com/bot{token}/getMe') == ['https', 'example.com', f'bot{token}', 'getMe']

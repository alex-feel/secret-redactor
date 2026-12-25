"""Tests of the assignment recognizer and the port parameters read over it."""

import random
import time

import pytest

from benchmark import synth
from secret_redactor.stages._assignments import Assignment
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._assignments import option_inner_name
from secret_redactor.stages._assignments import port_parameters
from secret_redactor.stages._text import TextView
from tests.stages.position_reading import PLACEHOLDER
from tests.stages.position_reading import assigned

TOKEN_RU = '\u0422\u043e\u043a\u0435\u043d'
"""The Russian word for 'token', written with escapes so the source holds only ASCII."""


# Assignments


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('NAME=value', [('NAME', 'value')]),
        ('export DB_PASS=Xy7!pw', [('DB_PASS', 'Xy7!pw')]),
        ('password: Xy7!pw', [('password', 'Xy7!pw')]),
        ('db.password:\tXy7!pw', [('db.password', 'Xy7!pw')]),
        ('NAME := value', [('NAME', 'value')]),
        ('NAME:=value', [('NAME', 'value')]),
        ('NAME = value', [('NAME', 'value')]),
        ('NAME\t=\tvalue', [('NAME', 'value')]),
        ('db_password = "Xy 7!pw"', [('db_password', 'Xy 7!pw')]),
        ("client_secret = 'Xy7!pw'", [('client_secret', 'Xy7!pw')]),
        ('[default]\naws_secret_access_key = Xy7!pw', [('aws_secret_access_key', 'Xy7!pw')]),
        ('a = b = c', [('a', 'b'), ('b', 'c')]),
        ('Token: `Xy7!pw`', [('Token', 'Xy7!pw')]),
        (
            '{"password": "Xy 7!pw", \'token\':\'t9\', "port": 5432}',
            [('password', 'Xy 7!pw'), ('token', 't9'), ('port', '5432}')],
        ),
        ('A=1\nB="two words"\nC=', [('A', '1'), ('B', 'two words')]),
        ('a=b=c', [('a', 'b=c'), ('b', 'c')]),
        ('--password=Xy7!pw', [('password', 'Xy7!pw')]),
        ('DATABASE_URL=postgres://app:pw@example.com/db', [('DATABASE_URL', 'postgres://app:pw@example.com/db')]),
    ],
)
def test_assignment_forms(text: str, expected: list[tuple[str, str]]) -> None:
    assert assigned(text) == expected


@pytest.mark.parametrize(
    'text',
    [
        f'{TOKEN_RU}: `Xy7!pw`',
        'NAME =value',
        'NAME == value',
        'NAME = ',
        'password:Xy7!pw',
        '---password=Xy7!pw',
        '--password: Xy7!pw',
        '9name=value',
        'https://example.com/?a=b&c=d#e=f',
        'NAME= value',
        f'NAME={PLACEHOLDER}',
    ],
)
def test_no_assignment(text: str) -> None:
    assert assigned(text) == []


def test_assignments_are_value_objects() -> None:
    assert assignments(TextView('a=b')) == [Assignment(name=(0, 1), value=(2, 3))]


# port parameters of key-value connection strings

CONNECTION_PASSWORD = synth.random_string(random.Random(20261222), synth.ALNUM, 20)
CONNECTION_PLACEHOLDER = '[redacted password 1]'
ARABIC_INDIC_PORT = '٥٤٣٢'
"""The digits 5432 written in Arabic-Indic digits, which are no ASCII digits."""


def port_values(text: str) -> list[str]:
    return [text[start:end] for start, end in port_parameters(text, assignments(TextView(text)))]


@pytest.mark.parametrize(
    ('text', 'port'),
    [
        ('host=db.example.com port=5432 dbname=app connect_timeout=10', '5432'),
        (f'Host=db.example.com;Port=5432;Database=app;Username=app;Password={CONNECTION_PASSWORD}', '5432'),
        ('Server=db.example.com;Port=1433;Database=app', '1433'),
        ('pg_dump --host=db.example.com --port=5432 --dbname=app', '5432'),
        ('HOST=db.example.com PORT=5432', '5432'),
        ('host=db.example.com port="5432"', '5432'),
        ('connect to host=db.example.com port=5432.', '5432'),
        ('host=db.example.com port=05432', '05432'),
        ('host=db.example.com port=65535', '65535'),
        ('port: 5432 host=db.example.com', '5432'),
        (f'port=5432 password={CONNECTION_PASSWORD}', '5432'),
        (f'Port=5432;Password={CONNECTION_PASSWORD}', '5432'),
        ('host=db.example.com port=5432\r\nuser=app', '5432'),
    ],
)
def test_a_port_beside_a_documented_parameter_is_a_port_parameter(text: str, port: str) -> None:
    assert port_values(text) == [port]


@pytest.mark.parametrize(
    'text',
    [
        'host=db.example.com port=65536',
        'host=db.example.com port=70000',
        'host=db.example.com port=543210',
        f'host=db.example.com port={CONNECTION_PASSWORD}',
        'PGHOST=db.example.com PGPORT=5432',
        'host=db.example.com db_port=5432',
        '{"host": "db.example.com", "port": 5432}',
        'Port = 5432; Host = db.example.com',
        'host=db.example.com\nport=5432',
        'host=db.example.com\r\nport=5432',
        f'port=5432 password={CONNECTION_PLACEHOLDER}',
        f'Port=5432;Password={CONNECTION_PLACEHOLDER}',
        'host=db.example.com port=5432,5433 dbname=app',
        'set port=5432 and retry',
        'Data Source=db.example.com;Port=1433',
        f'host=db.example.com port={ARABIC_INDIC_PORT}',
        'jdbc:sqlserver://db.example.com;port=1433;user=app',
    ],
)
def test_a_port_alone_out_of_range_or_not_beside_a_documented_parameter_is_none(text: str) -> None:
    assert port_values(text) == []


def test_many_port_lines_are_read_in_linear_time() -> None:
    text = '\n'.join('host=db.example.com port=5432 dbname=app user=app' for _ in range(20_000))
    found = assignments(TextView(text))
    started = time.perf_counter()
    ports = port_parameters(text, found)
    assert time.perf_counter() - started < 5
    assert len(ports) == 20_000


def test_one_line_of_many_ports_is_read_in_linear_time() -> None:
    text = '[' + '{"host": "db.example.com", "port": 5432}, ' * 2_000 + ']'
    found = assignments(TextView(text))
    started = time.perf_counter()
    ports = port_parameters(text, found)
    assert time.perf_counter() - started < 5
    assert ports == []


@pytest.mark.parametrize('inner', ['password', 'nextToken', 'PublicKeyToken'])
def test_an_inner_name_that_names_a_secret_or_ends_in_a_plain_ending_starts_an_assignment(inner: str) -> None:
    text = f'tool --from-literal={inner}=Qw7xZp2LmN4vB8kR'
    start = text.index(inner)

    assert option_inner_name(text, text.index('=')) == (start, start + len(inner))


def test_an_inner_name_that_names_nothing_starts_no_assignment() -> None:
    text = 'tool --from-literal=username=Admin7x'

    assert option_inner_name(text, text.index('=')) is None

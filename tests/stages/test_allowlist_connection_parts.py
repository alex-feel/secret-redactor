"""Tests of the connection-string parts the allowlist marks: a port, a Redis endpoint list and a `jdbc:` prefix."""

import random

import pytest

from benchmark import synth
from tests.stages.allowlist_marks import marked

PASSWORD = synth.random_string(random.Random(20261222), synth.ALNUM, 20)
PLACEHOLDER = '[redacted password 1]'


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('host=db.example.com port=5432 dbname=app connect_timeout=10', [('5432', 'port')]),
        (f'Host=db.example.com;Port=5432;Database=app;Username=app;Password={PASSWORD}', [('5432', 'port')]),
        (
            f'Host=db.example.com;Port=5432;Database=app;Username=app;Password={PLACEHOLDER}',
            [('5432', 'port'), (PLACEHOLDER, 'placeholder')],
        ),
        ('Server=db.example.com;Port=1433;Database=app', [('1433', 'port')]),
        ('pg_dump --host=db.example.com --port=5432 --dbname=app', [('5432', 'port')]),
        ('host=db.example.com port=5432 progress 12/57', [('5432', 'port'), ('12/57', 'count')]),
        ('CONNECTION="host=db.example.com port=5432"', [('5432', 'port')]),
        ('"DefaultConnection": "Host=db.example.com;Port=5432;Database=app"', [('5432', 'port')]),
    ],
)
def test_a_port_beside_a_documented_parameter_is_marked(text: str, expected: list[tuple[str, str]]) -> None:
    assert marked(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (
            f'cache.example.net:6380,password={PASSWORD},ssl=True,abortConnect=False',
            [('cache.example.net:6380', 'endpoints')],
        ),
        (
            f'cache.example.net:6380,password={PLACEHOLDER},ssl=True,abortConnect=False',
            [('cache.example.net:6380', 'endpoints'), (PLACEHOLDER, 'placeholder')],
        ),
        (
            'redis0.example.net:6380,redis1.example.net:6380,allowAdmin=true',
            [('redis0.example.net:6380,redis1.example.net:6380', 'endpoints')],
        ),
        (f'Redis=cache.example.net:6380,password={PASSWORD}', [('cache.example.net:6380', 'endpoints')]),
        (
            f'"Redis": "cache.example.net:6380,password={PASSWORD},ssl=True"',
            [('cache.example.net:6380', 'endpoints')],
        ),
    ],
)
def test_an_endpoint_list_before_a_redis_option_is_marked(text: str, expected: list[tuple[str, str]]) -> None:
    assert marked(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (
            f'jdbc:mysql://db.example.com:3306/app?user=app&password={PASSWORD}',
            [('jdbc:', 'url part'), ('mysql://db.example.com:3306/app?user=app&password=', 'url part')],
        ),
        (
            'url=jdbc:postgresql://db.example.com:5432/app',
            [('jdbc:', 'url part'), ('postgresql://db.example.com:5432/app', 'url part')],
        ),
        (
            'connection string for staging: jdbc:mysql://db.example.com:3306/app',
            [('jdbc:', 'url part'), ('mysql://db.example.com:3306/app', 'url part')],
        ),
        (
            f'jdbc:mysql://app:{PLACEHOLDER}@db.example.com/app',
            [
                ('jdbc:', 'url part'),
                ('mysql://app:', 'url part'),
                (PLACEHOLDER, 'placeholder'),
                ('@db.example.com/app', 'url part'),
            ],
        ),
    ],
)
def test_a_jdbc_prefix_is_marked_as_a_url_part(text: str, expected: list[tuple[str, str]]) -> None:
    assert marked(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'REDIS_PASSWORD=cache.example.net:6380,password={PASSWORD}', []),
        ('DB_PASSWORD=jdbc:mysql://db.example.com:3306/app', []),
        ('DB_PASSWORD="host=db.example.com port=5432"', []),
        (f'token=abc:48213,password={PASSWORD}', []),
        (f'[::1]:6379,password={PASSWORD}', []),
        ('set port=5432 and retry', []),
        ('PGHOST=db.example.com PGPORT=5432', []),
        ('{"host": "db.example.com", "port": 5432}', []),
        ('db1.example.net:27017,db2.example.net:27017', []),
        ('deploy.bot:48213,role=admin', []),
        ('jdbc:oracle:thin:@db.example.com:1521:orcl', []),
        ('xjdbc:mysql://db.example.com/app', [('mysql://db.example.com/app', 'url part')]),
    ],
)
def test_a_secret_value_or_an_unmarked_form_gets_no_new_region(text: str, expected: list[tuple[str, str]]) -> None:
    assert marked(text) == expected


def test_an_endpoint_list_in_a_url_query_stays_inside_the_url_part() -> None:
    text = 'https://app.example.com/cb?redis=cache.example.net:6380,ssl=true'

    assert marked(text) == [(text, 'url part')]


def test_an_endpoint_list_in_a_connection_parameter_of_a_url_stays_unmarked() -> None:
    text = 'jdbc:sqlserver://db.example.com:1433;hosts=cache.example.net:6380,ssl=true'

    assert marked(text) == [('jdbc:', 'url part'), ('sqlserver://db.example.com:1433;hosts=', 'url part')]


def test_a_port_parameter_inside_a_url_stays_unmarked() -> None:
    text = 'jdbc:sqlserver://db.example.com;port=1433;user=app'

    assert marked(text) == [
        ('jdbc:', 'url part'),
        ('sqlserver://db.example.com;port=', 'url part'),
        (';user=', 'url part'),
    ]


def test_a_port_that_opens_a_count_is_marked_as_both() -> None:
    assert sorted(marked('port: 12 of 57 host=db.example.com')) == [('12', 'port'), ('12 of 57', 'count')]

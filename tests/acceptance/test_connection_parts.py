"""Acceptance tests of a connection port, a Redis endpoint list and a `jdbc:` prefix, through the public API."""

import random
import string
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

PASSWORD = synth.random_string(random.Random(20261222), synth.ALNUM, 20)
WORD = synth.random_string(random.Random(20261223), string.ascii_lowercase, 8)
PLACEHOLDER = '[redacted password 1]'
FLAGGED = '[redacted secret 1]'


def redacted_twice(redactor: Redactor, text: str) -> str:
    """Redact a text, check that a second pass changes nothing, and return the first output.

    Returns:
        The redacted text.
    """
    first = redactor.redact(text)
    assert redactor.redact(first) == first
    return first


def stand_in(*flagged: str) -> Redactor:
    """Return the default rules after a stand-in model that flags each string given, vetoed by the allowlist.

    Returns:
        The redactor.
    """
    model = FakeStage('model', values=dict.fromkeys(flagged, Kind.SECRET))
    return Redactor([veto(widen(model), by=Allowlist()), *default_rules()])


@pytest.mark.parametrize(
    'text',
    [
        'host=db.example.com port=5432 dbname=app connect_timeout=10',
        'Server=db.example.com;Port=1433;Database=app',
        'pg_dump --host=db.example.com --port=5432 --dbname=app',
        'redis0.example.net:6380,redis1.example.net:6380,allowAdmin=true',
        'url=jdbc:postgresql://db.example.com:5432/app',
        'jdbc:jtds:sqlserver://db.example.com:1433/app',
    ],
)
def test_the_rules_leave_a_connection_string_without_a_secret_as_written(text: str) -> None:
    assert redacted_twice(Redactor(default_rules()), text) == text


@pytest.mark.parametrize(
    'text',
    [
        f'host=db.example.com port=5432 dbname=app password={PASSWORD}',
        f'Host=db.example.com;Port=5432;Database=app;Username=app;Password={PASSWORD}',
        f'cache.example.net:6380,password={PASSWORD},ssl=True,abortConnect=False',
        f'jdbc:mysql://db.example.com:3306/app?user=app&password={PASSWORD}',
    ],
)
def test_the_rules_replace_the_password_alone(text: str) -> None:
    assert redacted_twice(Redactor(default_rules()), text) == text.replace(PASSWORD, PLACEHOLDER)


@pytest.mark.parametrize(
    ('text', 'flagged'),
    [
        ('host=db.example.com port=5432 dbname=app', '5432'),
        (f'Host=db.example.com;Port=5432;Database=app;Username=app;Password={PLACEHOLDER}', '5432'),
        ('Server=db.example.com;Port=1433;Database=app', '1433'),
        (f'cache.example.net:6380,password={PLACEHOLDER},ssl=True', 'cache.example.net:6380'),
        (
            'redis0.example.net:6380,redis1.example.net:6380,allowAdmin=true',
            'redis0.example.net:6380,redis1.example.net:6380',
        ),
        (f'jdbc:mysql://db.example.com:3306/app?user=app&password={PLACEHOLDER}', 'jdbc:'),
    ],
)
def test_a_model_finding_on_a_port_an_endpoint_list_or_a_jdbc_prefix_is_cut(text: str, flagged: str) -> None:
    assert redacted_twice(stand_in(flagged), text) == text


@pytest.mark.parametrize(
    ('text', 'flagged'),
    [
        (f'Host=db.example.com;Port=5432;Database=app;Username=app;Password={PASSWORD}', '5432'),
        (f'cache.example.net:6380,password={PASSWORD},ssl=True', 'cache.example.net:6380'),
        (f'jdbc:mysql://db.example.com:3306/app?user=app&password={PASSWORD}', 'jdbc:'),
        (f'deploy.bot:48213,password={PASSWORD}', 'deploy.bot:48213'),
    ],
)
def test_beside_a_raw_password_the_password_alone_is_replaced(text: str, flagged: str) -> None:
    assert redacted_twice(stand_in(flagged), text) == text.replace(PASSWORD, PLACEHOLDER)


@pytest.mark.parametrize(
    ('text', 'flagged', 'expected'),
    [
        ('set port=5432 and retry', '5432', f'set port={FLAGGED} and retry'),
        ('PGHOST=db.example.com PGPORT=5432', '5432', f'PGHOST=db.example.com PGPORT={FLAGGED}'),
        ('{"host": "db.example.com", "port": 5432}', '5432', f'{{"host": "db.example.com", "port": {FLAGGED}'),
        ('db1.example.net:27017,db2.example.net:27017', 'db1.example.net:27017,db2.example.net:27017', FLAGGED),
        ('deploy.bot:48213,role=admin', 'deploy.bot:48213', f'{FLAGGED},role=admin'),
        ('jdbc:oracle:thin:@db.example.com:1521:orcl', 'jdbc:', f'{FLAGGED}oracle:thin:@db.example.com:1521:orcl'),
        ('xjdbc:mysql://db.example.com/app', 'xjdbc:', f'{FLAGGED}mysql://db.example.com/app'),
        (
            f'cache.example.net:6380,ssl=True,password={PLACEHOLDER}',
            'cache.example.net:6380,ssl=True',
            f'cache.example.net:6380{FLAGGED},password={PLACEHOLDER}',
        ),
    ],
)
def test_a_model_finding_outside_the_marked_forms_stands(text: str, flagged: str, expected: str) -> None:
    assert stand_in(flagged).redact(text) == expected


@pytest.mark.parametrize(
    ('text', 'flagged'),
    [
        ('host=db.example.com port=48213 dbname=app', '48213'),
        (f'jdbc:{WORD}:mysql://db.example.com/app', WORD),
    ],
)
def test_a_number_assigned_to_port_and_a_subprotocol_word_are_kept_under_a_model_finding(text: str, flagged: str) -> None:
    assert redacted_twice(stand_in(flagged), text) == text


def test_a_port_equal_to_a_password_is_replaced_as_its_copy() -> None:
    text = 'Server=db.example.com;Port=1433;Password=1433'
    expected = f'Server=db.example.com;Port={PLACEHOLDER};Password={PLACEHOLDER}'

    assert redacted_twice(Redactor(default_rules()), text) == expected
    assert redacted_twice(stand_in('1433'), text) == expected


def test_a_port_beside_a_user_name_stays_on_both_passes() -> None:
    text = f'user=app port=5432 password={PASSWORD}'

    assert redacted_twice(stand_in('5432'), text) == text.replace(PASSWORD, PLACEHOLDER)


@pytest.mark.model
@pytest.mark.parametrize(
    'text',
    [
        f'host=git.example.net port=5432 dbname=analytics user=reports password={PLACEHOLDER} sslmode=require',
        'Merged the fix for the report cache, it ships in the next build.\n'
        f'connection string for staging: jdbc:mysql://ci.example.org:3306/analytics?user=reader&password={PLACEHOLDER}&useSSL=true',
        f'export-service connects with `db.example.com:6380,password={PLACEHOLDER},ssl=True,abortConnect=False`',
    ],
)
def test_the_default_pipeline_leaves_a_port_an_endpoint_list_and_a_jdbc_prefix_beside_a_placeholder(
    text: str, model_dir: Path
) -> None:
    with Redactor.default(model_dir) as redactor:
        first = redactor.redact(text)
        again = redactor.redact(first)

    assert first == text
    assert again == text

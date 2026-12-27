"""Acceptance tests of the `host` allowlist mark through the public API: a model finding on a host value is cut.

Every host is made up; a password is built at run time.
"""

import random

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

PASSWORD = synth.random_string(random.Random(20261228), synth.ALNUM, 20)
PLACEHOLDER = '[redacted password 1]'
FLAGGED = '[redacted secret 1]'
RDS = 'prod-orders.cq7v2kx9m4tz.us-east-1.rds.amazonaws.com'
CACHE = 'redis-01.7abc2dq9xk.0001.usw2.cache.amazonaws.com'
IOT = 'a3k7x9q2zm4v8w-ats.iot.eu-central-1.amazonaws.com'
KAFKA = 'b-1.events-prod.x7k2qz.c5.kafka.us-west-2.amazonaws.com'
SQL = 'sql-7x2k9q4zm1.corp.internal'
LIST = 'db1.corp7x2k.internal:27017,db2.corp7x2k.internal:27017'
GATEWAY = '7k2x9q4zm1.execute-api.us-east-1.amazonaws.com'


def stand_in(*flagged: str) -> Redactor:
    """Return the default rules after a stand-in model that flags each string given, vetoed by the allowlist.

    Returns:
        The redactor.
    """
    model = FakeStage('model', values=dict.fromkeys(flagged, Kind.SECRET))
    return Redactor([veto(widen(model), by=Allowlist()), *default_rules()])


def redacted_twice(redactor: Redactor, text: str) -> str:
    """Redact a text, check that a second pass changes nothing, and return the first output.

    Returns:
        The redacted text.
    """
    first = redactor.redact(text)
    assert redactor.redact(first) == first
    return first


@pytest.mark.parametrize(
    ('text', 'flagged'),
    [
        (f'connect to {RDS} now', RDS),
        (f'Resolving {RDS}. failed twice', RDS),
        (f'mqtt {IOT}', IOT),
        (f'broker {KAFKA}:9092 up', f'{KAFKA}:9092'),
        (f'cache {CACHE}', CACHE),
        (f'servers {LIST} ready', LIST),
        ('db1.example.net:27017,db2.example.net:27017', 'db1.example.net:27017,db2.example.net:27017'),
        ('NO_PROXY=localhost,127.0.0.1,.svc.cluster.local,10.0.0.0/8', 'localhost,127.0.0.1,.svc.cluster.local,10.0.0.0/8'),
        (f'sqlcmd -S tcp:{SQL},1433 -Q x', f'tcp:{SQL},1433'),
        (f'Server={SQL}\\SQLEXPRESS2K9Q4Z,1433', f'{SQL}\\SQLEXPRESS2K9Q4Z,1433'),
        (f'DB_HOST={RDS}', RDS),
        (f'host: {RDS}', RDS),
        (f'{{"host": "{RDS}", "port": 5432}}', RDS),
        (f'REDIS_HOST={CACHE}:6379', f'{CACHE}:6379'),
        (f'[db]: {RDS}', RDS),
        ('Server=db.example.com,1433', 'db.example.com,1433'),
    ],
)
def test_a_model_finding_on_a_host_value_leaves_the_text_as_written(text: str, flagged: str) -> None:
    assert redacted_twice(stand_in(flagged), text) == text


@pytest.mark.parametrize(
    ('text', 'flagged', 'expected'),
    [
        (f'DB_PASSWORD={RDS}', RDS, f'DB_PASSWORD={PLACEHOLDER}'),
        (f'api {GATEWAY}', GATEWAY, f'api {FLAGGED}'),
        (
            f'postgres://app7x2k:{PASSWORD}@{RDS}:5432/orders',
            'app7x2k',
            f'postgres://{FLAGGED}:{PLACEHOLDER}@{RDS}:5432/orders',
        ),
    ],
)
def test_a_model_finding_outside_a_host_value_stands(text: str, flagged: str, expected: str) -> None:
    assert redacted_twice(stand_in(flagged), text) == expected


@pytest.mark.parametrize(
    ('text', 'flagged'),
    [
        (f'host {RDS} password {PASSWORD}', RDS),
        (f'mysql -u app -p{PASSWORD} -h {RDS}', RDS),
        (f'Server=tcp:{SQL},1433;Database=orders;User ID=app;Password={PASSWORD}', f'tcp:{SQL},1433'),
    ],
)
def test_beside_a_password_the_rules_replace_the_password_and_the_host_comes_back(text: str, flagged: str) -> None:
    assert redacted_twice(stand_in(flagged), text) == text.replace(PASSWORD, PLACEHOLDER)


@pytest.mark.parametrize(
    ('text', 'flagged', 'expected'),
    [
        ('john.doe,4821', '4821', 'john.doe,4821'),
        ('deploy.bot:48213,build.bot:5021', '48213', 'deploy.bot:48213,build.bot:5021'),
    ],
)
def test_a_secret_written_as_a_host_value_comes_back_when_only_the_model_finds_it(
    text: str, flagged: str, expected: str
) -> None:
    """The cost of the mark: the control before a name that is no Redis option keeps its finding (`test_connection_parts`)."""
    assert stand_in(flagged).redact(text) == expected

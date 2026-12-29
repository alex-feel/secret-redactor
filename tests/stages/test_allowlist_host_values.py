"""Tests of the `host` allowlist mark: a host value the entropy rule leaves, as a token and as an assigned value.

Every host is made up; a password is built at run time.
"""

import functools
import random
import string
import time
from collections.abc import Callable

import pytest

from benchmark import synth
from secret_redactor.stages import DEFAULT_ENDPOINT_SUFFIXES
from secret_redactor.stages import Allowlist
from secret_redactor.stages import Entropy
from secret_redactor.stages._allowlist_regions import connection_parts
from secret_redactor.stages._allowlist_regions import documented_host
from secret_redactor.stages._allowlist_regions import whole_values
from secret_redactor.stages._endpoint_suffixes import endpoint_pattern
from secret_redactor.stages._entropy_shapes import UuidJoinBounds
from secret_redactor.stages._text import TextView
from tests.stages.allowlist_marks import marked

PASSWORD = synth.random_string(random.Random(20261227), synth.ALNUM, 20)
RDS = 'prod-orders.cq7v2kx9m4tz.us-east-1.rds.amazonaws.com'
SHORT_RDS = 'orders.rds.amazonaws.com'
"""A listed host shorter than the entropy rule reads, so only the allowlist's own endings decide its mark."""
CACHE = 'redis-01.7abc2dq9xk.0001.usw2.cache.amazonaws.com'
CACHE_2 = 'redis-02.7abc2dq9xk.0001.usw2.cache.amazonaws.com'
IOT = 'a3k7x9q2zm4v8w-ats.iot.eu-central-1.amazonaws.com'
KAFKA = 'b-1.events-prod.x7k2qz.c5.kafka.us-west-2.amazonaws.com'
KAFKA_LIST = f'{KAFKA}:9092,{KAFKA.replace("b-1", "b-2")}:9092'
SQL = 'sql-7x2k9q4zm1.corp.internal'
LIST = 'db1.corp7x2k.internal:27017,db2.corp7x2k.internal:27017'
ZOOKEEPER = 'zk1.corp7x2k.internal:2181,zk2.corp7x2k.internal:2181/kafka'
NO_PROXY = 'localhost,127.0.0.1,.svc.cluster.local,10.0.0.0/8'
RANDOM_LABEL = 'q7x2k9zm4vc8w1ab3d5f7h9j2l4n6p8r.rds.amazonaws.com'
UUID_HOST = '7f8ab19d-d5b6-9c5b-5517-51c6a3c01d10.svc.cluster.local'
GATEWAY = '7k2x9q4zm1.execute-api.us-east-1.amazonaws.com'
BUCKET = 'assets-7x2k9q.s3.us-east-1.amazonaws.com'
SEARCH = 'search-logs-7x2kq9zm4vc8w1.us-west-1.es.amazonaws.com'
BLOB = 'stprod7x2k9q4zm1.blob.core.windows.net'


def hosts(text: str, stage: Allowlist | None = None) -> list[str]:
    """Return the characters of each `host` mark of a text, in order."""
    return [piece for piece, kind in marked(text, *([stage] if stage else [])) if kind == 'host']


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'connect to {RDS} now', [RDS]),
        (f'Resolving {RDS}. failed twice', [RDS]),
        (f'(see {RDS})', [RDS]),
        (f'mqtt {IOT}', [IOT]),
        (f'broker {KAFKA}:9092 up', [f'{KAFKA}:9092']),
        (f'cache {CACHE}', [CACHE]),
        (f'servers {LIST} ready', [LIST]),
        ('db1.example.net:27017,db2.example.net:27017', ['db1.example.net:27017,db2.example.net:27017']),
        (f'zk {ZOOKEEPER}', [ZOOKEEPER]),
        (f'NO_PROXY={NO_PROXY}', [NO_PROXY]),
        (f'sqlcmd -S tcp:{SQL},1433 -Q x', [f'tcp:{SQL},1433']),
        (f'Server={SQL}\\SQLEXPRESS2K9Q4Z,1433', [f'{SQL}\\SQLEXPRESS2K9Q4Z,1433']),
        (f'Server=tcp:{SQL},1433;Database=orders;User ID=app;Password={PASSWORD}', [f'tcp:{SQL},1433']),
        (f'DB_HOST={RDS}', [RDS]),
        (f'host: {RDS}', [RDS]),
        (f'{{"host": "{RDS}", "port": 5432}}', [RDS]),
        (f'REDIS_HOST={CACHE}:6379', [f'{CACHE}:6379']),
        (f'bootstrap.servers={KAFKA_LIST}', [KAFKA_LIST]),
        (f'DB_PASSWORD={RDS}', []),
        (f'db_secret: {LIST}', []),
        ('brokers:b-1.x7k2q9zm.internal:9092,b-2.x7k2q9zm.internal:9092', []),
        (f'host {RDS} password {PASSWORD}', [RDS]),
        (f'mysql -u app -p{PASSWORD} -h {RDS}', [RDS]),
        (f'postgres://app:{PASSWORD}@{RDS}:5432/orders', []),
        (f'url=https://{RDS}/health', []),
        (f'[db]: {RDS}', [RDS]),
        (f'REDIS={CACHE}:6379,ssl=True,abortConnect=False', []),
        (f'host {UUID_HOST} up', []),
        (f'host {RANDOM_LABEL} up', [RANDOM_LABEL]),
        (f'api {GATEWAY}', []),
        (f'bucket {BUCKET}', []),
        (SEARCH, []),
        (f'account {BLOB}', []),
        (f'host {RDS.upper()}', []),
        ('PGHOST=db7x2k9q.corp7x2k.example PGPORT=5432', []),
        ('Server=db.example.com,1433', ['db.example.com,1433']),
        ('john.doe,4821', ['john.doe,4821']),
        ('pin: john.doe,4821', ['john.doe,4821']),
        ('deploy.bot:48213,build.bot:5021', ['deploy.bot:48213,build.bot:5021']),
        ('deploy.bot:48213,role=admin', []),
        ('the password is john.doe,4821', []),
    ],
)
def test_a_host_value_the_entropy_rule_leaves_is_marked_host(text: str, expected: list[str]) -> None:
    assert hosts(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'[db]: {RDS}', [(RDS, 'host'), (RDS, 'link target')]),
        (f'see [db]({RDS}) now', [(RDS, 'host'), (RDS, 'link target')]),
        (f'REDIS={CACHE}:6379,ssl=True,abortConnect=False', [(f'{CACHE}:6379', 'endpoints')]),
        (f'REDIS={CACHE}:6379,{CACHE_2}:6379,ssl=True', [(f'{CACHE}:6379,{CACHE_2}:6379', 'endpoints')]),
        (
            f'postgres://app:{PASSWORD}@{RDS}:5432/orders',
            [('postgres://app:', 'url part'), (f'@{RDS}:5432/orders', 'url part')],
        ),
        (f'url=https://{RDS}/health', [(f'https://{RDS}/health', 'url part')]),
        (f'host {UUID_HOST} up', [(UUID_HOST, 'joined uuid')]),
    ],
)
def test_the_other_kinds_over_a_host_stand(text: str, expected: list[tuple[str, str]]) -> None:
    assert sorted(marked(text)) == sorted(expected)


@pytest.mark.parametrize(
    ('suffixes', 'text', 'expected'),
    [
        ([], f'connect to {RDS} now', []),
        ([], f'connect to {SHORT_RDS} now', []),
        ([], f'DB_HOST={SHORT_RDS}', []),
        (DEFAULT_ENDPOINT_SUFFIXES, f'connect to {SHORT_RDS} now', [SHORT_RDS]),
        (DEFAULT_ENDPOINT_SUFFIXES, f'DB_HOST={SHORT_RDS}', [SHORT_RDS]),
        ([], f'cache {CACHE}', []),
        ([], f'servers {LIST} ready', [LIST]),
        ([], f'Server={SQL}\\SQLEXPRESS2K9Q4Z,1433', [f'{SQL}\\SQLEXPRESS2K9Q4Z,1433']),
        (DEFAULT_ENDPOINT_SUFFIXES - {'.rds.amazonaws.com'}, f'connect to {RDS} now', []),
        (DEFAULT_ENDPOINT_SUFFIXES - {'.rds.amazonaws.com'}, f'DB_HOST={RDS}', []),
        (DEFAULT_ENDPOINT_SUFFIXES - {'.rds.amazonaws.com'}, f'cache {CACHE}', [CACHE]),
        (DEFAULT_ENDPOINT_SUFFIXES - {'.rds.amazonaws.com'}, f'servers {LIST} ready', [LIST]),
    ],
)
def test_the_host_mark_follows_the_endpoint_suffixes_of_the_allowlist(
    suffixes: frozenset[str], text: str, expected: list[str]
) -> None:
    assert hosts(text, Allowlist(endpoint_suffixes=suffixes)) == expected


@pytest.mark.parametrize(
    ('value', 'without_endings', 'with_default'),
    [
        (RDS, False, True),
        (f'{CACHE}:6379', False, True),
        (RDS.upper(), False, False),
        (GATEWAY, False, False),
        (LIST, True, True),
        (f'tcp:{SQL},1433', True, True),
        ('db.example.com,1433', True, True),
        ('db.example.com', False, False),
        ('', False, False),
    ],
)
def test_a_documented_host_with_no_endings_and_with_the_default(value: str, without_endings: bool, with_default: bool) -> None:
    assert documented_host(value, None) is without_endings
    assert documented_host(value, endpoint_pattern(DEFAULT_ENDPOINT_SUFFIXES)) is with_default


MEGABYTE = 1_000_000
SLOWDOWN = 5
"""How many times longer a reading of text dense in host values may take than of plain `name: value` lines."""
PATTERN = endpoint_pattern(DEFAULT_ENDPOINT_SUFFIXES)
DRAWN = string.ascii_lowercase + string.digits
PUNCTUATION = ['.', ':', ',', '..', '::', ',,', '.:,', ':.', ',.']


def drawn(rng: random.Random, length: int) -> str:
    return ''.join(rng.choice(DRAWN) for _ in range(length))


def rds_host(rng: random.Random) -> str:
    return f'prod-{drawn(rng, 6)}.{drawn(rng, 12)}.us-east-1.rds.amazonaws.com'


def host_list_value(rng: random.Random) -> str:
    label = drawn(rng, 8)
    return ','.join(f'db{n}.{label}.internal:27017' for n in (1, 2, 3))


def prose_line(rng: random.Random) -> str:
    return f'connect to {rds_host(rng)} now and retry'


def list_line(rng: random.Random) -> str:
    return f'servers {host_list_value(rng)} ready; bootstrap.servers={host_list_value(rng)}'


def assignment_line(rng: random.Random) -> str:
    host = rds_host(rng)
    forms = [f'DB_HOST={host}', f'host: {host}', f'{{"host": "{host}", "port": 5432}}', f'REDIS_HOST={host}:6379']
    return rng.choice(forms)


def punctuation_line(rng: random.Random) -> str:
    return ' '.join(rng.choice(PUNCTUATION) for _ in range(12))


PLAIN = 'name: value'
"""The line of the reference megabyte, which holds no host value."""
TEMPLATES: dict[str, Callable[[random.Random], str]] = {
    'prose': prose_line,
    'host lists': list_line,
    'assignments': assignment_line,
    'punctuation': punctuation_line,
}


@functools.cache
def megabyte(template: str) -> TextView:
    rng = random.Random(f'host megabyte:{template}')
    lines: list[str] = []
    size = 0
    while size < MEGABYTE:
        line = PLAIN if template == PLAIN else TEMPLATES[template](rng)
        lines.append(line)
        size += len(line) + 1
    return TextView('\n'.join(lines))


def fewest_seconds(read: Callable[[TextView], object], view: TextView) -> float:
    """Return the fewest seconds of three readings of a view, so a pause of the machine does not count."""
    timings = []
    for _ in range(3):
        started = time.perf_counter()
        read(view)
        timings.append(time.perf_counter() - started)
    return min(timings)


def read_whole_values(view: TextView) -> list[tuple[tuple[int, int], str]]:
    return list(whole_values(view, UuidJoinBounds(), PATTERN, Entropy().min_length))


def read_connection_parts(view: TextView) -> list[tuple[tuple[int, int], str]]:
    return connection_parts(view, PATTERN)


def expected_hosts(template: str, reading: str, view: TextView) -> int:
    """Return how many `host` regions a reading finds in a megabyte, counted from its lines."""
    lines = view.text.split('\n')
    if template == 'prose':
        return len(lines) if reading == 'whole values' else 0
    if template == 'host lists':
        return len(lines)
    if template == 'assignments':
        if reading == 'connection parts':
            return len(lines)
        return sum(1 for line in lines if line.startswith(('host: ', '{')))
    return 0


READINGS: dict[str, Callable[[TextView], list[tuple[tuple[int, int], str]]]] = {
    'whole values': read_whole_values,
    'connection parts': read_connection_parts,
}


@pytest.mark.parametrize('template', ['prose', 'host lists', 'assignments', 'punctuation'])
@pytest.mark.parametrize('reading', ['whole values', 'connection parts'])
def test_the_reading_of_text_dense_in_host_values_takes_about_as_long_as_of_plain_lines(reading: str, template: str) -> None:
    read = READINGS[reading]
    view = megabyte(template)
    found = sum(1 for _, kind in read(view) if kind == 'host')
    plain = fewest_seconds(read, megabyte(PLAIN))

    assert found == expected_hosts(template, reading, view)
    assert fewest_seconds(read, view) < SLOWDOWN * plain

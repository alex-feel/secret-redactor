"""Tests of the entropy rule on a host under a listed endpoint suffix, a host list and a SQL Server server value.

Every host is made up, and the passwords beside a host are built from parts at run time.
"""

import re

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import DEFAULT_ENDPOINT_SUFFIXES
from secret_redactor.stages import Entropy
from secret_redactor.stages import default_rules
from secret_redactor.stages import entropy
from secret_redactor.stages._endpoint_suffixes import endpoint_pattern
from secret_redactor.stages._entropy_shapes import GluedBounds
from secret_redactor.stages._entropy_shapes import UuidJoinBounds
from secret_redactor.stages._entropy_shapes import excluded
from secret_redactor.stages._host_names import endpoint_host
from secret_redactor.stages._host_names import host_list
from secret_redactor.stages._host_names import sql_server_value
from secret_redactor.stages._inert import InertValues

RDS = 'prod-orders.cq7v2kx9m4tz.us-east-1.rds.amazonaws.com'
CACHE = 'redis-01.7abc2dq9xk.0001.usw2.cache.amazonaws.com'
SQL = 'sql-7x2k9q4zm1.corp.example.com'
RANDOM = 'q7x2k9zm4vc8w1ab3d5f7h9j2l4n6p8r'
PASSWORD = 'Xk9mQ2' + 'vR7tLp4wZs'
LONG_PASSWORD = PASSWORD + '8Hn3'
SECRET_1 = '[redacted ' + 'secret 1]'
PASSWORD_1 = '[redacted ' + 'password 1]'
DEFAULT = endpoint_pattern(DEFAULT_ENDPOINT_SUFFIXES)

AS_WRITTEN = [
    f'connect to {RDS} now',
    f'DB_HOST={RDS}',
    f'host: {RDS}',
    'endpoint 7tjus2h91cuno9hc4x.us-west-2.aoss.amazonaws.com ready',
    'host analytics.c4mzq8w1xk2v.us-east-2.redshift.amazonaws.com',
    'docs-cluster.cluster-cx9k2mq7v4ze.us-east-1.docdb.amazonaws.com',
    'graph.cluster-ro-c8kq2zx4m7vw.eu-west-1.neptune.amazonaws.com',
    'broker b-2.events-prod.x7k2qz.c5.kafka.us-west-2.amazonaws.com up',
    'mqtt a3k7x9q2zm4v8w-ats.iot.eu-central-1.amazonaws.com',
    'server sqlmi-prod.9f2k7x4q1zcv.database.windows.net',
    'namespace ns-orders-7x2k9q4z1m.servicebus.windows.net',
    'pg-prod-7k2x9q4zm1.postgres.database.azure.com',
    'mysql-prod-4k8x2q9zv7.mysql.database.azure.com',
    'cluster0-shard-00-01.x7k2q9.mongodb.net',
    'svc worker-7c9f8d6b5-x2k4q.orders.svc.cluster.local',
    CACHE,
    'cache sessions-x7k2q9zm4v.serverless.use1.cache.amazonaws.com',
    'cache sessions-x7k2q9zm4v.public.serverless.use1.cache.amazonaws.com',
    f'REDIS_HOST={CACHE}:6379',
    f'Resolving {RDS}. failed twice',
    'bootstrap.servers=b-1.ev.x7k2qz.c5.kafka.us-west-2.amazonaws.com:9092,b-2.ev.x7k2qz.c5.kafka.us-west-2.amazonaws.com:9092',
    'zk zk1.corp7x2k.internal:2181,zk2.corp7x2k.internal:2181/kafka',
    f'sqlcmd -S tcp:{SQL},1433 -Q x',
    'NO_PROXY=localhost,127.0.0.1,.svc.cluster.local,10.0.0.0/8,x7k2q9zm4v.corp.internal',
    'hosts db-7x2k9q4zm1.corp.internal;db-4k8x2q9zv7.corp.internal|db-9f2k7x4q1z.corp.internal',
    f'Server={SQL}\\SQLEXPRESS2K9Q4Z,1433',
    f'Server={SQL}\\SQL$PROD_2K9Q4Z,1433',
    f'sqlcmd -S tcp:{SQL}\\SQL2K9Q4ZM1X7,1433 -Q x',
    f'url=https://{RDS}/health',
    f'{RANDOM}.rds.amazonaws.com',
]
"""Lines the rule stages return unchanged: every one but the last two has an entropy finding on the base."""

ENTROPY_REPLACED = {
    'brokers:b-1.x7k2q9zm.internal:9092,b-2.x7k2q9zm.internal:9092': f'brokers:{SECRET_1}',
    f'Server={SQL}\\SQLEXPRESS2K9Q4ZM,1433': f'Server={SECRET_1}',
    f'Server={SQL}\\SQL-PROD-2K9Q4Z,1433': f'Server={SECRET_1}',
    f'Server={SQL}\\SQL#PROD2K9Q4Z,1433': f'Server={SECRET_1}',
    f'Server={SQL}\\2K9Q4ZSQLPROD,1433': f'Server={SECRET_1}',
    f'Server={SQL}\\SQLPROD2K9Q4Z_,1433': f'Server={SECRET_1}',
    f'Server={SQL}\\SQL2K9Q4ZM1X7AB3D': f'Server={SECRET_1}',
    'search-logs-7x2kq9zm4vc8w1.us-west-1.es.amazonaws.com': SECRET_1,
    'account stprod7x2k9q4zm1.blob.core.windows.net': f'account {SECRET_1}',
    'api a7k2x9q4zm.execute-api.us-east-1.amazonaws.com': f'api {SECRET_1}',
    'bucket my-bucket-7x2k9q4zm1.s3.us-east-1.amazonaws.com': f'bucket {SECRET_1}',
    'lb k8s-default-web-7x2k9q4zm1-1928374650.us-east-1.elb.amazonaws.com': f'lb {SECRET_1}',
    f'fn {RANDOM}.lambda-url.us-east-1.on.aws': f'fn {SECRET_1}',
    'gql x7k2q9zm4vc8w1ab3d5f7h9j2l.appsync-api.us-east-1.amazonaws.com': f'gql {SECRET_1}',
    'PROD-ORDERS.CQ7V2KX9M4TZ.US-EAST-1.RDS.AMAZONAWS.COM': SECRET_1,
    'b-1.events-prod.x7k2qz.c5.kafka.useast1.amazonaws.com': SECRET_1,
    'b-7x2k9q4zm1-1.mq.us-east-1.amazonaws.com': SECRET_1,
    f'{RANDOM}.rds.amazonaws.com.edge.internal': SECRET_1,
    f'{RANDOM}.rds.amazonaws.com-x7k2q9zm4v.internal': SECRET_1,
}
"""Lines whose value the entropy rule alone replaces: the bounds of the three readings."""

CREDENTIALS = {
    f'DB_PASSWORD={RDS}': ('DB_PASSWORD=' + PASSWORD_1, 'key-values'),
    f'postgres://app:{PASSWORD}@{RDS}:5432/orders': (f'postgres://app:{PASSWORD_1}@{RDS}:5432/orders', 'url-credentials'),
    f'host {RDS} password {LONG_PASSWORD}': (f'host {RDS} password {PASSWORD_1}', 'keywords'),
}
"""A credential beside or in place of a listed host stays replaced, by its own rule alone."""

ALL_LINES = [*AS_WRITTEN, *ENTROPY_REPLACED, *CREDENTIALS]


@pytest.mark.parametrize('line', AS_WRITTEN)
def test_a_listed_endpoint_host_a_host_list_or_a_sql_server_value_comes_back_as_written(line: str) -> None:
    redaction = Redactor(default_rules()).redact_with_findings(line)

    assert redaction.text == line
    assert redaction.findings == ()


@pytest.mark.parametrize(('line', 'expected'), ENTROPY_REPLACED.items())
def test_a_host_outside_the_readings_stays_replaced_by_the_entropy_rule(line: str, expected: str) -> None:
    redaction = Redactor(default_rules()).redact_with_findings(line)

    assert redaction.text == expected
    assert [finding.stages for finding in redaction.findings] == [('entropy',)]


@pytest.mark.parametrize(('line', 'expected'), CREDENTIALS.items())
def test_a_credential_beside_a_listed_host_stays_replaced_by_its_own_rule(line: str, expected: tuple[str, str]) -> None:
    text, stage = expected
    redaction = Redactor(default_rules()).redact_with_findings(line)

    assert redaction.text == text
    assert [finding.stages for finding in redaction.findings] == [(stage,)]


@pytest.mark.parametrize('line', ALL_LINES)
def test_a_second_pass_changes_nothing(line: str) -> None:
    redactor = Redactor(default_rules())
    first = redactor.redact(line)

    assert redactor.redact(first) == first


@pytest.mark.parametrize(
    'value',
    [
        RDS,
        f'{RDS}:5432',
        'a.rds.amazonaws.com',
        'x.kafka.us-west-2.amazonaws.com',
        'x.kafka.us-gov-west-1.amazonaws.com',
    ],
)
def test_an_endpoint_host_is_one_lowercase_host_with_a_label_before_a_listed_ending(value: str) -> None:
    assert endpoint_host(value, DEFAULT)


@pytest.mark.parametrize(
    'value',
    [
        'rds.amazonaws.com',
        'kafka.us-west-2.amazonaws.com',
        f'{RDS}:70000',
        f'{RDS}:',
        f'{RDS}.',
        RDS.upper(),
        'x.kafka.useast1.amazonaws.com',
        f'{RDS}.edge.internal',
    ],
    ids=[
        'no label before',
        'no label before a regional entry',
        'port too high',
        'no port',
        'trailing dot',
        'capitals',
        'no region',
        'longer name',
    ],
)
def test_a_value_outside_the_endpoint_form_is_no_endpoint_host(value: str) -> None:
    assert not endpoint_host(value, DEFAULT)


def test_no_value_is_an_endpoint_host_when_no_ending_is_listed() -> None:
    assert endpoint_pattern(frozenset()) is None
    assert not endpoint_host(RDS, None)


@pytest.mark.parametrize(
    'value',
    [
        f'tcp:{SQL},1433',
        f'{SQL},1433',
        '10.0.12.7,1433',
        'tcp:sql01',
        f'{SQL}\\S,1433',
        f'{SQL}\\SQLEXPRESSPRODXY,1433',
        f'{SQL}\\SQL$PROD,1433',
        f'{SQL}\\SQLPROD$,1433',
        f'{SQL}\\SQL_PROD,1433',
    ],
    ids=[
        'prefix and port',
        'port',
        'address',
        'prefix and one label',
        'one letter',
        '16 letters',
        'dollar inside',
        'dollar last',
        'underscore inside',
    ],
)
def test_a_sql_server_value_reads_the_instance_name_in_sql_servers_form(value: str) -> None:
    assert sql_server_value(value)


@pytest.mark.parametrize(
    'value',
    [
        f'{SQL}\\SQLEXPRESSPRODXYZ,1433',
        f'{SQL}\\SQL-PROD,1433',
        f'{SQL}\\SQL#PROD,1433',
        f'{SQL}\\2SQLPROD,1433',
        f'{SQL}\\_SQLPROD,1433',
        f'{SQL}\\SQLPROD_,1433',
        f'{SQL}\\,1433',
        f'{SQL}\\SQLPRÖD,1433',
        f'{SQL}\\SQLPROD',
        'sql01,1433',
        f'{SQL},70000',
        f'{SQL}, 1433',
    ],
    ids=[
        '17 letters',
        'hyphen',
        'hash',
        'digit first',
        'underscore first',
        'underscore last',
        'no name',
        'letter outside ascii',
        'instance and no port',
        'one label without prefix',
        'port too high',
        'blank after the comma',
    ],
)
def test_a_value_outside_the_sql_server_form_is_no_sql_server_value(value: str) -> None:
    assert not sql_server_value(value)


@pytest.mark.parametrize(
    'value',
    [
        'b-1.corp.internal:9092,b-2.corp.internal:9092',
        'db1.corp.internal;db2.corp.internal|db3.corp.internal',
        'localhost,127.0.0.1,.svc.cluster.local,*.corp.internal,10.0.0.0/8,10.*',
        'zk1.corp.internal:2181,zk2.corp.internal:2181/kafka',
        'localhost:8080,cache.internal',
    ],
    ids=['hosts with ports', 'three separators', 'proxy exclusions', 'zookeeper root', 'localhost with a port'],
)
def test_a_host_list_holds_two_or_more_items_joined_by_a_separator(value: str) -> None:
    assert host_list(value)


@pytest.mark.parametrize(
    'value',
    ['b-1.corp.internal:9092', 'b-1.corp.internal:90x2,b-2.corp.internal:9092'],
    ids=['one item', 'no port'],
)
def test_one_item_or_an_item_whose_port_is_no_port_is_no_host_list(value: str) -> None:
    assert not host_list(value)


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'DB_HOST={RDS}', RDS),
        (
            'bootstrap.servers=b-1.ev.x7k2qz.c5.kafka.us-west-2.amazonaws.com:9092,b-2.ev.x7k2qz.c5.kafka.us-west-2.amazonaws.com:9092',
            'b-1.ev.x7k2qz.c5.kafka.us-west-2.amazonaws.com:9092,b-2.ev.x7k2qz.c5.kafka.us-west-2.amazonaws.com:9092',
        ),
    ],
    ids=['listed host', 'host list'],
)
def test_the_shapes_of_an_excluded_value_are_read_once(monkeypatch: pytest.MonkeyPatch, text: str, value: str) -> None:
    calls: list[tuple[int, int]] = []

    def counting(
        text: str,
        start: int,
        end: int,
        bounds: GluedBounds,
        uuid_joins: UuidJoinBounds,
        inert: InertValues,
        endpoints: re.Pattern[str] | None,
        min_length: int,
    ) -> bool:
        calls.append((start, end))
        return excluded(text, start, end, bounds, uuid_joins, inert, endpoints, min_length)

    monkeypatch.setattr(entropy, 'excluded', counting)
    start = text.index(value)

    assert Entropy().detect(text) == []
    assert calls.count((start, start + len(value))) == 1

"""Tests of the `endpoint_suffixes` setting: its default, its check, where it reaches and what a redactor refuses.

Every host is made up.
"""

from collections.abc import Callable
from collections.abc import Collection
from typing import Any
from typing import cast

import pytest

from secret_redactor import ConfigurationError
from secret_redactor import Redactor
from secret_redactor import default_steps
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import DEFAULT_ENDPOINT_SUFFIXES
from secret_redactor.stages import Allowlist
from secret_redactor.stages import Entropy
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

RDS = 'prod-orders.cq7v2kx9m4tz.us-east-1.rds.amazonaws.com'
CACHE = 'redis-01.7abc2dq9xk.0001.usw2.cache.amazonaws.com'
CACHE_LINES = [CACHE, 'cache sessions-x7k2q9zm4v.serverless.use1.cache.amazonaws.com']
MQ = 'b-7x2k9q4zm1-1.mq.us-east-1.amazonaws.com'
SECRET_1 = '[redacted ' + 'secret 1]'
FOURTEEN = {
    '.rds.amazonaws.com',
    '.cache.amazonaws.com',
    '.aoss.amazonaws.com',
    '.redshift.amazonaws.com',
    '.docdb.amazonaws.com',
    '.neptune.amazonaws.com',
    '.kafka.<region>.amazonaws.com',
    '.iot.<region>.amazonaws.com',
    '.database.windows.net',
    '.servicebus.windows.net',
    '.postgres.database.azure.com',
    '.mysql.database.azure.com',
    '.mongodb.net',
    '.cluster.local',
}


def rules_with(suffixes: Collection[str]) -> Redactor:
    return Redactor(default_rules(endpoint_suffixes=suffixes), endpoint_suffixes=suffixes)


def test_the_default_lists_fourteen_endings() -> None:
    assert DEFAULT_ENDPOINT_SUFFIXES == FOURTEEN


def test_taking_the_cache_entry_out_replaces_the_cache_hosts_and_leaves_the_others() -> None:
    redactor = rules_with(DEFAULT_ENDPOINT_SUFFIXES - {'.cache.amazonaws.com'})

    assert [redactor.redact(line) for line in CACHE_LINES] == [SECRET_1, f'cache {SECRET_1}']
    assert redactor.redact(f'connect to {RDS} now') == f'connect to {RDS} now'


def test_an_added_regional_entry_leaves_its_hosts() -> None:
    assert rules_with(DEFAULT_ENDPOINT_SUFFIXES).redact(MQ) == SECRET_1
    assert rules_with(DEFAULT_ENDPOINT_SUFFIXES | {'.mq.<region>.amazonaws.com'}).redact(MQ) == MQ


def test_with_no_endings_every_single_host_is_read_as_a_random_value() -> None:
    assert rules_with([]).redact(f'connect to {RDS} now') == f'connect to {SECRET_1} now'


ENTRY_POINTS: dict[str, Callable[[Collection[str]], object]] = {
    'entropy': lambda value: Entropy(endpoint_suffixes=value),
    'allowlist': lambda value: Allowlist(endpoint_suffixes=value),
    'redactor': lambda value: Redactor([FakeStage('s')], endpoint_suffixes=value),
    'default rules': lambda value: default_rules(endpoint_suffixes=value),
    'default steps': lambda value: default_steps(FakeStage('model'), endpoint_suffixes=value),
}


@pytest.mark.parametrize('build', ENTRY_POINTS.values(), ids=ENTRY_POINTS.keys())
@pytest.mark.parametrize('value', ['.rds.amazonaws.com', cast(Any, 7)], ids=['single string', 'number'])
def test_every_entry_point_refuses_a_value_that_is_no_collection(
    build: Callable[[Collection[str]], object], value: Collection[str]
) -> None:
    with pytest.raises(ConfigurationError, match='endpoint_suffixes must be a collection of host endings'):
        build(value)


@pytest.mark.parametrize('build', ENTRY_POINTS.values(), ids=ENTRY_POINTS.keys())
@pytest.mark.parametrize(
    'value',
    [['rds.amazonaws.com'], ['.RDS.amazonaws.com'], ['.rds..com'], ['.rds.amazonaws.com.'], [cast(Any, 7)]],
    ids=['no leading dot', 'capital', 'empty label', 'trailing dot', 'no string'],
)
def test_every_entry_point_refuses_a_malformed_entry(build: Callable[[Collection[str]], object], value: list[str]) -> None:
    with pytest.raises(ConfigurationError, match=r"endpoint_suffixes entries must be a '\.' and lowercase labels"):
        build(value)


def test_the_stages_hold_the_value_given_as_a_frozenset() -> None:
    given = ['.rds.amazonaws.com', '.mq.<region>.amazonaws.com']
    expected = frozenset(given)

    assert Entropy(endpoint_suffixes=given).endpoint_suffixes == expected
    assert Allowlist(endpoint_suffixes=given).endpoint_suffixes == expected
    rules = [stage for stage in default_rules(endpoint_suffixes=given) if isinstance(stage, Entropy)]
    assert [stage.endpoint_suffixes for stage in rules] == [expected]
    steps = default_steps(FakeStage('model'), endpoint_suffixes=given)
    allowlists = [vetoing for step in steps if isinstance(vetoing := getattr(step, 'by', None), Allowlist)]
    assert [allowlist.endpoint_suffixes for allowlist in allowlists] == [expected]
    assert [step.endpoint_suffixes for step in steps if isinstance(step, Entropy)] == [expected]
    assert Entropy().endpoint_suffixes == DEFAULT_ENDPOINT_SUFFIXES


@pytest.mark.parametrize(
    ('text', 'value', 'kinds'),
    [
        (f'[db]: {RDS}', RDS, ['host', 'link target']),
        (f'REDIS={CACHE}:6379,ssl=True,abortConnect=False', f'{CACHE}:6379', ['endpoints']),
    ],
    ids=['reference definition', 'redis connection string'],
)
def test_the_allowlists_own_entropy_reading_follows_its_setting(text: str, value: str, kinds: list[str]) -> None:
    start = text.index(value)

    marks = sorted((span.start, span.end, span.kind) for span in Allowlist().detect(text))

    assert marks == [(start, start + len(value), kind) for kind in kinds]
    assert Allowlist(endpoint_suffixes=[]).detect(text) == []


@pytest.mark.parametrize(
    'build',
    [
        lambda: Redactor(default_rules(endpoint_suffixes=[])),
        lambda: Redactor(default_rules(), endpoint_suffixes=[]),
        lambda: Redactor([veto(widen(FakeStage('model')), by=Allowlist(endpoint_suffixes=[])), *default_rules()]),
        lambda: Redactor(default_steps(FakeStage('model'), endpoint_suffixes=[])),
    ],
    ids=['rules differ', 'redactor differs', 'allowlist differs', 'default steps differ'],
)
def test_a_redactor_refuses_stages_whose_endpoint_suffixes_differ_from_its_own(build: Callable[[], object]) -> None:
    with pytest.raises(ConfigurationError, match='leaves other endpoint hosts than the redactor'):
        build()


def test_the_refusal_names_the_stage() -> None:
    with pytest.raises(ConfigurationError, match="the stage 'entropy' leaves other endpoint hosts"):
        Redactor(default_rules(endpoint_suffixes=[]))
    with pytest.raises(ConfigurationError, match="the stage 'allowlist' leaves other endpoint hosts"):
        Redactor(default_steps(FakeStage('model'), endpoint_suffixes=[]))


@pytest.mark.parametrize(
    'build',
    [
        lambda: Redactor(default_rules()),
        lambda: Redactor(default_steps(FakeStage('model'), endpoint_suffixes=[]), endpoint_suffixes=[]),
        lambda: Redactor([FakeStage('s')], endpoint_suffixes=[]),
    ],
    ids=['rules', 'same setting everywhere', 'stage without the attribute'],
)
def test_a_redactor_whose_stages_read_its_endpoint_suffixes_builds(build: Callable[[], object]) -> None:
    build()


@pytest.mark.parametrize('name', ['code', 'sig'])
def test_an_added_entry_leaves_its_host_as_a_route_query_value(name: str) -> None:
    line = f'GET /api/v1/callback?{name}={MQ}'

    assert rules_with(DEFAULT_ENDPOINT_SUFFIXES).redact(line) != line
    assert rules_with(DEFAULT_ENDPOINT_SUFFIXES | {'.mq.<region>.amazonaws.com'}).redact(line) == line

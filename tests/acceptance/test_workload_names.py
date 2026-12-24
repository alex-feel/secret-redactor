"""Acceptance tests of the names Kubernetes gives pods, jobs and machines, through the public API."""

from pathlib import Path

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import Entropy
from secret_redactor.stages import default_rules
from secret_redactor.stages._value_shapes import shannon_entropy
from tests.helpers import FakeStage

NAMESPACED = 'payments/billing-api-7d9f8c6b5d-x2k4p'
LONG = 'billing-api-worker-7d9f8c6b5d-x2k4p'
SHORT = 'web-6b9f7c8d5-x2k4p'
DAEMON = 'log-shipper-7kx9q'
CRON = 'nightly-export-28915740-v2xkp'
STATEFUL = 'search-index-0'
MACHINE = 'harbor-prod-eu1-workers-large-x8kpz-q2wn7'
SHORT_MACHINE = 'prod-pool-md-q2m7z-x2k4p'
GROUPED_KEY = 'qwhzr-plmtk-vbnsd-tkrwz-hjgmb-6g2sk'
"""A made-up key of six lowercase five-character groups that reads as words and a generated suffix."""

ALERT = (
    'FIRING: KubePodNotReady\n'
    f'{NAMESPACED}\n'
    f'Pod {LONG} in namespace payments has been in a non-ready state for longer than 15 minutes.\n'
)
TABLE = (
    'NAME                                   READY   STATUS      RESTARTS   AGE\n'
    f'{LONG}    1/1     Running     0          5d\n'
    f'{DAEMON}                      1/1     Running     2          9d\n'
    f'{CRON}          0/1     Completed   0          3h\n'
    f'{STATEFUL}                         1/1     Running     0          5d\n'
)
MACHINES = (
    'NAME                                         PHASE     AGE\n'
    f'{MACHINE}    Running   12d\n'
    f'{SHORT_MACHINE}                     Running   12d\n'
)
TEXTS = (ALERT, TABLE, MACHINES)
NAMES = (NAMESPACED, LONG, SHORT, DAEMON, CRON, MACHINE, SHORT_MACHINE)
RULES = Redactor(default_rules())


def model_reporting(*values: str) -> Redactor:
    model = FakeStage('model', values=dict.fromkeys(values, Kind.SECRET))
    return Redactor([veto(widen(model), by=Allowlist()), *default_rules()])


def assert_scored(name: str) -> None:
    """Assert that the entropy rule would report the name were it no workload name."""
    stage = Entropy()
    assert len(name) >= stage.min_length
    assert shannon_entropy(name) >= stage.min_bits_per_char


@pytest.mark.parametrize('text', TEXTS)
def test_an_alert_a_pod_table_and_a_machine_list_come_back_as_written(text: str) -> None:
    for name in (NAMESPACED, LONG, MACHINE):
        assert_scored(name)
    names = [name for name in NAMES if name in text]

    assert RULES.redact(text) == text
    assert model_reporting(*names).redact_with_findings(text).findings == ()


@pytest.mark.parametrize(
    'text',
    [
        'node-prod-default-pool-8f3c1b2a-6xq4 is not ready',
        f'license key: {GROUPED_KEY}',
        f'password={NAMESPACED}',
        f'DB_PASSWORD={NAMESPACED}',
    ],
)
def test_a_node_name_and_a_value_in_a_credential_position_stay_replaced(text: str) -> None:
    redacted = RULES.redact(text)

    assert redacted != text
    assert RULES.redact(redacted) == redacted


@pytest.mark.parametrize('text', [f'ok try {GROUPED_KEY} now', f'license: {GROUPED_KEY}'])
def test_a_lowercase_key_that_reads_as_a_name_comes_back_as_written(text: str) -> None:
    assert_scored(GROUPED_KEY)

    assert RULES.redact(text) == text


def test_a_name_found_in_a_credential_position_is_replaced_wherever_it_stands_again() -> None:
    text = f'password={NAMESPACED} and later pod {NAMESPACED} restarted'

    redacted = RULES.redact(text)

    assert NAMESPACED not in redacted
    assert RULES.redact(redacted) == redacted


@pytest.mark.parametrize(
    ('text', 'name'),
    [
        (f'Pod {NAMESPACED} is not ready.', NAMESPACED),
        (f'Pod {SHORT} is not ready.', SHORT),
        (f'restart `{LONG}` now', LONG),
        (f'kubectl logs {NAMESPACED}\nkubectl describe pod {NAMESPACED}', NAMESPACED),
    ],
)
def test_the_veto_cuts_a_model_finding_on_a_name_standing_as_a_token_of_its_own(text: str, name: str) -> None:
    redaction = model_reporting(name).redact_with_findings(text)

    assert redaction.text == text
    assert redaction.findings == ()


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'{{pod="{NAMESPACED}"}}', NAMESPACED),
        (f'FIRING: KubePodNotReady pod={NAMESPACED} severity=warning', NAMESPACED),
        (f'name: {NAMESPACED}', NAMESPACED),
        ('dbadmin / falcon-ridge-987654', 'falcon-ridge-987654'),
    ],
)
def test_a_model_finding_stands_where_the_allowlist_does_not_mark(text: str, value: str) -> None:
    redactor = model_reporting(value)

    redacted = redactor.redact(text)

    assert value not in redacted
    assert redactor.redact(redacted) == redacted


def test_a_model_finding_after_an_assignment_is_copied_onto_the_marked_occurrence() -> None:
    text = f'FIRING: KubePodNotReady pod={NAMESPACED} severity=warning\nPod {NAMESPACED} is not ready.'
    redactor = model_reporting(NAMESPACED)

    redacted = redactor.redact(text)

    assert redacted == (
        'FIRING: KubePodNotReady pod=[redacted secret 1] severity=warning\nPod [redacted secret 1] is not ready.'
    )
    assert redactor.redact(redacted) == redacted


def test_the_rules_replace_a_name_after_password_whatever_the_veto_does() -> None:
    text = f'password={NAMESPACED}'
    redactor = model_reporting(NAMESPACED)

    redacted = redactor.redact(text)

    assert NAMESPACED not in redacted
    assert redactor.redact(redacted) == redacted


@pytest.mark.model
@pytest.mark.parametrize(
    ('text', 'names'),
    [
        (f'Pod {LONG} in namespace payments has been in a non-ready state for longer than 15 minutes.', (LONG,)),
        (TABLE, (LONG, DAEMON, CRON)),
    ],
)
def test_the_default_pipeline_leaves_workload_names_as_written(model_dir: Path, text: str, names: tuple[str, ...]) -> None:
    with Redactor.default(model_dir) as redactor:
        redacted = redactor.redact(text)

    for name in names:
        assert name in redacted

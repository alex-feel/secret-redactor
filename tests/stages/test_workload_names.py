"""Tests of the name a Kubernetes controller gives a workload or a machine: its shape, `Entropy` and the allowlist."""

import random
import uuid

import pytest
from hypothesis import given
from hypothesis import settings
from hypothesis import strategies as st

from benchmark import synth
from secret_redactor.stages import Allowlist
from secret_redactor.stages import Entropy
from secret_redactor.stages import LonePasswords
from secret_redactor.stages import default_rules
from secret_redactor.stages._harmless import WORKLOAD_NAME
from secret_redactor.stages._harmless import is_harmless
from secret_redactor.stages._value_shapes import shannon_entropy
from tests.stages.allowlist_marks import hex_value
from tests.stages.allowlist_marks import marked

WORKLOAD = 'workload name'
NAMESPACED = 'payments/billing-api-7d9f8c6b5d-x2k4p'
"""A Deployment pod with its namespace, 37 characters that score above the entropy floor."""
LONG = 'billing-api-worker-7d9f8c6b5d-x2k4p'
"""A Deployment pod without a namespace, 35 characters that score above the entropy floor."""
SHORT = 'web-6b9f7c8d5-x2k4p'
"""A Deployment pod shorter than the entropy rule's floor of 32 characters."""
GROUPED_KEY = 'qwhzr-plmtk-vbnsd-tkrwz-hjgmb-6g2sk'
"""A made-up key of six lowercase five-character groups that the shape reads as words and a suffix."""
CONTAINER = '容器'
"""'container' in Chinese."""
RESTARTED = '已重启'
"""'has restarted' in Chinese."""

MATCHES = (
    'payments/billing-api-7d9f8c6b5d-x2k4p',
    'billing-api-7d9f8c6b5d-x2k4p',
    'billing-api-7d9f8c6b5d',
    'log-shipper-7kx9q',
    'report-builder-q2m7z',
    'nightly-export-28915740-v2xkp',
    'prod-pool-md-q2m7z-x2k4p',
    'k8s-agent-7d9f8c6b5d-x2k4p',
    'e2e-runner-7kx9q',
    'worker03-sync-7kx9q',
    'cache-001-x2k4p',
    'a' * 63 + '/billing-api-7d9f8c6b5d-x2k4p',
    '7api/billing-api-7d9f8c6b5d-x2k4p',
    'pod/billing-api-worker-7d9f8c6b5d-x2k4p',
    'a' * 63 + '-api-7d9f8c6b5d-x2k4p',
    'web-' + '1' * 63 + '-x2k4p',
    'a' + '1' * 61 + 'b-api-x2k4p',
)
"""Names of every form: Deployment, ReplicaSet, DaemonSet, Job and CronJob pods, a machine, and the length bounds."""

NON_MATCHES = (
    'billing-api-7d9f8c6b5d4-x2k4p',
    'billing-api-7d9f8c6b5a-x2k4p',
    'billing-api-7d9f8c6b52-x2k4p',
    'billing-api-7d9f8c6b5d-x2k4',
    'billing-api-7d9f8c6b5d-x2k4pq',
    'billing-api-7d9f8c6b5d-x2k4a',
    'billing-api-7d9f8c6b5d-x2k40',
    'logshipper-7kx9q',
    'logging/logshipper-7kx9q',
    'Billing-api-7d9f8c6b5d-x2k4p',
    'billing-API-7d9f8c6b5d-x2k4p',
    'billing-api-7d9f8c6b5D-x2k4p',
    'Payments/billing-api-7d9f8c6b5d-x2k4p',
    '-pay/billing-api-7d9f8c6b5d-x2k4p',
    'pay-/billing-api-7d9f8c6b5d-x2k4p',
    'a.b/billing-api-7d9f8c6b5d-x2k4p',
    'a' * 64 + '/billing-api-7d9f8c6b5d-x2k4p',
    '001-web-7d9f8c',
    '7api-billing-7d9f8c6b5d-x2k4p',
    'a1b2c-api-7d9f8c6b5d-x2k4p',
    'billing_api-7d9f8c6b5d-x2k4p',
    'billing--api-7d9f8c6b5d-x2k4p',
    'ops/payments/billing-api-7d9f8c6b5d-x2k4p',
    'node-prod-default-pool-8f3c1b2a-6xq4',
    'web-frontend-checkout-7d9f8c6b5d4f6b8c',
    'billing-api-7d9f8c6b5d-x2k4p\n',
    'a' * 64 + '-api-7d9f8c6b5d-x2k4p',
    'web-' + '1' * 64 + '-x2k4p',
    'a' + '1' * 62 + 'b-api-x2k4p',
)
"""Values that miss one bound: a faulty hash or suffix, one word before a bare suffix, a capital, a faulty
namespace or word, a second `/`, an 8-hex group, a 16-character hash, a line break, and a length past its bound."""

READINGS = (
    ('billing-api-7d9f8-x2k4p', True),
    ('web-7d9f8-x2k4p', False),
    ('web-bcdf4-x2k4p', True),
    ('billing-api-bcdfbcdf456-x2k4p', True),
    ('web-b4c5d-x2k4p', False),
    ('billing-7d9f8c', True),
    ('web-7d9f8c', True),
    ('billing-api-7d9f8c6b5d', True),
    ('web-444444444b', True),
    ('ticket-98765b', True),
    ('billing-api-987654', False),
    ('ticket-987654', False),
    ('order-98765456', False),
    ('web-4444444444', False),
    ('web-456789', False),
    ('falcon-ridge-987654', False),
    ('payments/billing-api-987654', False),
    ('billing-api-987654-x2k4p', True),
    ('web-456789-x2k4p', True),
    ('billing-api-7d9f8c6b5d4', False),
    ('billing-api-7d9f8c6b5a', False),
    ('billing-api-7d9f8c6b52', False),
    ('billing-api-7d9f8', True),
    ('web-7d9f8', False),
    ('falcon-ridge-45678', True),
    ('nightly-export-28915740-45678', True),
    ('prod-pool-md-45678-98765', True),
    ('billing-api-987654-45678', True),
    ('falcon-ridge-45670', False),
    ('ridge-45678', False),
    ('qwhzr-plmtk', False),
    ('qwhzr-plmtk-vbnsd', True),
    (GROUPED_KEY, True),
)
"""How the pattern reads a group by what it can be: a hash that reads as a word or as a suffix, a hash alone
that needs one of `b`, `c`, `d` and `f`, the second copy of the hash's bounds, and a suffix that needs no letter."""


@pytest.mark.parametrize('name', MATCHES)
def test_every_form_of_a_workload_or_machine_name_matches_the_shape(name: str) -> None:
    assert WORKLOAD_NAME.fullmatch(name) is not None
    assert is_harmless(name, 0, len(name))


@pytest.mark.parametrize('value', NON_MATCHES)
def test_a_value_past_a_bound_of_the_shape_does_not_match(value: str) -> None:
    assert WORKLOAD_NAME.fullmatch(value) is None
    assert not is_harmless(value, 0, len(value))


@pytest.mark.parametrize(('value', 'matches'), READINGS)
def test_the_shape_reads_each_group_by_what_it_can_be(value: str, matches: bool) -> None:
    assert (WORKLOAD_NAME.fullmatch(value) is not None) is matches


def entropy_found(text: str) -> list[str]:
    return [text[span.start : span.end] for span in Entropy().detect(text)]


def assert_scored_name(name: str) -> None:
    """Assert that the entropy rule would report the name were it no workload name: long, with a digit, above the floor."""
    stage = Entropy()
    assert len(name) >= stage.min_length
    assert any(character.isdigit() for character in name)
    assert shannon_entropy(name) >= stage.min_bits_per_char


LEFT_BY_ENTROPY = (
    f'Pod {NAMESPACED} is not ready.',
    f'Pod {NAMESPACED}: restarted',
    f'Pod {NAMESPACED}, then the next one',
    f'(restarted {NAMESPACED}). next',
    f'kubectl logs {NAMESPACED}',
    f'restart `{NAMESPACED}` now',
    f'restart "{NAMESPACED}" now',
    f"restart '{NAMESPACED}' now",
    f'see ({NAMESPACED}). next',
    f'see [{NAMESPACED}](https://example.com/builds/42) for the log',
    f'{{pod="{NAMESPACED}"}}',
    f'FIRING: KubePodNotReady pod={NAMESPACED} severity=warning',
    f'name: {NAMESPACED}',
    f'POD_NAME={NAMESPACED}',
    f'GET /api/v1/namespaces/payments/pods/{LONG}/log',
    f'image: registry.example.com/team/{LONG}:v1.8.2',
    f'{CONTAINER}{LONG}{RESTARTED}',
)
"""Lines where the base reports the name, each read by the entropy rule where its shapes are judged."""


@pytest.mark.parametrize('text', LEFT_BY_ENTROPY)
def test_the_entropy_rule_leaves_a_workload_name_wherever_it_judges_the_shape(text: str) -> None:
    for name in (NAMESPACED, LONG):
        assert_scored_name(name)

    assert entropy_found(text) == []


def test_the_same_name_with_a_capital_is_still_reported() -> None:
    name = NAMESPACED.capitalize()
    assert_scored_name(name)

    assert entropy_found(f'Pod {name} is not ready.') == [name]


@pytest.mark.parametrize(
    ('text', 'finding'),
    [
        ('node-prod-default-pool-8f3c1b2a-6xq4 is not ready', 'node-prod-default-pool-8f3c1b2a-6xq4'),
        ('scaled web-frontend-checkout-7d9f8c6b5d4f6b8c up', 'web-frontend-checkout-7d9f8c6b5d4f6b8c'),
        (f'Pod {NAMESPACED}x is not ready', f'{NAMESPACED}x'),
        (f'Pod {NAMESPACED}-extra is not ready', f'{NAMESPACED}-extra'),
        (f'Pods {NAMESPACED},{LONG} restarted', f'{NAMESPACED},{LONG}'),
        ('Pod Billing-api-worker-7d9f8c6b5d-x2k4p restarted', 'Billing-api-worker-7d9f8c6b5d-x2k4p'),
        ('replicaset.apps/billing-api-worker-7d9f8c6b5d', 'replicaset.apps/billing-api-worker-7d9f8c6b5d'),
        (f'see <{NAMESPACED}> now', f'<{NAMESPACED}>'),
        (f'see {{{NAMESPACED}}} now', f'{{{NAMESPACED}}}'),
        (f'see {{{LONG}}} now', f'{{{LONG}}}'),
        (f'see (({NAMESPACED})) now', f'({NAMESPACED})'),
    ],
)
def test_a_value_the_shape_does_not_hold_keeps_its_entropy_finding(text: str, finding: str) -> None:
    assert entropy_found(text) == [finding]


def test_a_lowercase_key_of_five_character_groups_that_reads_as_a_name_is_left_by_the_entropy_rule() -> None:
    assert_scored_name(GROUPED_KEY)
    capitalized = GROUPED_KEY.capitalize()

    assert entropy_found(f'ok try {GROUPED_KEY} now') == []
    assert entropy_found(f'license: {GROUPED_KEY}') == []
    assert entropy_found(f'ok try {capitalized} now') == [capitalized]


@pytest.mark.parametrize(
    ('text', 'name'),
    [
        (f'Pod {NAMESPACED} is not ready.', NAMESPACED),
        (f'Pod {NAMESPACED}: restarted', NAMESPACED),
        (f'kubectl logs {NAMESPACED}', NAMESPACED),
        (f'restart `{NAMESPACED}` now', NAMESPACED),
        (f'restart "{NAMESPACED}" now', NAMESPACED),
        (f'see ({NAMESPACED}). next', NAMESPACED),
        (f'{LONG}   1/1     Running   0          5d', LONG),
        (f'| {LONG} | Running |', LONG),
        (f'[{NAMESPACED}](https://example.com/builds/42)', NAMESPACED),
        (f'Built from: [{NAMESPACED}](https://example.com/builds/42)', NAMESPACED),
        (f'description: Pod {NAMESPACED} is not ready', NAMESPACED),
        (f'restarted {SHORT} today', SHORT),
        (f'see <{SHORT}> now', SHORT),
        (f'see <{LONG}> now', LONG),
        ('scaled checkout-api-7d9f8c6b5d to 3', 'checkout-api-7d9f8c6b5d'),
        ('kubectl get secret default-token-xkcpq', 'default-token-xkcpq'),
        ('the password is qwhzr-plmtk-vbnsd', 'qwhzr-plmtk-vbnsd'),
    ],
)
def test_the_allowlist_marks_a_workload_name_standing_as_a_token_of_its_own(text: str, name: str) -> None:
    assert (name, WORKLOAD) in marked(text)


def workload_marks(text: str) -> list[str]:
    return [value for value, kind in marked(text) if kind == WORKLOAD]


@pytest.mark.parametrize(
    'text',
    [
        f'{{pod="{NAMESPACED}"}}',
        f'description="Pod {NAMESPACED} is not ready"',
        f'FIRING: KubePodNotReady pod={NAMESPACED} severity=warning',
        f' - pod = {NAMESPACED}',
        f'name: {NAMESPACED}',
        f'pod: {NAMESPACED}',
        f'password={NAMESPACED}',
        f'DB_PASSWORD={NAMESPACED}',
        f'DB_PASSWORD: {NAMESPACED}',
        f'token: {NAMESPACED}',
        f'the password is {NAMESPACED}',
        f'GET /api/v1/namespaces/payments/pods/{LONG}/log',
        f'image: registry.example.com/team/{LONG}:v1.8.2',
        f'{CONTAINER}{LONG}{RESTARTED}',
        f'see <{NAMESPACED}> now',
        f'see {{{LONG}}} now',
        'dbadmin / falcon-ridge-987654',
        'your ticket-987654 is open',
        'my recovery code qwhzr-plmtk now',
    ],
)
def test_the_allowlist_leaves_a_name_in_a_larger_piece_an_assignment_or_a_rule_position_unmarked(text: str) -> None:
    assert workload_marks(text) == []


def test_a_short_value_of_words_and_five_digits_of_the_alphabet_is_marked_where_no_rule_reads_it() -> None:
    beside_account = 'dbadmin@example.com\nfalcon-ridge-45678'

    assert workload_marks('dbadmin / falcon-ridge-45678') == ['falcon-ridge-45678']
    assert workload_marks(beside_account) == ['falcon-ridge-45678']
    assert LonePasswords().detect(beside_account) == []
    assert workload_marks('dbadmin / falcon-ridge-45670') == []
    assert workload_marks('dbadmin / ridge-45678') == []
    assert workload_marks('password: falcon-ridge-45678') == []
    assert workload_marks('the password is falcon-ridge-45678') == []


def test_a_name_in_a_url_path_is_part_of_the_url_and_has_no_region_of_its_own() -> None:
    text = f'see https://example.com/logs/{SHORT}/tail'
    start = text.index(SHORT)

    marks = Allowlist().detect(text)

    assert {str(span.kind) for span in marks} == {'url part'}
    assert any(span.start <= start and start + len(SHORT) <= span.end for span in marks)


REQUEST_ID = str(uuid.UUID(int=0x1234567890ABCDEF1234567890ABCDEF))


@pytest.mark.parametrize(
    ('text', 'value', 'kind'),
    [
        (f'fixed in {hex_value(3)}', hex_value(3), 'hex id'),
        (f'image sha256:{hex_value(4, 64)}', f'sha256:{hex_value(4, 64)}', 'digest'),
        (f'request {REQUEST_ID}', REQUEST_ID, 'uuid'),
        ('install fastgrid-1.2.0-py3-none-any.whl', 'fastgrid-1.2.0-py3-none-any.whl', 'package file'),
        ('send /stop@ExampleHelperBot', '/stop@ExampleHelperBot', 'bot command'),
    ],
)
def test_no_piece_of_another_whole_value_kind_changes_kind(text: str, value: str, kind: str) -> None:
    assert marked(text) == [(value, kind)]


WORDS = (
    *('billing', 'api', 'worker', 'ledger', 'export', 'nightly', 'gateway', 'indexer'),
    *('k8s', 'e2e', 'v2', 'worker03', 'pool', 'md', 'cart'),
)
"""Made-up words of a name; none is a naming word or a placeholder word, and the first eight start with a letter alone."""
HASH = '456789bcdf'
SUFFIX = 'bcdfghjklmnpqrstvwxz2456789'
NAMESPACES = ('', 'payments/', 'logging/', 'ops/')
POSITIONS = {
    'bare': 'Pod {} is not ready',
    'backticks': 'restart `{}` now',
    'kubectl': 'kubectl logs {}',
    'pod=': 'FIRING: KubePodNotReady pod={} severity=warning',
    'name:': 'name: {}',
    'password=': 'password={}',
    'DB_PASSWORD:': 'DB_PASSWORD: {}',
    'naming word': 'the password is {}',
    'url': 'see https://example.com/pods/{}/log',
}
FOLLOWERS = ('', '.', ',', ':', ')', ').')
MARKED_POSITIONS = frozenset({'bare', 'backticks', 'kubectl'})
ASSIGNMENT_POSITIONS = frozenset({'pod=', 'name:', 'password=', 'DB_PASSWORD:'})
RULES = default_rules()
ALLOWLIST = Allowlist()


def generated(rng: random.Random, alphabet: str, length: int) -> str:
    return synth.random_string(rng, alphabet, length)


def drawn_name(rng: random.Random) -> str:
    """Draw a name of one form: a Deployment, ReplicaSet, DaemonSet or CronJob pod, or a machine.

    Returns:
        The name, with a namespace in some draws.
    """
    form = rng.choice(('deployment', 'replicaset', 'suffix', 'machine', 'cronjob'))
    words = [rng.choice(WORDS[:8]), *(rng.choice(WORDS) for _ in range(rng.randint(1, 3)))]
    if form == 'deployment':
        tail = [generated(rng, HASH, rng.randint(6, 10)), generated(rng, SUFFIX, 5)]
    elif form == 'replicaset':
        lone = generated(rng, HASH, rng.randint(6, 10))
        while not any(character in 'bcdf' for character in lone):
            lone = generated(rng, HASH, rng.randint(6, 10))
        tail = [lone]
    elif form == 'suffix':
        tail = [generated(rng, SUFFIX, 5)]
    elif form == 'machine':
        tail = [generated(rng, SUFFIX, 5), generated(rng, SUFFIX, 5)]
    else:
        tail = [str(rng.randint(27000000, 29999999)), generated(rng, SUFFIX, 5)]
    return rng.choice(NAMESPACES) + '-'.join(words + tail)


def assert_workload_name_is_marked_where_no_rule_reads_it(seed: int) -> None:
    rng = random.Random(seed)
    name = drawn_name(rng)
    position = rng.choice(sorted(POSITIONS))
    follower = rng.choice(FOLLOWERS) if position == 'bare' else ''
    text = POSITIONS[position].format(name + follower)
    start = text.index(name)
    characters = set(range(start, start + len(name)))
    reported = {offset for stage in RULES for span in stage.detect(text) for offset in range(span.start, span.end)}
    marks = ALLOWLIST.detect(text)
    marked_any = {offset for span in marks for offset in range(span.start, span.end)}
    marked_name = {offset for span in marks if span.kind == WORKLOAD for offset in range(span.start, span.end)}

    assert WORKLOAD_NAME.fullmatch(name) is not None, name
    assert marked_any.isdisjoint(reported), text
    if position in MARKED_POSITIONS:
        assert characters <= marked_name, text
    elif position in ASSIGNMENT_POSITIONS:
        assert characters.isdisjoint(marked_name), text
    elif position == 'naming word':
        if any(character.isdigit() for character in name):
            assert characters.isdisjoint(marked_name), text
        else:
            assert characters <= marked_name, text
    else:
        assert characters.isdisjoint(marked_name), text
        assert {str(span.kind) for span in marks if span.start < start + len(name) and start < span.end} == {'url part'}, text


@settings(max_examples=400, deadline=None)
@given(seed=st.integers(0, 2**32))
def test_a_workload_name_is_marked_where_no_rule_reads_it_and_never_where_one_does(seed: int) -> None:
    assert_workload_name_is_marked_where_no_rule_reads_it(seed)

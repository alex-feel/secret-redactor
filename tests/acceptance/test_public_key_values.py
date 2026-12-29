"""Acceptance tests of a public key assigned as one run of base64 characters, behind a model step, through the public API.

Every value is made up and drawn at run time; the provider shape is joined from parts.
"""

import random
import string

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

_RNG = random.Random(29)
ALNUM = string.ascii_letters + string.digits


def draw(length: int) -> str:
    return ''.join(_RNG.choice(ALNUM) for _ in range(length))


PEER_KEY = draw(34) + 'u+Lq8Rw4/='
PEER_BLOCK = f'[Peer]\nPublicKey = {PEER_KEY}\nAllowedIPs = 10.0.0.2/32'
BLOB = 'AAAAC3NzaC1lZDI1NTE5AAAAI' + draw(43)
SK = 'sk' + '_live_' + draw(24)
PROSE_KEY = draw(34) + 'k+Wp3Zs7/='
URL_VALUE = draw(34)
ROUTE_VALUE = draw(40)


def vetoed(value: str, *, rules: bool) -> Redactor:
    """Return a stand-in model that reports the value, vetoed by the allowlist, with or without the rule stages after it."""
    model = FakeStage('model', values={value: Kind.SECRET})
    return Redactor([veto(widen(model), by=Allowlist()), *(default_rules() if rules else [])])


@pytest.mark.parametrize('rules', [False, True], ids=['model alone', 'with the rules'])
def test_a_model_finding_on_the_key_of_a_peer_block_is_cut_on_both_passes(rules: bool) -> None:
    redactor = vetoed(PEER_KEY, rules=rules)

    first = redactor.redact(PEER_BLOCK)

    assert first == PEER_BLOCK
    assert redactor.redact(first) == PEER_BLOCK


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'public_key: ssh-ed25519 {BLOB} dev@example', BLOB),
        (f'STRIPE_PUBLIC_KEY={SK}', SK),
        (f'public key: {PROSE_KEY}', PROSE_KEY),
        (f'https://example.com/cb?public_key={URL_VALUE}', URL_VALUE),
    ],
    ids=['key line with a blank', 'provider shape', 'prose', 'url parameter'],
)
def test_a_model_finding_outside_the_plain_value_reading_stands(text: str, value: str) -> None:
    redactor = vetoed(value, rules=False)

    output = redactor.redact(text)

    assert value not in output
    assert redactor.redact(output) == output


def test_a_model_finding_on_the_first_query_value_of_a_route_replaces_the_route() -> None:
    text = f'GET items?public_key={ROUTE_VALUE}'
    redactor = vetoed(ROUTE_VALUE, rules=False)

    output = redactor.redact(text)

    assert ROUTE_VALUE not in output
    assert 'public_key' not in output
    assert output.startswith('GET ')

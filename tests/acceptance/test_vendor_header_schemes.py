"""Acceptance tests of a credential after a vendor scheme word and of a Vault service token, through the public API."""

import random
import uuid

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import default_rules

RNG = random.Random(20261222)
UUID = str(uuid.UUID(int=RNG.getrandbits(128), version=4))
HEX_32 = synth.make_hex(RNG, 32)
HEX_40 = synth.make_hex(RNG, 40)
NIL_UUID = '-'.join('0' * length for length in (8, 4, 4, 4, 12))
RULES = Redactor(default_rules())


def vault_token(length: int, *, digit: bool = True) -> str:
    """Return a Vault service token built from its prefix and a random body of the given length.

    Returns:
        The token.
    """
    if not digit:
        return 'hvs.' + synth.random_string(RNG, synth.LETTERS, length)
    return 'hvs.' + synth.random_string(RNG, synth.WORD_DASH, length - 1) + '4'


SHORT_VAULT_TOKEN = vault_token(24)


def redacted_twice(text: str) -> str:
    """Redact a text with the rules, check that a second pass changes nothing, and return the first output.

    Returns:
        The redacted text.
    """
    first = RULES.redact(text)
    assert RULES.redact(first) == first
    return first


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'Authorization: Splunk {UUID}', 'Authorization: Splunk [redacted token 1]'),
        (f'Authorization: GenieKey {UUID}', 'Authorization: GenieKey [redacted api key 1]'),
        (f'Authorization: SSWS {UUID}', 'Authorization: SSWS [redacted token 1]'),
        (f'Authorization: Bot {UUID}', 'Authorization: Bot [redacted token 1]'),
        (f'Authorization: Zoho-oauthtoken {UUID}', 'Authorization: Zoho-oauthtoken [redacted token 1]'),
        (f'Authorization: Splunk {HEX_32}', 'Authorization: Splunk [redacted token 1]'),
        (f'Authorization: GenieKey {HEX_40}', 'Authorization: GenieKey [redacted api key 1]'),
        (
            f'curl -H "Authorization: Splunk {UUID}" https://hec.example.com/services/collector',
            'curl -H "Authorization: Splunk [redacted token 1]" https://hec.example.com/services/collector',
        ),
        (
            f'GET /alerts HTTP/1.1\nHost: api.example.com\nAuthorization: GenieKey {UUID}\n',
            'GET /alerts HTTP/1.1\nHost: api.example.com\nAuthorization: GenieKey [redacted api key 1]\n',
        ),
        (f'vault login {SHORT_VAULT_TOKEN}', 'vault login [redacted token 1]'),
    ],
)
def test_a_credential_after_a_vendor_scheme_word_and_a_short_vault_token_are_replaced(text: str, expected: str) -> None:
    assert redacted_twice(text) == expected


def test_a_value_the_rules_already_replaced_after_a_vendor_scheme_word_takes_its_kind() -> None:
    redaction = RULES.redact_with_findings(f'Authorization: DeepL-Auth-Key {UUID}')

    assert redaction.text == 'Authorization: DeepL-Auth-Key [redacted api key 1]'
    assert sorted(redaction.findings[0].stages) == ['auth-headers', 'keywords']
    assert RULES.redact(redaction.text) == redaction.text


def test_a_short_vault_token_in_prose_is_a_token_shape() -> None:
    redaction = RULES.redact_with_findings(f'use {vault_token(30)} for now')

    assert redaction.text == 'use [redacted token 1] for now'
    assert sorted(redaction.findings[0].stages) == ['entropy', 'token-shapes']
    assert RULES.redact(redaction.text) == redaction.text


@pytest.mark.parametrize(
    'text',
    [
        'Authorization: Splunk ' + synth.random_string(RNG, synth.ALNUM, 6) + '7',
        'Authorization: SSWS ' + synth.random_string(RNG, synth.LETTERS, 20),
        'Authorization: Splunk $SPLUNK_HEC_TOKEN',
        'Authorization: Splunk <hec-token>',
        'Authorization: Splunk YOUR-HEC-TOKEN',
        f'Authorization: Splunk {NIL_UUID}',
        f'Authorization: SplunkHEC {UUID}',
        f'Authorization: Client-ID {HEX_32}',
        f'proxy_set_header Authorization "Splunk {UUID}";',
        f'vault login {vault_token(23)}',
        f'vault login {vault_token(24, digit=False)}',
        'vault login hvs.' + '0' * 24,
    ],
)
def test_stand_ins_short_values_and_other_forms_are_left_as_written(text: str) -> None:
    assert redacted_twice(text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (
            'Authorization: Splunk 12345678-1234-1234-1234-1234567890ab',
            'Authorization: Splunk [redacted token 1]',
        ),
        ('Authorization: Splunk my-token-1', 'Authorization: Splunk [redacted token 1]'),
        ('Authorization: Bot 123456789012345678', 'Authorization: Bot [redacted token 1]'),
        ('vault login hvs.' + '1234567890' + 'abcdefghijklmn', 'vault login [redacted token 1]'),
    ],
)
def test_the_documented_costs_are_replaced(text: str, expected: str) -> None:
    """A documentation sample, a made-up word with a digit, a long id and a sequential Vault body are replaced.

    These are the documented costs of reading a value after a vendor scheme word and a short Vault body.
    """
    assert redacted_twice(text) == expected

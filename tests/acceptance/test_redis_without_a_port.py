"""Acceptance tests of the StackExchange.Redis connection form whose host has no port, under the default rules.

A host without a port opens the form when it is a dotted name, `localhost` or a name without a dot,
such as the service name `redis` of a container network, before a `,` and a documented option.
"""

import random
import re

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import default_rules
from tests.helpers import check_redaction

SEED = 20261213
"""The fixed seed of every generated value in these tests."""

DOCUMENTED = 'contoso5.redis.cache.windows.net,ssl=true,password={key},abortConnect=False'
"""The configuration string StackExchange.Redis documents for a hosted cache, with its key in braces."""

CONTEXTS = {
    'bare': '{form}',
    'in quotes': 'var conn = ConnectionMultiplexer.Connect("{form}");',
    'after Redis=': 'Redis={form}',
    'json string value': '{{"ConnectionStrings": {{"Redis": "{form}"}}}}',
}

FORMS = {
    'documented': DOCUMENTED,
    'localhost': 'localhost,password={key}',
    'ip address': '10.0.0.5,allowAdmin=true,password={key},connectTimeout=5000',
    'password first': 'cache.example.net,password={key},ssl=True,abortConnect=False',
    'with a port': 'cache.example.net:6380,ssl=true,password={key},abortConnect=False',
    'no dot': 'redis,password={key},abortConnect=False',
}
"""Configuration strings whose only secret is the key, with hosts without a port, dotted or not, and one with a port."""


def generated_key() -> str:
    """Make a base64 access key of 44 characters that holds `+`, `/` and the `=` padding.

    Returns:
        The key.
    """
    body = synth.random_string(random.Random(SEED), synth.ALNUM, 41)
    return f'{body[:20]}+{body[20:30]}/{body[30:]}='


def short_passwords() -> list[str]:
    """Make passwords of 6 to 10 letters and digits, short enough that only their position finds them.

    Returns:
        The passwords.
    """
    rng = random.Random(SEED + 1)
    return [synth.random_string(rng, synth.ALNUM, length) for length in range(6, 11)]


def redacted(context: str, template: str, key: str) -> str:
    return CONTEXTS[context].format(form=template.format(key=key))


def assert_only_the_key_is_replaced(redactor: Redactor, context: str, template: str, key: str) -> None:
    text = redacted(context, template, key)

    redaction = redactor.redact_with_findings(text)

    check_redaction(text, redaction)
    assert redaction.text == redacted(context, template, '[redacted password 1]'), text
    assert redactor.redact(redaction.text) == redaction.text


@pytest.mark.parametrize('context', sorted(CONTEXTS))
@pytest.mark.parametrize('name', sorted(FORMS))
def test_only_the_key_is_replaced_and_the_host_and_options_stay(name: str, context: str) -> None:
    assert_only_the_key_is_replaced(Redactor(default_rules()), context, FORMS[name], generated_key())


@pytest.mark.parametrize('context', sorted(CONTEXTS))
def test_a_short_password_is_found(context: str) -> None:
    redactor = Redactor(default_rules())
    for password in short_passwords():
        assert_only_the_key_is_replaced(redactor, context, DOCUMENTED, password)


@pytest.mark.parametrize('context', sorted(CONTEXTS))
def test_a_host_that_opens_no_form_goes_into_the_placeholder_only_where_the_entropy_rule_reports_the_token(
    context: str,
) -> None:
    redactor = Redactor(default_rules())
    for key in [generated_key(), *short_passwords()]:
        text = redacted(context, 'cache_01.example.net,password={key},ssl=True', key)
        plain = re.fullmatch(r'[A-Za-z]+[0-9]*', key) is not None
        form = 'cache_01.example.net,password=[redacted password 1]' if plain else '[redacted password 1]'

        redaction = redactor.redact_with_findings(text)

        check_redaction(text, redaction)
        assert redaction.text == CONTEXTS[context].format(form=form), text


@pytest.mark.parametrize('context', sorted(CONTEXTS))
def test_a_plain_word_password_that_ends_a_string_without_a_dot_in_its_host_is_found(context: str) -> None:
    redactor = Redactor(default_rules())
    text = redacted(context, 'redis,password={key}', 'foobared')

    redaction = redactor.redact_with_findings(text)

    check_redaction(text, redaction)
    assert redaction.text == redacted(context, 'redis,password={key}', '[redacted password 1]')
    assert redactor.redact(redaction.text) == redaction.text


def test_a_password_after_a_dotted_value_is_a_credential_position() -> None:
    redactor = Redactor(default_rules())

    redaction = redactor.redact_with_findings('timeout=1.5,password=pw_var')

    assert redaction.text == 'timeout=1.5,password=[redacted password 1]'
    assert redactor.redact(redaction.text) == redaction.text


@pytest.mark.parametrize(
    'text',
    [
        'cache.example.net,abortConnect=false,ssl=true,password=<password>',
        '<mycache>.redis.cache.windows.net,abortConnect=false,ssl=true,password=<mypassword>',
        '{name}.redis.cache.windows.net,abortConnect=false,ssl=true,password={key}',
        "CacheConnection: '${cacheName}.redis.cache.windows.net,abortConnect=false,ssl=true,password=${key}'",
        'cache.example.net,abortConnect=false,connectTimeout=5000',
        'tags=a,ssl=True',
    ],
)
def test_a_configuration_string_without_a_secret_stays(text: str) -> None:
    assert Redactor(default_rules()).redact(text) == text

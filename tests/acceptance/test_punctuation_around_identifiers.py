"""Acceptance tests of identifier-like values with punctuation around them, driven through the public API."""

import random

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import default_rules

SEED = 20261211
"""The fixed seed of every generated secret in these tests."""

TEXTS = (
    'The bug is in app/warmup/timeouts_cache_v2.go, around the retry loop.',
    'Ошибка в app/warmup/timeouts_cache_v2.go, возле цикла повторов.',
    'the file (queue/billing/warmup/app_v18.ts is the new one) moved',
    'файл (queue/billing/warmup/app_v18.ts теперь основной) переехал',
    'the handler lives in [app/warmup/timeouts_cache_v2.go] for now',
    'the retry loop is slow (see app/warmup/timeouts_cache_v2.go) under load',
    'see (services/billing/app/warmup/timeouts_cache_v2.go). next',
    'see [services/billing/app/warmup/timeouts_cache_v2.go], next',
    'смотри (services/billing/app/warmup/timeouts_cache_v2.go). дальше',
)


@pytest.mark.parametrize('text', TEXTS)
def test_an_identifier_like_value_stays_as_written_with_punctuation_around_it(text: str) -> None:
    assert Redactor(default_rules()).redact(text) == text


def test_a_random_secret_of_31_characters_followed_by_a_comma_is_still_replaced() -> None:
    rng = random.Random(SEED)
    redactor = Redactor(default_rules())
    for _ in range(20):
        secret = synth.random_string(rng, synth.ALNUM, 30) + rng.choice(synth.DIGITS)
        text = f'the key is {secret}, keep it safe'

        redaction = redactor.redact_with_findings(text)

        assert [text[f.start : f.end] for f in redaction.findings] == [f'{secret},'], secret
        assert redactor.redact(redaction.text) == redaction.text, secret


def test_a_random_secret_of_40_characters_in_brackets_before_a_mark_is_still_replaced() -> None:
    rng = random.Random(SEED)
    redactor = Redactor(default_rules())
    for _ in range(20):
        secret = synth.random_string(rng, synth.ALNUM, 39) + rng.choice(synth.DIGITS)
        text = f'see ({secret}). next'

        redacted = redactor.redact(text)

        assert redacted == 'see ([redacted secret 1]. next', secret
        assert redactor.redact(redacted) == redacted, secret


@pytest.mark.parametrize(
    ('template', 'expected'),
    [
        ('use ({}). next', 'use ([redacted secret 1]. next'),
        ('use [{}], next', 'use [[redacted secret 1], next'),
        ('(see {}). Next', '(see [redacted secret 1]. Next'),
        ('ключ лежит в ({}). Дальше', 'ключ лежит в ([redacted secret 1]. Дальше'),
    ],
)
@pytest.mark.parametrize('padding', ['=', '=='])
def test_an_encoded_secret_that_ends_in_padding_is_replaced_before_a_closer_and_a_mark(
    template: str, expected: str, padding: str
) -> None:
    rng = random.Random(f'{SEED}-{padding}')
    redactor = Redactor(default_rules())
    for _ in range(10):
        body = rng.choice(synth.LETTERS) + synth.random_string(rng, synth.ALNUM, rng.choice([33, 37, 41]))
        text = template.format(f'{body}{padding}')

        redacted = redactor.redact(text)

        assert redacted == expected, body
        assert redactor.redact(redacted) == redacted, body


@pytest.mark.parametrize('text', TEXTS)
def test_a_second_pass_changes_nothing(text: str) -> None:
    redactor = Redactor(default_rules())
    once = redactor.redact(text)

    assert redactor.redact(once) == once

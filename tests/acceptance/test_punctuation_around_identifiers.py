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


@pytest.mark.parametrize('text', TEXTS)
def test_a_second_pass_changes_nothing(text: str) -> None:
    redactor = Redactor(default_rules())
    once = redactor.redact(text)

    assert redactor.redact(once) == once

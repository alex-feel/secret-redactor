"""Acceptance tests of prose written without blanks between words, driven through the public API.

Chinese, Japanese and Thai write no blank between words, and Korean glues a particle to the word
before it, so a whole sentence is one token. Such a sentence with a digit in it stays as written,
a long value written straight against it is replaced alone, and a model finding on a value glued
to it grows to the value and not over the sentence.
"""

import random
import re
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import default_rules
from secret_redactor.stages._value_shapes import shannon_entropy
from tests.stages import unspaced as u

SEED = 20261222
"""The first seed of the generated values in these tests."""


def value(seed: int, length: int) -> str:
    return synth.random_string(random.Random(SEED + seed), synth.ALNUM, length)


def hex_value(seed: int, length: int) -> str:
    return synth.make_hex(random.Random(SEED + seed), length)


def redact(redactor: Redactor, text: str) -> str:
    """Return the redacted text, after asserting that a second call gives it back unchanged."""
    redacted = redactor.redact(text)
    assert redactor.redact(redacted) == redacted
    return redacted


def assert_long_and_varied(token: str) -> None:
    """Assert that the token is long and varied enough to be scored as one random value when read whole."""
    assert len(token) >= 32
    assert any(character.isalpha() for character in token)
    assert any(character.isdigit() for character in token)
    assert shannon_entropy(token) >= 4.0


def test_sentences_written_without_blanks_stay_as_written() -> None:
    sentences = [u.JA, u.ZH, u.TH, u.KO]
    text = '\n'.join(sentences)
    for sentence in sentences:
        assert_long_and_varied(sentence)

    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert redaction.findings == ()
    assert redact(Redactor(default_rules()), text) == text


def test_a_value_glued_to_such_prose_is_still_replaced() -> None:
    redactor = Redactor(default_rules())
    key, assigned, route = value(1, 32), value(2, 32), value(3, 32)

    assert redact(redactor, f'{u.KEY_IS}{key}{u.DO_NOT_LEAK}') == f'{u.KEY_IS}[redacted secret 1]{u.DO_NOT_LEAK}'
    assert redact(redactor, f'{u.DATABASE}password={assigned}{u.THEN_RESTART}') == (
        f'{u.DATABASE}password=[redacted password 1]'
    )
    assert redact(redactor, f'/api/v1/{u.USER}/{route}/{u.DETAILS}') == f'/api/v1/{u.USER}[redacted secret 1]{u.DETAILS}'
    assert redact(redactor, u.RUSSIAN_UNSPACED) == '[redacted secret 1]'


def stated_costs() -> list[str]:
    return [f'{u.KEY_IS}{value(4, 31)}{u.DO_NOT_LEAK}', f'{u.SIGNING_KEY_IS}{hex_value(5, 32)}{u.KEEP_IT_SAFE}']


def test_a_short_or_hex_key_glued_to_such_prose_is_left_by_the_rules() -> None:
    """These are the stated costs: with the rules alone, such a key is left to the model."""
    for line in stated_costs():
        assert_long_and_varied(line)
        assert redact(Redactor(default_rules()), line) == line


@pytest.mark.model
def test_the_default_pipeline_replaces_a_short_or_hex_key_glued_to_such_prose_alone(model_dir: Path) -> None:
    key_line, hex_line = stated_costs()
    placeholder = r'\[redacted [a-z ]+ 1\]'

    with Redactor.default(model_dir) as redactor:
        key_redacted = redact(redactor, key_line)
        hex_redacted = redact(redactor, hex_line)
        prose = redact(redactor, u.JA)

    assert re.fullmatch(f'{re.escape(u.KEY_IS)}{placeholder}{re.escape(u.DO_NOT_LEAK)}', key_redacted)
    assert re.fullmatch(f'{re.escape(u.SIGNING_KEY_IS)}{placeholder}{re.escape(u.KEEP_IT_SAFE)}', hex_redacted)
    assert prose == u.JA

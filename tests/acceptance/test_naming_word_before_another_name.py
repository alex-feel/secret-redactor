"""Acceptance tests of what `Keywords` takes after a naming word when a separator is glued to another name.

After a naming word, the value after the first `=`, `:` or `:=` within `max_gap` characters is the value
slot, whichever name that separator is glued to, an option included; after an option whose value opens
with an inner name that names a secret, the slot is the value after that inner name. That reading finds a secret written
under a neutral name, and it costs a harmless value after another name's separator when that value
passes the value-shape test. Every secret value is drawn at run time from a seeded maker.
"""

import random

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import default_rules

SEED = 20261212
"""The fixed seed of every generated value in these tests."""


def mixed(rng: random.Random, length: int) -> str:
    """Draw letters and digits until the value holds a lowercase letter, an uppercase letter and a digit.

    Returns:
        The value.
    """
    while True:
        made = synth.random_string(rng, synth.ALNUM, length)
        if any(c.islower() for c in made) and any(c.isupper() for c in made) and any(c.isdigit() for c in made):
            return made


def values() -> dict[str, str]:
    rng = random.Random(SEED)
    return {'token': mixed(rng, 20), 'password': mixed(rng, 12), 'literal': mixed(rng, 6), 'long': mixed(rng, 20)}


@pytest.mark.parametrize(
    ('template', 'redacted', 'key'),
    [
        ('the token goes into --value={token}', 'the token goes into --value=[redacted token 1]', 'token'),
        ('the password for prod db={password}', 'the password for prod db=[redacted password 1]', 'password'),
    ],
)
def test_a_secret_written_under_a_neutral_name_after_a_naming_word_is_replaced(template: str, redacted: str, key: str) -> None:
    filled = values()
    text = template.format(**filled)

    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert redaction.text == redacted
    assert [text[f.start : f.end] for f in redaction.findings] == [filled[key]]


@pytest.mark.parametrize(
    ('text', 'redacted'),
    [
        (
            'kubectl create secret generic db-user-pass --from-literal=username=Admin7x',
            'kubectl create secret generic db-user-pass --from-literal=[redacted secret 1]',
        ),
        ('password changed for user=alice@example.com', 'password changed for user=[redacted password 1]'),
    ],
)
def test_a_harmless_value_after_another_names_separator_is_replaced_when_it_passes_the_shape_test(
    text: str, redacted: str
) -> None:
    """A naming word takes the value after another name's separator, an option's whole value included.

    After an option whose value opens with an inner name that names no secret, as `username=`, the
    naming word before the option still takes the option's value whole.
    """
    assert Redactor(default_rules()).redact(text) == redacted


def test_a_value_under_a_secret_inner_name_after_a_naming_word_keeps_that_name() -> None:
    literal = values()['literal']
    text = f'kubectl create secret generic db --from-literal=password={literal}'

    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert redaction.text == 'kubectl create secret generic db --from-literal=password=[redacted password 1]'
    assert [text[f.start : f.end] for f in redaction.findings] == [literal]


def test_a_longer_random_password_under_a_secret_inner_name_keeps_the_option() -> None:
    long = values()['long']
    text = f'kubectl create secret generic db --from-literal=password={long}'

    redacted = Redactor(default_rules()).redact(text)

    assert redacted == 'kubectl create secret generic db --from-literal=password=[redacted password 1]'

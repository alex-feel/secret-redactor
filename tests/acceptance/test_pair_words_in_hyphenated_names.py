"""Acceptance tests of a pair word glued by `-` to the next word, as in an image reference.

A pair word that a `-` and a character other than a blank follow, as `login` in `login-service`, is
part of a hyphenated name and reads no pair, so the tag of an image reference after such a name stays
as written under the default rules. A pair written with a separator the rules name is still read. The
cost: a pair written with the `-` glued to the pair word, as in `login-USER:PASSWORD`, is not read as
a pair, so a password that no other rule takes stays as written. Every password is drawn at run time
from a seeded maker.
"""

import random

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import default_rules

SEED = 20261213
"""The fixed seed of every generated password in these tests."""


def password() -> str:
    """Draw letters and digits until the value holds a lowercase letter, an uppercase letter and a digit.

    Returns:
        A password of ten characters.
    """
    rng = random.Random(SEED)
    while True:
        made = synth.random_string(rng, synth.ALNUM, 10)
        if any(c.islower() for c in made) and any(c.isupper() for c in made) and any(c.isdigit() for c in made):
            return made


@pytest.mark.parametrize(
    'text',
    [
        '    image: example/login-service:0.0.1-SNAPSHOT',
        'image: registry.example.com/platform/login-service:1.4.2-alpine',
        'docker pull registry.example.com/team/creds-broker:3.2.0-rc1',
        'IMAGE_LOGIN_SERVICE=registry.example.com/team/login-service:v0.2.0-rc.3-linux-amd64',
        'image: registry.example.com/platform/LOGIN-SERVICE:1.4.2-ALPINE',
        'docker run -d registry.example.com/team/credentials-api:2024.05.01 --port 8080',
    ],
)
def test_an_image_reference_after_a_name_that_holds_a_pair_word_stays_as_written(text: str) -> None:
    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert redaction.text == text
    assert redaction.findings == ()


@pytest.mark.parametrize(
    ('template', 'redacted'),
    [
        ('login: admin:{v}', 'login: admin:[redacted password 1]'),
        ('login admin:{v}', 'login admin:[redacted password 1]'),
        ('creds - admin / {v}', 'creds - admin / [redacted password 1]'),
        ('credentials — deploy:{v}', 'credentials — deploy:[redacted password 1]'),
        (
            'image: example/login-service:0.0.1-SNAPSHOT, login: admin / {v}',
            'image: example/login-service:0.0.1-SNAPSHOT, login: admin / [redacted password 1]',
        ),
    ],
)
def test_a_pair_after_a_separator_the_rules_name_is_still_replaced(template: str, redacted: str) -> None:
    assert Redactor(default_rules()).redact(template.format(v=password())) == redacted


@pytest.mark.parametrize('template', ['login-admin:{v}', 'creds-deploy / {v}'])
def test_a_pair_with_the_dash_glued_to_the_pair_word_is_not_read_as_a_pair(template: str) -> None:
    text = template.format(v=password())

    assert Redactor(default_rules()).redact(text) == text

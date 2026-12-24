"""Acceptance tests of container image references after a word that names a secret, through the public API.

A version tag after an image name whose part holds such a word comes back as written, while a part
equal to the word, a tag that is no version and a reference without a `/` keep their reading. A
chart reference inside a Helm command comes back as written, and a long image reference whose tag
reads as a release name is read part by part. Every case asserts that a second call changes nothing.
"""

import random
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import default_rules

_RNG = random.Random(6043)
MIXED_24 = synth.random_string(_RNG, synth.ALNUM, 24)
LOWER_15 = synth.random_string(_RNG, synth.LOWER_ALNUM, 14) + '7'

COMPOSE_BLOCK = """services:
  rotator:
    image: registry.example.com/team/key-rotator:v2.4.1-rc1
  store:
    image: example/app-secrets:v0.10.2-ubi
  auth:
    image: example/token-service:1.0.3-alpine
  worker:
    image: "registry.example.com:5000/team/token-service:2024.06.15"
"""
"""Compose lines whose version tags are 8 or more characters long, after names holding `key`, `secrets` and `token`."""


def redact(text: str, redactor: Redactor | None = None) -> str:
    """Return the redacted text, after asserting that a second call gives it back unchanged."""
    redactor = redactor or Redactor(default_rules())
    redacted = redactor.redact(text)
    assert redactor.redact(redacted) == redacted
    return redacted


def test_version_tags_after_image_names_holding_secret_words_come_back_as_written() -> None:
    assert Redactor(default_rules()).redact_with_findings(COMPOSE_BLOCK).findings == ()
    assert redact(COMPOSE_BLOCK) == COMPOSE_BLOCK


@pytest.mark.parametrize(
    ('text', 'redacted'),
    [
        ('image: example/secrets:v0.10.2-ubi', 'image: example/secrets:[redacted secret 1]'),
        ('image: example/token-service:v1.2.3-Beta2', 'image: example/token-service:[redacted token 1]'),
        ('docker run --rm token-service:1.0.3-alpine', 'docker run --rm token-service:[redacted token 1]'),
    ],
)
def test_other_tags_keep_their_placeholder(text: str, redacted: str) -> None:
    assert redact(text) == redacted


def test_a_version_shaped_password_after_such_a_name_comes_back_as_written() -> None:
    assert redact('stage/db-password:2024.06.15') == 'stage/db-password:2024.06.15'


@pytest.mark.parametrize(
    'text',
    [
        'helm install my-secret example-repo/app2-chart',
        'helm upgrade --install my-token example-repo/app2-chart --namespace ops',
    ],
)
def test_a_chart_reference_in_a_helm_command_comes_back_as_written(text: str) -> None:
    assert redact(text) == text


def test_a_chart_shaped_value_outside_a_helm_command_keeps_its_placeholder() -> None:
    assert redact('the secret example-repo/app2-chart') == 'the secret [redacted secret 1]'


def test_a_chart_shaped_value_of_lowercase_letters_alone_comes_back_as_written_outside_a_helm_command() -> None:
    assert redact('the secret example-repo/app-chart') == 'the secret example-repo/app-chart'


@pytest.mark.parametrize(
    'text',
    [
        'docker pull registry.example.com/team/iam-login-service:v1.8.2p2',
        'image: "registry.example.com/library/node-runtime:20.11.1-alpine3b19"',
    ],
)
def test_a_long_image_reference_with_a_release_tag_comes_back_as_written(text: str) -> None:
    assert redact(text) == text


def test_a_long_image_reference_with_a_random_tag_keeps_one_placeholder() -> None:
    assert redact(f'docker pull registry.example.com/team/worker-api:{MIXED_24}') == 'docker pull [redacted secret 1]'


def test_a_random_lowercase_tag_under_sixteen_characters_comes_back_as_written() -> None:
    text = f'docker pull registry.example.com/team/worker-api:{LOWER_15}'
    assert redact(text) == text


@pytest.mark.model
@pytest.mark.parametrize(
    'text',
    [
        'image: example/token-service:1.0.3-alpine',
        'helm install my-secret example-repo/app-chart',
        'registry.example.com/team/iam-login-service:v1.8.2p2',
    ],
)
def test_with_the_model_harmless_references_come_back_as_written(model_dir: Path, text: str) -> None:
    assert redact(text, Redactor.default(model_dir)) == text


@pytest.mark.model
@pytest.mark.parametrize(
    'text',
    [
        'helm install app example/chart --password abc/def123',
        'helm install app example/chart --api-key m4x/k9q2zr',
        'helm install app example/chart --token gh/ab12cd34ef',
    ],
)
def test_with_the_model_a_credential_option_value_in_a_helm_command_gets_a_placeholder(model_dir: Path, text: str) -> None:
    prefix, value = text.rsplit(' ', 1)
    redacted = redact(text, Redactor.default(model_dir))
    assert redacted.startswith(f'{prefix} [redacted ')
    assert value not in redacted

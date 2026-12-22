"""Acceptance tests of container image references after a word that names a secret, through the public API.

A version tag after an image name whose part holds such a word comes back as written, while a part
equal to the word, a tag that is no version and a reference without a `/` keep their reading. Every
case asserts that a second call changes nothing.
"""

from pathlib import Path

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules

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
        'helm install my-secret example-repo/app-chart',
        'helm upgrade --install my-token example-repo/app-chart --namespace ops',
    ],
)
def test_a_chart_reference_in_a_helm_command_comes_back_as_written(text: str) -> None:
    assert redact(text) == text


def test_a_chart_shaped_value_outside_a_helm_command_keeps_its_placeholder() -> None:
    assert redact('the secret example-repo/app-chart') == 'the secret [redacted secret 1]'


@pytest.mark.model
@pytest.mark.parametrize(
    'text',
    [
        'image: example/token-service:1.0.3-alpine',
        'helm install my-secret example-repo/app-chart',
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

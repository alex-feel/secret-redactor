"""Tests of how the keyword stage reads the version tag of an image reference whose name holds a naming word."""

import random

import pytest

from benchmark import synth
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords

_RNG = random.Random(5281)
HEX_64 = synth.make_hex(_RNG, 64)
HEX_40 = synth.make_hex(_RNG, 40)
MIXED_16 = synth.random_string(_RNG, synth.ALNUM, 16)
RANDOM_14 = synth.random_string(_RNG, synth.LOWER_ALNUM, 14)


def found(text: str) -> list[str]:
    return [text[span.start : span.end] for span in Keywords().detect(text)]


@pytest.mark.parametrize(
    'text',
    [
        'image: registry.example.com/example/app-secrets:v0.10.2-ubi',
        'image: example/token-service:1.0.3-alpine',
        'image: registry.example.com:5000/team/token-service:v2.4.1-rc1',
        'image: registry.example.com/library/app-secrets:v0.10.2-ubi',
        'image: secrets.example.com/app:v1.2.3-ubi',
        'image: example/token-service:1.2-alpine',
        'image: example/token-service:v1.2.3-UBI',
        'image: example/token-service:2024.06.15',
        'image: registry.example.com/team/key-rotator:v2.4.1-rc1',
        f'image: example/token-service:v1.2.3-ubi@sha256:{HEX_64}',
        'pull it (example/token-service:v1.2.3-ubi).',
        'image: "example/token-service:v1.2.3-ubi"',
        'use `example/token-service:v1.2.3-ubi` here',
        'kubectl set image deploy/x app=example/token-service:v1.2.3-ubi',
        '--image=example/token-service:v1.2.3-ubi',
        '[example/token-service:v1.2.3-ubi]',
        'the image example/token-service:v1.2.3-ubi.',
        'image: example/token-service:9.8.7.6.5.4',
    ],
)
def test_a_version_tag_after_an_image_name_holding_a_naming_word_is_no_value(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('image: example/secrets:v0.10.2-ubi', 'v0.10.2-ubi'),
        ('image: example/Token-Service:v1.2.3-ubi', 'v1.2.3-ubi'),
        ('image: example/token-service:v1.2.3-Beta2', 'v1.2.3-Beta2'),
        ('image: example/token-service:v20240615', 'v20240615'),
        ('image: example/token-service:V1.2.3-ubi', 'V1.2.3-ubi'),
        ('image: example/token-service:main-4f2a91c', 'main-4f2a91c'),
        ('image: example/token-service:2024-06-01', '2024-06-01'),
        ('image: example/token-service:v1.2.3+build7', 'v1.2.3+build7'),
        (f'image: example/token-service:{HEX_40}', HEX_40),
        (f'image: example/token-service:{MIXED_16}', MIXED_16),
        ('docker run --rm token-service:1.0.3-alpine', '1.0.3-alpine'),
        ('db-password:v2.0.1-prod', 'v2.0.1-prod'),
        ('helm upgrade eso example-repo/app-secrets --set image.tag=v0.10.2-ubi', 'v0.10.2-ubi'),
        (f'image: registry.example.com/example/secrets-web@sha256:{HEX_64}', HEX_64),
        ('image:example/token-service:v1.2.3-ubi', 'v1.2.3-ubi'),
        (f'image: example/token-service db: {RANDOM_14}', RANDOM_14),
    ],
)
def test_other_tags_and_values_keep_their_reading(text: str, expected: str) -> None:
    assert found(text) == [expected]


@pytest.mark.parametrize(
    'text',
    [
        '<example/token-service:v1.2.3-ubi>',
        'images:example/a:v1,example/token-service:v1.2.3-ubi',
        'TOKEN_SVC_IMAGE=example/token-service:1.0.3-alpine',
    ],
)
def test_a_version_tag_after_another_opener_is_no_value_either(text: str) -> None:
    assert found(text) == []


def test_a_setting_naming_a_secret_keeps_its_whole_value_under_the_key_value_stage() -> None:
    text = 'TOKEN_SVC_IMAGE=example/token-service:1.0.3-alpine'
    assert [text[span.start : span.end] for span in KeyValues().detect(text)] == ['example/token-service:1.0.3-alpine']


def test_the_search_ends_at_a_short_version_tag() -> None:
    assert found(f'image: example/token-service:v1.4 db: {RANDOM_14}') == []


@pytest.mark.parametrize('text', ['stage/db-password:2024.06.15', 'stage/db-password:v2.0.1-prod'])
def test_a_version_shaped_value_after_such_a_name_is_left(text: str) -> None:
    assert found(text) == []

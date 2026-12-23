"""Tests of the container image reference grammar that the readings of a tag and of a long reference share."""

import random

import pytest

from benchmark import synth
from secret_redactor.stages._harmless import image_reference

_RNG = random.Random(4127)
HEX_64 = synth.make_hex(_RNG, 64)
HEX_31 = synth.make_hex(_RNG, 31)
TAG_128 = synth.random_string(_RNG, synth.LOWER_ALNUM, 128)
TAG_129 = synth.random_string(_RNG, synth.LOWER_ALNUM, 129)


def interval(text: str, part: str, after: int = 0) -> tuple[int, int]:
    start = text.index(part, after)
    return start, start + len(part)


def test_a_reference_with_a_tag_is_split_into_its_components_and_tag() -> None:
    text = 'example/token-service:v1.2.3'
    reference = image_reference(text, 0, len(text))
    assert reference is not None
    assert reference.parts == (interval(text, 'example'), interval(text, 'token-service'))
    assert reference.tag == interval(text, 'v1.2.3')
    assert reference.digest is None


def test_a_registry_host_with_a_port_is_its_first_part() -> None:
    text = 'registry.example.com:5000/team/app:1.0'
    reference = image_reference(text, 0, len(text))
    assert reference is not None
    assert reference.parts == (interval(text, 'registry.example.com:5000'), interval(text, 'team'), interval(text, 'app'))
    assert reference.tag == interval(text, '1.0')


def test_localhost_is_a_host() -> None:
    text = 'localhost/app:1.0'
    reference = image_reference(text, 0, len(text))
    assert reference is not None
    assert reference.parts == (interval(text, 'localhost'), interval(text, 'app'))
    assert reference.tag == interval(text, '1.0')


def test_a_reference_with_a_digest_alone_has_no_tag() -> None:
    text = f'registry.example.com/app@sha256:{HEX_64}'
    reference = image_reference(text, 0, len(text))
    assert reference is not None
    assert reference.parts == (interval(text, 'registry.example.com'), interval(text, 'app'))
    assert reference.tag is None
    assert reference.digest == interval(text, f'sha256:{HEX_64}')


def test_a_reference_with_a_tag_and_a_digest_has_both() -> None:
    text = f'example/app:v1@sha256:{HEX_64}'
    reference = image_reference(text, 0, len(text))
    assert reference is not None
    assert reference.parts == (interval(text, 'example'), interval(text, 'app'))
    assert reference.tag == interval(text, 'v1')
    assert reference.digest == interval(text, f'sha256:{HEX_64}')


def test_a_tag_of_128_characters_is_read() -> None:
    text = f'example/app:{TAG_128}'
    reference = image_reference(text, 0, len(text))
    assert reference is not None
    assert reference.tag == interval(text, TAG_128)


def test_a_range_inside_a_longer_text_is_read_alone() -> None:
    text = 'image: example/app:1.0 here'
    start, end = interval(text, 'example/app:1.0')
    reference = image_reference(text, start, end)
    assert reference is not None
    assert reference.parts == (interval(text, 'example'), interval(text, 'app'))
    assert reference.tag == interval(text, '1.0')


@pytest.mark.parametrize(
    'text',
    [
        'token-service:1.0',
        'example/app',
        'example/App:1.0',
        'example//app:1.0',
        'example/app:.1',
        f'example/app:{TAG_129}',
        f'example/app@sha256:{HEX_31}',
        'ex ample/app:1.0',
        'image:example/app:1.0',
    ],
)
def test_a_range_that_is_no_reference_reads_as_none(text: str) -> None:
    assert image_reference(text, 0, len(text)) is None

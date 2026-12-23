"""Tests of how the entropy stage reads a long container image reference whose tag reads as a release name."""

import random
import string

import pytest

from benchmark import synth
from secret_redactor import ConfigurationError
from secret_redactor.stages import Entropy
from secret_redactor.stages._value_shapes import shannon_entropy

_RNG = random.Random(9173)


def lower(length: int) -> str:
    """Draw a value of lowercase letters and digits that holds both.

    Returns:
        The value.
    """
    while True:
        value = synth.random_string(_RNG, synth.LOWER_ALNUM, length)
        if any(character.isalpha() for character in value) and any(character.isdigit() for character in value):
            return value


R7A, R7B, R8A, R8B = lower(7), lower(7), lower(8), lower(8)
R14, R15, R16, R17, R20, R34 = lower(14), lower(15), lower(16), lower(17), lower(20), lower(34)
MIXED_24 = synth.random_string(_RNG, synth.ALNUM, 24)
MIXED_36 = synth.random_string(_RNG, synth.ALNUM, 36)
CAPITAL_15 = R14[:7] + 'Q' + R14[7:]
HEX_64 = synth.make_hex(_RNG, 64)
LETTERS_26 = ''.join(_RNG.sample(string.ascii_lowercase, 26)) + synth.random_string(_RNG, synth.DIGITS, 8)

REFERENCE = 'registry.example.com/team/worker-api:'


def found(text: str, stage: Entropy | None = None) -> list[str]:
    return [text[span.start : span.end] for span in (stage or Entropy()).detect(text)]


def replaced_whole_on_its_own(value: str) -> bool:
    """Tell whether a value meets the stage's floors as one value, so the stage without this reading reports it.

    Returns:
        Whether the value has 32 or more characters, a letter, a digit and at least 4 bits per character.
    """
    return (
        len(value) >= 32
        and any(character.isalpha() for character in value)
        and any(character.isdigit() for character in value)
        and shannon_entropy(value) >= 4.0
    )


@pytest.mark.parametrize(
    ('text', 'scored'),
    [
        (f'{REFERENCE}{R15}', f'{REFERENCE}{R15}'),
        (f'{REFERENCE}{R7A}-{R7B}', f'{REFERENCE}{R7A}-{R7B}'),
        (f'{REFERENCE}{R8A}-{R7B}', f'{REFERENCE}{R8A}-{R7B}'),
        (f'{REFERENCE}{R8A}.{R8B}', f'{REFERENCE}{R8A}.{R8B}'),
        (f'image: "{REFERENCE}{R14}"', f'{REFERENCE}{R14}'),
        (f'({REFERENCE}{R14})', f'{REFERENCE}{R14}'),
        ('registry.example.com/team/iam-login-service:v1.8.2p2', 'registry.example.com/team/iam-login-service:v1.8.2p2'),
        (
            'registry.example.com/library/node-runtime:20.11.1-alpine3b19',
            'registry.example.com/library/node-runtime:20.11.1-alpine3b19',
        ),
        (f'registry.example.com/{R16}/app:v1.2.3', f'registry.example.com/{R16}/app:v1.2.3'),
        (f'IMAGE={REFERENCE}{R15}', f'{REFERENCE}{R15}'),
        (f'image:{REFERENCE}{R15}', f'{REFERENCE}{R15}'),
        (f'pull {REFERENCE}{R15}. next', f'{REFERENCE}{R15}'),
        (f'see ({REFERENCE}{R15}). next', f'{REFERENCE}{R15}'),
        (f'registry.example.com:5000/team/worker-api:{R15}', f'5000/team/worker-api:{R15}'),
    ],
)
def test_a_reference_with_a_release_tag_is_left_when_no_part_passes(text: str, scored: str) -> None:
    assert replaced_whole_on_its_own(scored)
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'{REFERENCE}{R16}', f'{REFERENCE}{R16}'),
        (f'{REFERENCE}{R17}', f'{REFERENCE}{R17}'),
        (f'{REFERENCE}{CAPITAL_15}', f'{REFERENCE}{CAPITAL_15}'),
        (f'{REFERENCE}{MIXED_24}', f'{REFERENCE}{MIXED_24}'),
        (f'{REFERENCE}v1.{MIXED_36}', f'{REFERENCE}v1.{MIXED_36}'),
        (f'IMAGE={REFERENCE}{R16}', f'{REFERENCE}{R16}'),
        (f'**{REFERENCE}{R14}**', f'**{REFERENCE}{R14}**'),
    ],
)
def test_a_reference_with_any_other_tag_is_scored_whole(text: str, expected: str) -> None:
    assert found(text) == [expected]


def test_a_part_that_passes_alone_is_reported_alone() -> None:
    assert found(f'registry.example.com/{R34}/app:v1.2.3') == [R34]


def test_a_host_with_a_port_that_passes_alone_is_reported_alone() -> None:
    assert found(f'{R34}.example.com:5000/team/app:v1.2.3') == [f'{R34}.example.com:5000']


@pytest.mark.parametrize('name', ['TOKEN', 'export API_TOKEN', 'code', 'SIG'])
def test_a_first_part_after_a_code_name_passes_by_the_lower_floor(name: str) -> None:
    assert len(R20) < Entropy().min_length
    assert shannon_entropy(R20) >= Entropy().code_value_min_bits_per_char
    assert found(f'{name}={R20}/app:v1.2.3') == [R20]


@pytest.mark.parametrize(
    'text',
    [f'IMAGE={R20}/app:v1.2.3', f'pull {R20}/app:v1.2.3', f'TOKEN=registry.example.com/{R20}/app:v1.2.3'],
)
def test_a_part_not_right_after_a_code_name_keeps_the_stage_floor(text: str) -> None:
    assert found(text) == []


def test_a_reference_excluded_whole_by_its_shape_is_not_read_part_by_part() -> None:
    assert shannon_entropy(LETTERS_26) >= 4.0
    assert found(f'registry.example.com/{LETTERS_26}/app:1.2.3') == []


def test_a_reference_with_a_digest_alone_is_left() -> None:
    assert found(f'registry.example.com/team/worker-api@sha256:{HEX_64}') == []


def test_the_random_tag_length_is_16_by_default() -> None:
    assert Entropy().random_tag_length == 16


def test_a_longer_random_tag_length_reads_longer_plain_tags_as_release_names() -> None:
    stage = Entropy(random_tag_length=20)
    assert found(f'{REFERENCE}{R16}', stage) == []
    assert found(f'{REFERENCE}{R17}', stage) == []
    assert found(f'{REFERENCE}{R20}', stage) == [f'{REFERENCE}{R20}']


def test_a_random_tag_length_of_one_keeps_every_plain_tag_scored_whole() -> None:
    stage = Entropy(random_tag_length=1)
    assert found(f'{REFERENCE}{R15}', stage) == [f'{REFERENCE}{R15}']
    assert found(f'{REFERENCE}{R8A}-{R7B}', stage) == []


def test_a_random_tag_length_below_one_is_refused() -> None:
    with pytest.raises(ConfigurationError, match='random_tag_length'):
        Entropy(random_tag_length=0)

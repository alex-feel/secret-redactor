"""Tests of the seven Doppler token shapes of the built-in table.

A Doppler token is `dp.`, a type code and `.`, then 40 to 44 ASCII letters and digits named `body`; a service token
may hold an environment part of 2 to 35 lowercase letters, digits, `_` and `-` and a `.` before the body. Every token
here is built at run time from a seeded generator.
"""

import random
import re
import string

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor.stages import Entropy
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import builtin_token_shapes
from secret_redactor.stages._harmless import is_harmless

RNG = random.Random(20261224)
CODES = ('ct', 'pt', 'st', 'sa', 'said', 'scim', 'audit')
"""The type codes of the seven formats."""


def body(length: int) -> str:
    """Draw a random run of ASCII letters and digits.

    Returns:
        A run of the given length holding at least one capital, one lowercase letter and one digit.
    """
    while True:
        value = synth.random_string(RNG, synth.ALNUM, length)
        if any(c.isupper() for c in value) and any(c.islower() for c in value) and any(c.isdigit() for c in value):
            return value


def token(code: str, length: int = 43, environment: str = '') -> str:
    return f'dp.{code}.{environment}{body(length)}'


def class_tail(length: int) -> str:
    """Draw a body that reads as a class name.

    Returns:
        A capital, then runs of four to six lowercase letters each closed by a digit and a capital, cut to the given
        length so that it ends in a lowercase letter.
    """
    value = RNG.choice(string.ascii_uppercase)
    while len(value) < length:
        run = synth.random_string(RNG, string.ascii_lowercase, RNG.randint(4, 6))
        value += run + RNG.choice(string.digits) + RNG.choice(string.ascii_uppercase)
    value = value[:length]
    if value[-1].isdigit():
        value = value[:-1] + RNG.choice(string.ascii_lowercase)
    elif value[-1].isupper():
        value = value[:-2] + synth.random_string(RNG, string.ascii_lowercase, 2)
    return value


def spans(text: str) -> list[tuple[str, str]]:
    return [(text[span.start : span.end], span.kind) for span in TokenShapes().detect(text)]


def entropy_found(text: str) -> list[str]:
    return [text[span.start : span.end] for span in Entropy().detect(text)]


@pytest.mark.parametrize('code', CODES)
def test_each_format_is_found_whole_as_a_token(code: str) -> None:
    value = token(code)
    assert spans(f'use {value} now') == [(value, Kind.TOKEN)]


def test_a_service_token_with_an_environment_part_is_found_whole() -> None:
    value = token('st', environment='prd.')
    assert spans(f'use {value} now') == [(value, Kind.TOKEN)]


@pytest.mark.parametrize('code', CODES)
@pytest.mark.parametrize('length', [40, 44])
def test_a_body_at_either_bound_is_found_whole(code: str, length: int) -> None:
    value = token(code, length)
    assert spans(f'use {value} now') == [(value, Kind.TOKEN)]


@pytest.mark.parametrize('code', CODES)
@pytest.mark.parametrize('length', [39, 45])
def test_a_body_past_either_bound_is_no_token(code: str, length: int) -> None:
    assert spans(f'use {token(code, length)} now') == []


@pytest.mark.parametrize('code', CODES)
def test_a_character_outside_the_alphabet_in_the_body_makes_no_token(code: str) -> None:
    run = body(43)
    assert spans(f'use dp.{code}.{run[:20]}~{run[21:]} now') == []


def test_the_type_code_in_capitals_opens_no_token() -> None:
    assert spans(f'use dp.PT.{body(43)} now') == []


@pytest.mark.parametrize('code', CODES)
def test_a_token_ends_before_a_character_outside_the_alphabet(code: str) -> None:
    value = token(code, 41)
    assert spans(f'use {value}~{synth.random_string(RNG, synth.ALNUM, 2)} now') == [(value, Kind.TOKEN)]


@pytest.mark.parametrize('length', [2, 35])
def test_an_environment_part_at_either_bound_is_found_whole(length: int) -> None:
    environment = synth.random_string(RNG, string.ascii_lowercase + string.digits + '_-', length)
    value = token('st', environment=f'{environment}.')
    assert spans(f'use {value} now') == [(value, Kind.TOKEN)]


@pytest.mark.parametrize(
    'environment',
    [
        synth.random_string(RNG, string.ascii_lowercase, 1),
        synth.random_string(RNG, string.ascii_lowercase, 36),
        'Prd',
        'a.b',
    ],
)
def test_an_environment_part_outside_its_bounds_makes_no_token(environment: str) -> None:
    assert spans(f'use {token("st", environment=f"{environment}.")} now') == []


@pytest.mark.parametrize('code', CODES)
@pytest.mark.parametrize('before', ['x', '7', '_'])
def test_a_letter_digit_or_underscore_before_the_prefix_opens_no_token(code: str, before: str) -> None:
    assert spans(f'use {before}{token(code)} now') == []


@pytest.mark.parametrize('code', CODES)
@pytest.mark.parametrize('before', ['-', '/', '='])
def test_another_character_before_the_prefix_stays_outside_the_token(code: str, before: str) -> None:
    value = token(code)
    assert spans(f'use {before}{value} now') == [(value, Kind.TOKEN)]


@pytest.mark.parametrize('code', CODES)
@pytest.mark.parametrize('after', ['+', '/', '=', '-', '_'])
def test_a_token_alphabet_character_after_the_body_makes_no_token(code: str, after: str) -> None:
    assert spans(f'use {token(code)}{after} now') == []


@pytest.mark.parametrize('code', CODES)
@pytest.mark.parametrize('after', ['.', ',', ')', ':', '"'])
def test_a_token_ends_at_a_mark_after_the_body(code: str, after: str) -> None:
    value = token(code)
    assert spans(f'use {value}{after} now') == [(value, Kind.TOKEN)]


@pytest.mark.parametrize('code', CODES)
def test_a_letter_after_a_body_of_44_makes_no_token(code: str) -> None:
    assert spans(f'use {token(code, 44)}Q now') == []


@pytest.mark.parametrize('code', CODES)
@pytest.mark.parametrize('stand_in', ['x' * 43, '7' * 43, '<your-token>'])
def test_a_stand_in_after_the_prefix_is_no_token(code: str, stand_in: str) -> None:
    assert spans(f'use dp.{code}.{stand_in} now') == []


@pytest.mark.parametrize('environment', ['dev.', 'qa2.'])
def test_a_stand_in_after_the_environment_part_is_no_token(environment: str) -> None:
    run = 'X' * 43 if environment == 'dev.' else '7' * 43
    assert spans(f'use dp.st.{environment}{run} now') == []


def test_the_shapes_that_name_a_body_are_the_reviewed_ones() -> None:
    named = sorted(shape.id for shape in builtin_token_shapes() if 'body' in re.compile(shape.pattern, re.ASCII).groupindex)
    assert named == sorted(
        [
            'discord-webhook-url',
            'slack-webhook-url',
            'doppler-cli-token',
            'doppler-personal-token',
            'doppler-service-token',
            'doppler-service-account-token',
            'doppler-service-account-identity-token',
            'doppler-scim-token',
            'doppler-audit-token',
            'hashicorp-tf-api-token',
        ]
    )


def test_a_dotted_name_holding_a_prefix_is_left() -> None:
    long_name = f'dp.pt.{class_tail(45)}'
    assert spans('use dp.st.session_state now') == []
    assert spans(f'use {long_name} now') == []
    assert entropy_found(f'use {long_name} now') == []


def test_a_prefix_and_a_class_name_of_42_is_replaced_whole() -> None:
    value = f'dp.sa.{class_tail(42)}'
    assert spans(f'use {value} now') == [(value, Kind.TOKEN)]


@pytest.mark.parametrize(
    'layout',
    ['{{"note": "line one\\n{}\\nline two"}}', '{{"note": "line one\\r\\n{}\\r\\nline two"}}', '{{"note": "a\\t{} b"}}'],
)
def test_a_token_after_a_json_escape_is_left_by_the_shape_and_found_by_entropy(layout: str) -> None:
    value = f'dp.ct.{class_tail(43)}'
    text = layout.format(value)
    assert spans(text) == []
    found = entropy_found(text)
    assert len(found) == 1
    assert value in found[0]


def test_a_token_whose_body_reads_as_a_class_name_is_harmless_to_entropy_and_found_by_its_shape() -> None:
    value = f'dp.pt.{class_tail(43)}'
    text = f'use {value} now'
    assert is_harmless(value, 0, len(value))
    assert entropy_found(text) == []
    assert spans(text) == [(value, Kind.TOKEN)]


def test_a_class_shaped_token_glued_after_a_letter_is_left_by_both_rules() -> None:
    text = f'use xdp.pt.{class_tail(43)} now'
    assert spans(text) == []
    assert entropy_found(text) == []

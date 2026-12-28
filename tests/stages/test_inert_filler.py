"""Tests of filler, the runs of one repeated character, with or without a short label, and the repeated UUIDs that
the inert-value test takes for no secret.
"""

import pytest

from secret_redactor.stages._inert import DEFAULT_INERT_VALUES
from secret_redactor.stages._inert import is_filler

is_inert = DEFAULT_INERT_VALUES.is_inert


def uuid_of(*groups: str) -> str:
    return '-'.join(groups)


def uuid_repeating(character: str) -> str:
    return uuid_of(*(character * length for length in (8, 4, 4, 4, 12)))


OUTSIDE_ASCII = ('\u212a', '\u017f', '\u0131', '\u0130')
"""The Kelvin sign, the long s, the dotless i and the capital I with a dot.

Case-insensitive matching takes them for the ASCII letters `k`, `s` and `i`."""


@pytest.mark.parametrize(
    'value',
    [
        '0' * 16,
        'a' * 16,
        'A' * 24,
        'x' * 16,
        'test_' + '0' * 16,
        'abcdefghij_' + '0' * 16,
        'a_b_c_' + '0' * 16,
        'Te_' + '0' * 16,
        'test.' + '0' * 16,
        'test-' + '0' * 16,
        uuid_repeating('0'),
        uuid_repeating('1'),
        uuid_repeating('f'),
        uuid_repeating('F'),
        uuid_repeating('a'),
        'f' * 32,
        'F' * 32,
    ],
)
def test_filler_is_inert(value: str) -> None:
    assert is_filler(value)
    assert is_inert(value)


@pytest.mark.parametrize(
    'value',
    [
        '0' * 15,
        'A' * 15 + 'a',
        'aA' * 8,
        'abcdefghijk_' + '0' * 16,
        'a_b_c_d_' + '0' * 16,
        '1a_' + '0' * 16,
        'a@b_' + '0' * 16,
        '_' + '0' * 16,
        'test__' + '0' * 16,
        'Summer2024-' + '1' * 16,
        'q7Rm2Kx9pL4wZ8vN_' + '0' * 16,
        'AK' + 'IA' + 'X' * 16,
        *(character * 16 for character in OUTSIDE_ASCII),
        *(character + '_' + '0' * 16 for character in OUTSIDE_ASCII),
        uuid_of('0' * 8, '0' * 4, '0' * 4, '0' * 4, '0' * 11 + 'f'),
        uuid_of('f' * 8, 'f' * 4, 'f' * 4, 'f' * 4, 'f' * 11 + 'F'),
        uuid_of('f' * 8, 'F' * 4, 'F' * 4, 'F' * 4, 'F' * 12),
        uuid_repeating('g'),
        uuid_of('f' * 8, 'f' * 4, 'f' * 4, 'f' * 4, 'f' * 11),
    ],
)
def test_values_near_filler_are_neither_filler_nor_inert(value: str) -> None:
    assert not is_filler(value)
    assert not is_inert(value)


def test_the_filler_test_reads_only_the_given_range() -> None:
    run = '0' * 16
    text = f'k={run};more'

    assert is_filler(text, 2, 18)
    assert is_inert(text, 2, 18)
    assert not is_filler(text, 2, 19)
    assert not is_filler(text)
    assert is_filler(run)

"""Tests of how the token components split where prose written without blanks meets ASCII characters."""

import random

import pytest

from benchmark import synth
from secret_redactor.stages._components import token_components
from secret_redactor.stages._text import TextView
from tests.stages import unspaced as u

MEGABYTE = 1 << 20
VALUE = synth.random_string(random.Random(20261222), synth.ALNUM, 16)
"""A random value of 16 ASCII letters and digits."""
DOTTED = synth.random_string(random.Random(20261223), synth.ALNUM, 24)
"""A random value of 24 ASCII letters and digits, written between middle dots."""
DOTS = u.KATAKANA_MIDDLE_DOT * 3


def components(text: str) -> list[str]:
    return [text[start:end] for start, end in token_components(TextView(text))]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'{u.KEY_IS}{VALUE}{u.DO_NOT_LEAK}', [u.KEY_IS, VALUE, u.DO_NOT_LEAK]),
        (f'{u.KEY}:{VALUE}', [u.KEY, f':{VALUE}']),
        (
            f'https://example.com/wiki/{u.INSTALL_GUIDE}v2',
            ['https', 'example.com', 'wiki', u.INSTALL_GUIDE, 'v2'],
        ),
        (f'docs/{u.GUIDE}/{VALUE}/setup.md', ['docs/', u.GUIDE, f'/{VALUE}/setup.md']),
        (f'{u.DATABASE}password={VALUE}{u.THEN_RESTART}', [u.DATABASE, f'password={VALUE}', u.THEN_RESTART]),
        (f'{u.USE}--password={VALUE}{u.LOG_IN}', [u.USE, f'--password={VALUE}', u.LOG_IN]),
        (f'password={u.PASSWORD_KANA}Abc12345xyz', ['password', u.PASSWORD_KANA, 'Abc12345xyz']),
        (f'{u.KEY_IS}{VALUE}{u.DO_NOT_LEAK}. next', [u.KEY_IS, VALUE, u.DO_NOT_LEAK, 'next']),
        (f'{DOTS}{DOTTED}{DOTS}', [f'{DOTS}{DOTTED}{DOTS}']),
    ],
)
def test_a_component_with_such_a_letter_splits_where_ascii_meets_other_characters(text: str, expected: list[str]) -> None:
    assert components(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('use DB_HOST=db1.example.com now', ['use', 'DB_HOST', 'db1.example.com', 'now']),
        (f'ключ{VALUE}', [f'ключ{VALUE}']),
    ],
)
def test_a_component_without_such_a_letter_is_unchanged(text: str, expected: list[str]) -> None:
    assert components(text) == expected


@pytest.mark.parametrize(
    'unit',
    [u.CHINESE_CHARACTER, f'{u.CHINESE_CHARACTER}a', f'{u.CHINESE_CHARACTER}1a', f'{u.KATAKANA_KA}!'],
)
def test_a_megabyte_of_such_text_finishes(unit: str) -> None:
    text = unit * (MEGABYTE // len(unit))

    assert all(end <= len(text) for _, end in token_components(TextView(text)))

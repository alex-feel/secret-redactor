"""Tests of the path test that the built-in deterministic stages share."""

import unicodedata
from typing import Literal

import pytest

from secret_redactor.stages._paths import is_path
from secret_redactor.stages._text import TextView
from tests.stages import russian

NGUYEN = 'nguy\u1ec5n'
"""A Vietnamese family name whose letter U+1EC5 decomposes into a base letter and two combining marks, written with escapes."""


@pytest.mark.parametrize(
    'path',
    [
        f'C:\\{russian.USERS}\\{russian.IVAN}\\Downloads\\sa.json',
        f'C:/{russian.USERS}/{russian.IVAN}/db_password.txt',
        f'/home/{russian.IVAN.lower()}/keys/sa.json',
        f'/srv/{russian.DATA}/app',
        f'~/{russian.DATA}-2024/sa.json',
        f'/{russian.PASSWORD.capitalize()}2024',
        '/opt/\u0628\u064a\u0627\u0646\u0627\u062a/\u0661\u0662',
    ],
)
def test_a_path_with_letters_and_digits_of_another_alphabet_fails(path: str) -> None:
    view = TextView(path)

    assert is_path(path, 0, len(path))
    assert not view.is_value_shaped(0, len(path), min_length=1)


@pytest.mark.parametrize('name', [russian.ANDREY, NGUYEN])
@pytest.mark.parametrize('form', ['NFD', 'NFC'])
def test_a_path_whose_letters_are_a_base_letter_and_combining_marks_fails(form: Literal['NFD', 'NFC'], name: str) -> None:
    path = unicodedata.normalize(form, f'/Users/{name}/keys/sa.json')

    assert is_path(path, 0, len(path))


@pytest.mark.parametrize(
    'value',
    [
        f'/home/{russian.IVAN}/my keys/sa.json',
        f'/home/{russian.IVAN}/#keys',
        f'/srv/{russian.DATA}%20app',
        f'/srv/{russian.DATA}\\app',
        f'C:\\{russian.IVAN}:x',
        f'\u0414:\\{russian.IVAN}\\sa.json',
        '/\u0306x',
        'C:\\\u0306x',
        '/x/1\u0306',
        f'{russian.DATA}/sa.json',
    ],
)
def test_a_value_with_another_mark_or_a_drive_letter_of_another_alphabet_is_no_path(value: str) -> None:
    assert not is_path(value, 0, len(value))

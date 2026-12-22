"""Tests of the path test that the built-in deterministic stages share."""

import unicodedata
from typing import Literal

import pytest

from secret_redactor.stages._paths import is_bracketed_path
from secret_redactor.stages._paths import is_drive_path_before_line_reference
from secret_redactor.stages._paths import is_path
from secret_redactor.stages._text import TextView
from tests.stages import russian

NGUYEN = 'nguy\u1ec5n'
"""A Vietnamese family name whose letter U+1EC5 decomposes into a base letter and two combining marks, written with escapes."""
SLASHED = '/aB3dE5' + 'fG7hJ9kL1mN'
"""A made-up value made only of path characters after `/`, built from parts."""
RANDOM_VALUE = 'Xk3vQ9' + 'pL2mZr8w'
"""A made-up value of letters and digits that is no path, built from parts."""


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


@pytest.mark.parametrize(
    'value',
    [
        'C:\\src\\App\\Auth.cs:line',
        f'C:\\src\\App\\Auth.cs:{russian.LINE}',
        'C:\\src\\app\\auth.js:57',
        'C:\\src\\app\\auth.js:57:12',
        'D:/proj/cache.py:88:5',
        f'C:\\{russian.USERS}\\{russian.IVAN}\\app.py:9',
    ],
)
def test_a_drive_path_that_a_line_reference_ends_is_one(value: str) -> None:
    assert not is_path(value, 0, len(value))
    assert is_drive_path_before_line_reference(value, 0, len(value))


def test_the_test_reads_only_the_value_between_its_offsets() -> None:
    text = 'at C:\\src\\app\\auth.js:57 then'
    end = text.index(' then')

    assert is_drive_path_before_line_reference(text, 3, end)
    assert not is_drive_path_before_line_reference(text, 3, end + 1)
    assert not is_drive_path_before_line_reference(text, 2, end)


@pytest.mark.parametrize(
    'value',
    [
        'C:\\src\\app\\auth.js',
        'C:\\app\\app.conf:12:password=abc',
        'C:\\x:y9Z:k2Q',
        'C:\\x\\y.cs:57:12:3',
        'C:\\x\\y.cs:57:',
        'C:\\x\\y.cs:',
        'C:\\x\\y.cs:line57',
        'C:\\x\\y.cs:57a',
        'C:\\x y\\z.cs:57',
        '/srv/app/auth.js:57',
        '\\\\server\\share\\a.cs:57',
        'keys\\a.cs:57',
        f'\u0414:\\{russian.IVAN}\\a.cs:57',
        'C:57',
    ],
)
def test_a_value_that_is_no_drive_path_before_one_line_reference_is_none(value: str) -> None:
    assert not is_drive_path_before_line_reference(value, 0, len(value))


@pytest.mark.parametrize(
    'value',
    [
        '(/home/me/.ssh/id_ed25519):',
        '[~/.ssh/id_rsa].',
        '(C:\\Users\\me\\token.txt)',
        '(C:\\src\\app\\auth.js:57)',
        '[C:\\src\\app\\auth.js:57:12]',
        f'(/home/{russian.IVAN.lower()}/.ssh/id_rsa)',
        '(' + SLASHED + ')',
    ],
)
def test_a_value_in_brackets_whose_inside_is_a_path_is_a_bracketed_path(value: str) -> None:
    text = f'the key {value} is read'

    assert is_bracketed_path(text, 8, 8 + len(value))


@pytest.mark.parametrize(
    'value',
    [
        '(keys/dev.pem)',
        '(\\\\server\\share\\key.txt)',
        '(letmein)',
        '(' + RANDOM_VALUE + ')',
        '(/u/x9K2mQ+7pL4)',
        '(/etc/app/token.txt',
        '((/etc/app/token.txt))',
        '{/etc/app/token.txt}',
        '(C:\\src\\App\\Auth.cs:line',
    ],
)
def test_a_value_that_is_no_path_in_one_bracket_pair_is_no_bracketed_path(value: str) -> None:
    assert not is_bracketed_path(value, 0, len(value))

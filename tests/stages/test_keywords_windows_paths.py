"""Tests of the drive colon of a Windows path after a naming word, which `Keywords` reads as no separator."""

import random

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import Keywords
from secret_redactor.stages import default_rules
from tests.stages import russian

VALUE = synth.make_password(random.Random(31), 14, alphabet=synth.ALNUM + '!#$%&*+-=@^_~')
"""A generated password with no sentence mark or bracket, so it is found whole in every form."""


def found(text: str, stage: Keywords | None = None) -> list[tuple[str, str]]:
    return [(text[span.start : span.end], span.kind) for span in (stage or Keywords()).detect(text)]


@pytest.mark.parametrize(
    'text',
    [
        'the password file is C:\\Users\\me\\secrets\\db_password.txt',
        'token stored in C:\\Users\\me\\AppData\\tool\\token.json',
        f'{russian.PASSWORD} {russian.ON} C:\\srv\\app\\secrets\\db.txt',
        'the api key sits in "D:/keys/service_key.json"',
    ],
)
def test_the_drive_colon_of_a_windows_path_is_no_separator(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    'text',
    [
        'the password file is C:\\Users\\me\\secrets\\db_password.txt, see the wiki',
        'the token is in C:\\Users\\me\\AppData\\tool\\token.json, then restart',
        'the password file (C:\\secrets\\db.txt) moved',
        'the password file (C:\\secrets\\db.txt).',
        'the api key sits in [D:/keys/service_key.json].',
        'creds C:\\Users\\me\\.aws\\credentials, see',
        'creds (C:\\Users\\me\\.aws\\credentials)',
    ],
)
def test_the_drive_colon_of_a_windows_path_in_punctuation_is_no_separator(text: str) -> None:
    assert found(text) == []
    assert Redactor(default_rules()).redact(text) == text


@pytest.mark.parametrize(
    'text',
    [
        'at App.Auth.Login(String password) in C:\\src\\App\\Auth.cs:line 57',
        f'at App.Auth.Login(String password) {russian.IN} C:\\src\\App\\Auth.cs:{russian.LINE} 57',
        'the token check fails at C:\\src\\app\\auth.js:57',
        'the token check fails at C:\\src\\app\\auth.js:57:12',
        'the token check fails at verify (C:\\src\\app\\auth.js:57:12)',
        'invalid api key in D:\\proj\\config\\loader.py:120, see the log',
        'the key lookup crashes at D:/proj/cache.py:88:5.',
        'creds C:\\Users\\me\\.aws\\credentials:12',
    ],
)
def test_the_drive_colon_of_a_windows_path_that_a_line_reference_ends_is_no_separator(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('the token check fails at C:\\x:y9Z:k2Q', '\\x:y9Z:k2Q'),
        ('the token check fails at C:\\x\\y.cs:57:12:3', '\\x\\y.cs:57:12:3'),
        ('login: C:\\x:y9Z:k2Q', '\\x:y9Z:k2Q'),
    ],
)
def test_a_colon_after_the_drive_colon_that_is_no_line_reference_keeps_the_drive_colon_a_separator(
    text: str, value: str
) -> None:
    assert [found_value for found_value, _ in found(text)] == [value]


def test_a_naming_word_after_a_drive_path_and_a_line_number_in_grep_output_reads_its_own_value() -> None:
    assert found(f'C:\\app\\app.conf:12:password={VALUE}') == [(VALUE, Kind.PASSWORD)]
    assert found(f'C:\\app\\app.conf:12:password: {VALUE}') == [(VALUE, Kind.PASSWORD)]


def test_a_colon_glued_to_a_longer_name_is_still_a_separator() -> None:
    assert found('password for xC:\\keys\\db.txt') == [('\\keys\\db.txt', Kind.PASSWORD)]

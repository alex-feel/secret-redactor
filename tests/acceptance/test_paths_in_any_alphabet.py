"""Acceptance tests of how the rule stages read a path whose segments are written in another alphabet."""

import unicodedata

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages import default_rules
from tests.stages import russian

DRIVE_PATH = f'C:\\{russian.USERS}\\{russian.IVAN}\\Downloads\\sa.json'
"""A Windows drive path into a Russian user profile, as a cloud vendor's guide shows the key file's place."""
DECOMPOSED_HOME = unicodedata.normalize('NFD', f'/Users/{russian.ANDREY}')
"""A macOS home directory whose name holds a letter that the file system writes as a base letter and a combining mark."""
DECOMPOSED_TWO_MARK_HOME = unicodedata.normalize('NFD', '/Users/nguy\u1ec5n')
"""A macOS home directory whose name holds a letter that the file system writes as a base letter and two combining marks."""
PASSWORD_PATH = f'/{russian.PASSWORD.capitalize()}2024'
"""A password shaped exactly like a path, as a person types it after `password=`."""

NAMED_PATHS = [
    f'GOOGLE_APPLICATION_CREDENTIALS={DRIVE_PATH}',
    f'GOOGLE_APPLICATION_CREDENTIALS={DRIVE_PATH.replace("\\", "/")}',
    f'PASSWORD_FILE={DRIVE_PATH}',
    f'PASSWORD_FILE=C:/{russian.USERS}/{russian.IVAN}/db_password.txt',
    f'export GOOGLE_APPLICATION_CREDENTIALS=/home/{russian.IVAN.lower()}/keys/sa.json',
    f'SSL_KEY=/srv/{russian.DATA}/certs/client.key',
    f'GOOGLE_APPLICATION_CREDENTIALS={DECOMPOSED_HOME}/keys/sa.json',
]
"""Paths with Cyrillic segments under names that name a secret, which `KeyValues` reads."""


@pytest.mark.parametrize('text', NAMED_PATHS)
def test_a_path_in_another_alphabet_under_a_secret_naming_name_stays_as_written(text: str) -> None:
    assert KeyValues().detect(text) == []
    assert Redactor(default_rules()).redact(text) == text


@pytest.mark.parametrize(
    'text',
    [
        f'{russian.PASSWORD} {DRIVE_PATH}',
        f'credentials: C:\\{russian.USERS}\\{russian.IVAN}\\.aws\\credentials',
        f'the password file ({DRIVE_PATH}), see',
        f'{russian.CREDS}: /home/{russian.IVAN.lower()}/.aws/credentials',
    ],
)
def test_a_path_in_another_alphabet_after_a_naming_word_or_a_pair_word_stays_as_written(text: str) -> None:
    assert Keywords().detect(text) == []
    assert Redactor(default_rules()).redact(text) == text


@pytest.mark.parametrize(
    'text',
    [
        f'HOME=/root PWD=/srv/{russian.DATA}/app ./run.sh',
        f'password={PASSWORD_PATH}',
        f'pwd={DRIVE_PATH}',
        f'PWD={DECOMPOSED_HOME}/work',
        f'PWD={DECOMPOSED_TWO_MARK_HOME}/work',
        f'password={DECOMPOSED_TWO_MARK_HOME}/work',
    ],
)
def test_a_path_in_another_alphabet_after_a_token_start_password_name_stays_as_written(text: str) -> None:
    assert UrlCredentials().detect(text) == []
    assert Redactor(default_rules()).redact(text) == text


def test_a_password_shaped_like_a_path_in_another_alphabet_is_left_to_the_model_as_its_ascii_twin() -> None:
    redactor = Redactor(default_rules())
    for value in (PASSWORD_PATH, '/Parol2024'):
        for text in (f'password={value}', f'DB_PASSWORD={value}'):
            assert redactor.redact(text) == text


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'GOOGLE_APPLICATION_CREDENTIALS="/home/{russian.IVAN}/my keys/sa.json"', f'/home/{russian.IVAN}/my keys/sa.json'),
        (f'GOOGLE_APPLICATION_CREDENTIALS=/home/{russian.IVAN}/#keys/sa.json', f'/home/{russian.IVAN}/#keys/sa.json'),
        (f'DB_PASSWORD=C:\\{russian.IVAN}:x7', f'C:\\{russian.IVAN}:x7'),
    ],
)
def test_a_value_in_another_alphabet_with_another_mark_in_it_is_still_replaced(text: str, value: str) -> None:
    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert [text[f.start : f.end] for f in redaction.findings] == [value], text


def test_a_password_parameter_after_a_separator_keeps_a_path_in_another_alphabet() -> None:
    text = f'Server=db.example.com;Pwd=/srv/{russian.DATA}'

    findings = UrlCredentials().detect(text)

    assert [(text[f.start : f.end], f.kind) for f in findings] == [(f'/srv/{russian.DATA}', Kind.PASSWORD)]

"""Acceptance tests of how the rule stages read a Windows drive path, driven through the public API."""

import random

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import default_rules
from tests.stages import russian

SEED = 20261208
"""The fixed seed of every generated value in these tests."""


@pytest.mark.parametrize(
    'text',
    [
        'GOOGLE_APPLICATION_CREDENTIALS=C:\\Users\\me\\keys\\sa.json',
        'set GOOGLE_APPLICATION_CREDENTIALS=C:\\Users\\me\\keys\\sa.json',
        '$env:GOOGLE_APPLICATION_CREDENTIALS="C:\\Users\\me\\Downloads\\service-account-file.json"',
        'PASSWORD_FILE=C:/ProgramData/app/db_password.txt',
        'SSL_KEY=C:\\certs\\client.key',
        'private_key: C:\\Users\\me\\.ssh\\id_ed25519',
        'TOKEN_FILE=D:\\tools\\cli\\token',
        f'{russian.SET} PASSWORD_FILE=C:\\srv\\app\\secrets\\db.txt {russian.ON} {russian.SERVER}',
        'credentials: C:\\Users\\me\\.aws\\credentials',
        'pwd=C:\\srv\\app',
        'PWD=D:/work/app',
    ],
)
def test_a_windows_drive_path_under_a_secret_naming_name_stays_as_written(text: str) -> None:
    assert Redactor(default_rules()).redact(text) == text


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('GOOGLE_APPLICATION_CREDENTIALS=\\\\fileserver\\keys\\sa.json', '\\\\fileserver\\keys\\sa.json'),
        ('TOKEN_FILE=keys/sa.json', 'keys/sa.json'),
        ('TOKEN_FILE=config\\token.txt', 'config\\token.txt'),
    ],
)
def test_a_network_share_or_a_relative_path_under_a_secret_naming_name_is_still_replaced(text: str, value: str) -> None:
    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert [text[f.start : f.end] for f in redaction.findings] == [value], text


def test_a_password_shaped_exactly_like_a_drive_path_is_left_to_the_model() -> None:
    rng = random.Random(SEED)
    redactor = Redactor(default_rules())
    for _ in range(20):
        body = synth.random_string(rng, synth.ALNUM, rng.randint(8, 14))
        for text in (f'DB_PASSWORD=Q:/{body}', f'DB_PASSWORD=x:\\{body}'):
            assert redactor.redact(text) == text


def test_a_password_after_a_drive_letter_that_holds_other_marks_is_still_replaced() -> None:
    rng = random.Random(SEED)
    redactor = Redactor(default_rules())
    for _ in range(20):
        body = synth.make_password(rng, rng.randint(10, 16), alphabet=synth.ALNUM + '!$%*+^~')
        while set(body) <= set(synth.ALNUM):
            body = synth.make_password(rng, rng.randint(10, 16), alphabet=synth.ALNUM + '!$%*+^~')
        value = f'c:\\{body}'
        text = f'DB_PASSWORD={value}'

        redaction = redactor.redact_with_findings(text)

        assert [(text[f.start : f.end], f.kind) for f in redaction.findings] == [(value, Kind.PASSWORD)], text
        assert redactor.redact(redaction.text) == redaction.text, text


def test_a_second_pass_over_texts_with_drive_paths_changes_nothing() -> None:
    rng = random.Random(SEED)
    redactor = Redactor(default_rules())
    for _ in range(200):
        pieces = [
            f'GOOGLE_APPLICATION_CREDENTIALS={synth.make_windows_path(rng)}',
            f'DB_PASSWORD={synth.make_password(rng, 12)}',
            f'credentials: {rng.choice("CDE")}:\\Users\\{synth.random_string(rng, synth.ALNUM, 8)}\\.aws',
            f'TOKEN_FILE={rng.choice("CDE")}:/{synth.random_string(rng, synth.ALNUM, 10)}',
            f'pwd={synth.make_windows_path(rng)}',
        ]
        text = rng.choice(['\n', ' ', '; ']).join(rng.sample(pieces, rng.randint(1, len(pieces))))

        once = redactor.redact(text)

        assert redactor.redact(once) == once, text


@pytest.mark.parametrize(
    'text',
    [
        '   at App.Auth.Login(String password) in C:\\src\\App\\Auth.cs:line 57',
        f'   at App.Auth.Login(String password) {russian.IN} C:\\src\\App\\Auth.cs:{russian.LINE} 57',
        'the token check fails at C:\\src\\app\\auth.js:57',
        'the token check fails at C:\\src\\app\\auth.js:57:12',
        'the token check fails at verify (C:\\src\\app\\auth.js:57:12)',
        'invalid api key in D:\\proj\\config\\loader.py:120, see the log',
        'the key lookup crashes at D:\\proj\\cache.py:88:5.',
        'the token check fails at C:\\src\\app\\auth.js:57).',
    ],
)
def test_a_windows_path_that_a_line_reference_follows_after_a_naming_word_stays_as_written(text: str) -> None:
    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert redaction.findings == ()
    assert redaction.text == text


def test_a_stack_trace_with_windows_frames_after_a_naming_word_stays_as_written() -> None:
    text = (
        'System.UnauthorizedAccessException: invalid password\n'
        '   at App.Auth.Login(String password) in C:\\src\\App\\Auth.cs:line 57\n'
        '   at App.Program.Main(String[] args) in C:\\src\\App\\Program.cs:line 12'
    )

    assert Redactor(default_rules()).redact(text) == text


@pytest.mark.parametrize(
    'text',
    [
        'the token check fails at C:\\src\\app\\auth.js',
        'the token check fails at /srv/app/auth.js:57',
        'the token check fails at /srv/app/auth.js:57:12',
    ],
)
def test_a_path_with_no_line_reference_and_a_posix_path_with_one_keep_their_reading(text: str) -> None:
    assert Redactor(default_rules()).redact(text) == text


def test_a_secret_on_a_line_of_grep_output_after_a_drive_path_and_a_line_number_is_still_replaced() -> None:
    rng = random.Random(SEED)
    redactor = Redactor(default_rules())
    for _ in range(20):
        secret = synth.make_password(rng, rng.randint(12, 20))
        text = f'C:\\app\\app.conf:{rng.randint(1, 400)}:password={secret}'

        redacted = redactor.redact(text)

        assert secret not in redacted, text
        assert redacted.startswith('C:[redacted password 1]'), text
        assert redactor.redact(redacted) == redacted, text


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('the token check fails at C:\\x:y9Z:k2Q', '\\x:y9Z:k2Q'),
        ('DB_PASSWORD=C:\\x\\y.cs:57', 'C:\\x\\y.cs:57'),
    ],
)
def test_a_colon_that_is_no_line_reference_and_an_assigned_path_with_one_keep_their_reading(text: str, value: str) -> None:
    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert [text[f.start : f.end] for f in redaction.findings] == [value]

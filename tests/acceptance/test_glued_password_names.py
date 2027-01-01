"""Acceptance tests of setting names that end in `password` with no separator, driven through the public API."""

import random

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import KeyValues
from secret_redactor.stages import NamingWords
from secret_redactor.stages import default_rules

SEED = 20261208
"""The fixed seed of every generated password in these tests."""

GLUED_FORMS = (
    'PGPASSWORD={v} psql -h db.example.com -U app orders',
    'export PGPASSWORD={v}',
    'PGPASSWORD: {v}',
    'SSHPASS={v} sshpass -e ssh deploy@host.example.com',
    'export SSHPASS={v}',
    'MYSQLPASSWORD={v}',
    'REDISPASSWORD: {v}',
    'MONGOPASSWORD={v}',
    'DBPASSWORD={v}',
    'dbpassword: {v}',
    'SMTPPASSWORD={v}',
    'rootpassword={v}',
    'adminpassword: {v}',
    'LDAPPASSWORD={v}',
)


def passwords(count: int) -> list[str]:
    rng = random.Random(SEED)
    return [synth.make_password(rng, rng.randint(10, 16), alphabet=synth.ALNUM + '!#$%*+^~') for _ in range(count)]


@pytest.mark.parametrize('form', GLUED_FORMS)
def test_a_password_under_a_glued_name_is_replaced(form: str) -> None:
    redactor = Redactor(default_rules())
    for password in passwords(10):
        text = form.format(v=password)

        redaction = redactor.redact_with_findings(text)

        assert [(text[f.start : f.end], f.kind) for f in redaction.findings] == [(password, Kind.PASSWORD)], text
        assert redactor.redact(redaction.text) == redaction.text, text


@pytest.mark.parametrize(
    'text',
    [
        'nopassword=true',
        'forgotpassword=/account/recover',
        'showpassword: false',
        'resetpassword=https://example.com/account/reset',
        'changepassword=required',
        'haspassword=1',
        'BYPASS=enabled-for-admins',
        'COMPASS=north-east-2',
        '%wheel ALL=(ALL) NOPASSWD: ALL',
        'OLDPWD=/tmp',
        'PWD=/srv/app',
        'monkey=banana-split-2',
        'oauth=github-app-2024',
    ],
)
def test_a_harmless_value_under_a_glued_name_stays_as_written(text: str) -> None:
    assert Redactor(default_rules()).redact(text) == text


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('sets showpassword: ready.', 'ready.'),
        ('sets showpassword: false!', 'false!'),
        ('sets changepassword=required.', 'required.'),
        ('sets changepassword=required!', 'required!'),
        ('the password: required.', 'required.'),
    ],
)
def test_a_plain_value_with_a_glued_sentence_mark_under_a_glued_name_is_replaced_with_its_mark(text: str, value: str) -> None:
    redactor = Redactor(default_rules())

    redaction = redactor.redact_with_findings(text)

    assert [(text[f.start : f.end], f.kind) for f in redaction.findings] == [(value, Kind.PASSWORD)]
    assert redactor.redact(redaction.text) == redaction.text


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('sets showpassword: r3ady, then restarts', 'r3ady,'),
        ('sets changepassword=requ1red; then logs out', 'requ1red;'),
        ('(sets showpassword: r3ady)', 'r3ady)'),
    ],
)
def test_a_value_with_a_digit_under_a_glued_name_is_replaced_with_its_glued_code_mark(text: str, value: str) -> None:
    """A comma, a semicolon or the closer of a bracket around a value assigned with `:` goes into the placeholder."""
    redactor = Redactor(default_rules())

    redaction = redactor.redact_with_findings(text)

    assert [(text[f.start : f.end], f.kind) for f in redaction.findings] == [(value, Kind.PASSWORD)]
    assert redactor.redact(redaction.text) == redaction.text


@pytest.mark.parametrize(
    'text',
    [
        'sets showpassword: ready, then restarts',
        'sets showpassword: ready; then restarts',
        '(sets showpassword: ready)',
        'sets changepassword=required, then logs out',
        'sets changepassword=required; then logs out',
    ],
)
def test_a_plain_word_before_a_comma_a_semicolon_or_a_closer_under_a_glued_name_stays_as_written(text: str) -> None:
    assert Redactor(default_rules()).redact(text) == text


def test_a_closer_of_a_bracket_around_a_glued_name_is_no_mark() -> None:
    """The closer belongs to the bracket opened before the name, so the value reads as it does bare."""
    text = '(sets changepassword=required)'

    assert Redactor(default_rules()).redact(text) == text


@pytest.mark.parametrize('text', ['sets nopassword=true.', 'sets showpassword: false', 'sets changepassword=required'])
def test_a_bare_plain_value_or_one_too_short_with_its_mark_stays_as_written(text: str) -> None:
    assert Redactor(default_rules()).redact(text) == text


@pytest.mark.parametrize('name', ['showpassword', 'show_password', 'showPassword', 'password'])
def test_a_separated_name_gives_the_same_sentence_final_outcome_as_the_glued_one(name: str) -> None:
    text = f'sets {name}: ready.'

    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert [(text[f.start : f.end], f.kind) for f in redaction.findings] == [('ready.', Kind.PASSWORD)]
    assert redaction.text == f'sets {name}: [redacted password 1]'


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('autopassword=disabled-2024', 'disabled-2024'),
        ('forgotpassword: sent-on-2024-05-01', 'sent-on-2024-05-01'),
        ('lastpassword=changed_2024_05', 'changed_2024_05'),
        ('lastpassword=20240501', '20240501'),
        ('forgotpassword: 1700000000', '1700000000'),
        ('rootpassword=123456', '123456'),
    ],
)
def test_a_value_under_a_glued_name_that_passes_the_value_shape_test_is_replaced(text: str, value: str) -> None:
    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert [(text[f.start : f.end], f.kind) for f in redaction.findings] == [(value, Kind.PASSWORD)]


@pytest.mark.parametrize('name', ['DB_PASSWORD', 'dbPassword', 'db.password'])
def test_separated_names_read_as_before(name: str) -> None:
    for password in passwords(5):
        text = f'{name}={password}'

        redaction = Redactor(default_rules()).redact_with_findings(text)

        assert [(text[f.start : f.end], f.kind) for f in redaction.findings] == [(password, Kind.PASSWORD)], text


def test_naming_words_that_do_not_list_password_give_no_glued_reading() -> None:
    words = NamingWords(identifiers={'password': ['kennwort']})
    stage = KeyValues(naming_words=words)
    for password in passwords(5):
        assert stage.detect(f'PGPASSWORD={password}') == []
        assert [span.kind for span in stage.detect(f'DB_KENNWORT={password}')] == [Kind.PASSWORD]

"""Tests of the pair words, after which `Keywords` reads a user and the password that follows it."""

import random

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import PlaceholderFormat
from secret_redactor.stages import Keywords
from tests.stages import russian

VALUE = synth.make_password(random.Random(31), 14, alphabet=synth.ALNUM + '!#$%&*+-=@^_~')
"""A generated password with no sentence mark or bracket, so it is found whole in every form."""


def found(text: str, stage: Keywords | None = None) -> list[tuple[str, str]]:
    return [(text[span.start : span.end], span.kind) for span in (stage or Keywords()).detect(text)]


@pytest.mark.parametrize(
    'text',
    [
        f'creds: admin / {VALUE}',
        f'creds admin:{VALUE}',
        f'login deploy / {VALUE}, thanks',
        f'credentials - admin:{VALUE}',
        f'{russian.CREDS}: admin / {VALUE}',
        f'{russian.LOGIN} admin:{VALUE}',
        f'login: admin:{VALUE}',
        f'login=admin:{VALUE}',
        f'login = admin:{VALUE}',
        f'login:=admin:{VALUE}',
        f'login — admin:{VALUE}',
        f'login—admin:{VALUE}',
        f'login - admin / {VALUE}',
        f'LOGIN: admin:{VALUE}',
    ],
)
def test_pair_words_give_the_password_after_the_user(text: str) -> None:
    assert found(text) == [(VALUE, Kind.PASSWORD)]


@pytest.mark.parametrize(
    'text',
    [
        'image: example/login-service:0.0.1-SNAPSHOT',
        'image: registry.example.com/platform/login-service:1.4.2-alpine',
        'docker pull registry.example.com/team/creds-broker:3.2.0-rc1',
        'IMAGE=registry.example.com/team/credentials-api:2024.05.01',
        'IMAGE_LOGIN_SERVICE=registry.example.com/team/login-service:v0.2.0-rc.3-linux-amd64',
        'image: registry.example.com/platform/LOGIN-SERVICE:1.4.2-ALPINE',
        'image: example/Login-Service:2.11.0-alpine',
        '    image: example/login-service:0.0.1-SNAPSHOT  # pinned for the release, see the changelog',
        'credentials-api:2024.05.01 restarted',
    ],
)
def test_a_pair_word_glued_by_a_dash_to_the_next_word_is_part_of_a_name_and_reads_no_pair(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    'text',
    [f'login-admin:{VALUE}', f'LOGIN-ADMIN:{VALUE}', f'creds-deploy / {VALUE}', f'the login-admin:{VALUE} pair'],
)
def test_a_pair_written_with_the_dash_glued_to_the_pair_word_is_not_read(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize('text', [f'creds- admin:{VALUE}', f'creds -admin:{VALUE}', f'creds - admin:{VALUE}'])
def test_a_dash_that_a_blank_precedes_or_follows_still_separates_the_pair(text: str) -> None:
    assert found(text) == [(VALUE, Kind.PASSWORD)]


def test_a_pair_after_an_image_reference_on_the_same_line_is_still_read() -> None:
    text = f'image: example/login-service:0.0.1-SNAPSHOT, then login: admin / {VALUE}'

    assert found(text) == [(VALUE, Kind.PASSWORD)]


@pytest.mark.parametrize(
    'text',
    [
        'creds https://example.com/files',
        'creds https://example.com/files?id=7&page=2',
        'credentials in /etc/app/secrets',
        'login admin then logout',
        'login: admin',
        'creds admin:short',
        'credentials: C:\\Users\\me\\.aws\\credentials',
        'creds D:/keys/service-account.json',
        'login c:\\users\\deploy\\profile',
    ],
)
def test_pair_words_without_a_password_give_nothing(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize('separator', [':', ' / '])
@pytest.mark.parametrize(
    ('placeholder', 'stage'),
    [
        ('[redacted token 1]', Keywords()),
        ('RedactedtokenNo1x', Keywords(placeholder=PlaceholderFormat('Redacted{kind}No{n}x'))),
    ],
)
def test_a_pair_value_in_a_token_whose_semicolon_starts_a_name_that_runs_into_a_placeholder_is_not_reported(
    separator: str, placeholder: str, stage: Keywords
) -> None:
    assert found(f'creds admin{separator}{VALUE};h {placeholder}=', stage) == []
    assert found(f'creds admin{separator}{VALUE};h Source {placeholder}', stage) == []
    assert found(f'creds admin{separator}{VALUE};User ID={placeholder}', stage) == [(VALUE, Kind.PASSWORD)]


def test_a_login_line_followed_by_a_password_line_gives_the_password() -> None:
    assert found(f'login: admin\npassword: {VALUE}') == [(VALUE, Kind.PASSWORD)]

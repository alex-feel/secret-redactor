"""Acceptance tests of URL passwords pasted as typed, not percent-encoded, under the default rules."""

import random

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import default_rules
from tests.helpers import check_redaction

SEED = 20261209
"""The fixed seed of every generated value in these tests."""

CONTEXTS = {
    'alone': '{url}',
    'backticks in a sentence': 'Connect with `{url}` and restart the service.',
    'own line': 'the staging database:\n{url}\nrotate it after the release',
    'assigned': 'DATABASE_URL={url}',
}


def generated_passwords() -> list[str]:
    """Make passwords that hold `/`, `?`, `#` or `@`, alone and together.

    Each opens with a letter, so the part before its first mark never reads as a port, and an `@`
    stands only after the first `/`, `?` or `#` of a password that holds one, because an `@` before
    it ends the userinfo by the standard reading of a URL.

    Returns:
        The passwords.
    """
    rng = random.Random(SEED)
    alphabet = synth.ALNUM + '!$%*+=~'
    passwords = []
    for marks in ('/', '?', '#', '@', '/@', '?@', '#@', '/?#', '/?#@', '@@/'):
        for length in (12, 20, 32):
            characters = list(synth.random_string(rng, alphabet, length - len(marks) - 1))
            for mark in sorted(marks, key='@'.__eq__):
                first = min((at for at, character in enumerate(characters) if character in '/?#'), default=-1)
                low = first + 1 if mark == '@' else 0
                characters.insert(rng.randint(low, len(characters)), mark)
            passwords.append(rng.choice(synth.LETTERS) + ''.join(characters))
    return passwords


def test_the_generated_passwords_hold_every_mark() -> None:
    passwords = generated_passwords()

    assert all(any(mark in password for password in passwords) for mark in '/?#@')
    assert all(
        '@' not in password[: min((password.index(mark) for mark in '/?#' if mark in password), default=len(password))]
        for password in passwords
        if set(password) & set('/?#')
    )


@pytest.mark.parametrize('context', sorted(CONTEXTS))
def test_a_password_pasted_as_typed_is_masked_whole_and_nothing_else(context: str) -> None:
    rng = random.Random(SEED + 1)
    redactor = Redactor(default_rules())
    for password in generated_passwords():
        url, start, end = synth.make_credential_url(rng, password, percent_encode=False)
        text = CONTEXTS[context].format(url=url)

        redaction = redactor.redact_with_findings(text)

        check_redaction(text, redaction)
        expected = f'{url[:start]}[redacted password 1]{url[end:]}'
        assert redaction.text == CONTEXTS[context].format(url=expected), text
        assert redactor.redact(redaction.text) == redaction.text


@pytest.mark.parametrize(
    'url',
    [
        'https://registry.example.com/@scope/pkg',
        'https://registry.example.com:8443/@scope/pkg',
        'https://example.com/?email=a@b.example',
        'https://example.com:8080?email=a@b.example',
        'https://app.example.com/#/@me',
        'http://localhost:3000/#/@me',
        'http://[::1]/@x',
        'http://[::1]:8080/path?x=a@b.example',
        's3://bucket/key@version',
        'http://mail_api:3000/send/ops@example.com',
        'http://npm_registry:4873/@scope/pkg',
        'https://\u0441\u0430\u0439\u0442.\u0440\u0444:8080/u/ivan@example.org',
    ],
)
def test_an_ordinary_url_with_an_at_sign_after_its_host_gets_no_finding(url: str) -> None:
    redactor = Redactor(default_rules())

    assert redactor.find(f'see {url} for details') == ()


@pytest.mark.parametrize('host', ['db_primary', '\u0431\u0434.example.com'])
def test_a_password_pasted_as_typed_before_a_host_name_with_an_underscore_or_letters_beyond_ascii_is_masked_whole(
    host: str,
) -> None:
    redactor = Redactor(default_rules())
    for password in generated_passwords():
        head, tail = 'DATABASE_URL=postgresql://app:', f'@{host}:5432/orders'

        assert redactor.redact(head + password + tail) == f'{head}[redacted password 1]{tail}', password


def test_a_password_holding_an_at_sign_after_a_host_name_with_an_underscore_is_masked_alone() -> None:
    rng = random.Random(SEED + 2)
    password = synth.random_string(rng, synth.ALNUM, 6) + '@' + synth.random_string(rng, synth.ALNUM, 9)
    head, tail = 'jdbc:sqlserver://db_primary:1433;databaseName=orders;user=app;password=', ';encrypt=true'

    assert Redactor(default_rules()).redact(head + password + tail) == f'{head}[redacted password 1]{tail}'

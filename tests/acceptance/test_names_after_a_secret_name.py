"""Acceptance tests of names written after a secret name, through the public API.

Code assigns and passes names under secret names: a settings reference, an environment variable
read, a private or special member. Such a name comes back as written, also with a comma, a
semicolon or a closing bracket glued after it, while a plain word, a value with a digit, a mark
inside or a sentence period keeps its reading. Every value that looks like a secret is joined from
parts at run time, and every case asserts that a second call changes nothing.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules

Finding = tuple[str, str, tuple[str, ...]]


def redact(text: str) -> str:
    """Return the redacted text, after asserting that a second call gives it back unchanged."""
    redactor = Redactor(default_rules())
    redacted = redactor.redact(text)
    assert redactor.redact(redacted) == redacted
    return redacted


def findings(text: str) -> list[Finding]:
    redaction = Redactor(default_rules()).redact_with_findings(text)
    return [(text[f.start : f.end], f.kind, f.stages) for f in redaction.findings]


@pytest.mark.parametrize(
    'text',
    [
        'SECRET_KEY = settings.SECRET_KEY,',
        'token: process.env.TOKEN;',
        'connect(password = os.environ.TOKEN)',
        'const config = { apiKey: process.env.API_KEY, debug: true };',
        '{"password": settings.SECRET_KEY}',
        'token = self._token',
        'password = self._password;',
        'self.password = self.__password,',
        'secret = __API_KEY__',
        'api_key = self.__api_key',
        'the password is self._token, then',
        'password = settings.SECRET_KEY, then settings.SECRET_KEY, again',
        'const apiToken = process.env.API_TOKEN;',
        'API tokens start with `acme_live_`, so search the logs for that prefix.',
    ],
)
def test_a_name_after_a_secret_name_comes_back_as_written(text: str) -> None:
    assert findings(text) == []
    assert redact(text) == text


@pytest.mark.parametrize(
    ('text', 'redacted'),
    [
        ('password: string;', 'password: [redacted password 1]'),
        ('password: sunflowers,', 'password: [redacted password 1]'),
        ('token: user_token_1,', 'token: [redacted token 1]'),
        ('api_key: Optional[str] = None,', 'api_key: [redacted api key 1] = None,'),
        ('token: config.auth.token.', 'token: [redacted token 1]'),
        ('password = settings.SECRET_KEY,foo', 'password = [redacted password 1]'),
        ('password = (settings.SECRET_KEY)', 'password = [redacted password 1]'),
    ],
)
def test_a_plain_word_or_a_value_that_is_no_name_stays_replaced(text: str, redacted: str) -> None:
    assert redact(text) == redacted


@pytest.mark.parametrize(
    ('text', 'redacted', 'value'),
    [
        ('password=settings.SECRET_KEY,', 'password=[redacted password 1]', 'settings.SECRET_KEY,'),
        ('login(user, password=self._password)', 'login(user, password=[redacted password 1]', 'self._password)'),
    ],
)
def test_a_value_after_a_glued_password_sign_stays_a_credential(text: str, redacted: str, value: str) -> None:
    assert findings(text) == [(value, 'password', ('url-credentials',))]
    assert redact(text) == redacted


def test_a_header_value_stays_replaced_by_the_header_reading() -> None:
    value = 'my-' + 'secret'
    text = f'- X-API-Key: {value}, Content-Type: application/json'

    assert findings(text) == [(value + ',', 'api key', ('auth-headers',))]
    assert redact(text) == '- X-API-Key: [redacted api key 1] Content-Type: application/json'


@pytest.mark.parametrize(
    'text',
    [
        'password: ' + 'correct-' + 'horse-battery-staple' + ', user: bob',
        'pass: ' + 'correct.' + 'horse.battery' + ')',
        'client_secret = ' + 'my-dog' + '-spot;',
        'password: ' + '_maple' + '_leaf_',
        'password = ' + '_word' + '_;',
    ],
)
def test_a_password_shaped_like_a_name_comes_back_as_written(text: str) -> None:
    """These are the documented costs: a passphrase of joined words before a code mark and an underscored password."""
    assert redact(text) == text

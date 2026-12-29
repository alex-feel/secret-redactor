"""Acceptance tests of a value right after a label word, such as `username`, through the public API.

People write a token or a password together with the account it belongs to, as in
``a token with `sub` `...`, username `...` ``. A quoted or backticked value right after a label word
belongs to the label and comes back as written, while a secret written after it is replaced. Every
value that looks like a secret is joined from parts at run time, and every case asserts that a
second call changes nothing.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules
from tests.stages import russian

LOGIN = 'qa402' + '-ops'
SECRET = 'Xk9#mPq2' + 'vL7wQ'
TOKEN = 'a8F3kQ9z' + 'L2mX7pW4'


def redact(text: str) -> str:
    """Return the redacted text, after asserting that a second call gives it back unchanged."""
    redactor = Redactor(default_rules())
    redacted = redactor.redact(text)
    assert redactor.redact(redacted) == redacted
    return redacted


@pytest.mark.parametrize(
    'text',
    [
        f'a token with `sub` `qa402`, username `{LOGIN}`',
        'password for login `svc_north7`',
        'password for user name "deploy-bot-3"',
        'token for e-mail `ops7@example.com`',
        'api key, role `admin-ro-2`',
        'secret for group `team-north-42`',
        f'{russian.PASSWORD} {russian.FOR} {russian.LOGIN} `svc_north7`',
        f'{russian.PASSWORD}, {russian.MAIL} `ops7@example.com`',
    ],
)
def test_a_value_right_after_a_label_word_comes_back_as_written(text: str) -> None:
    assert redact(text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'password for login `svc_north7` is `{SECRET}`', 'password for login `svc_north7` is `[redacted password 1]`'),
        (f'token for username `{LOGIN}` is "{TOKEN}"', 'token for username `qa402-ops` is "[redacted token 1]"'),
    ],
)
def test_the_secret_after_a_label_value_is_replaced(text: str, expected: str) -> None:
    assert redact(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('password for user `viewer-north-1`', 'password for user `[redacted password 1]`'),
        (f'password for username: `{LOGIN}`', 'password for username: `[redacted password 1]`'),
        (f'password for loginUrl `{LOGIN}`', 'password for loginUrl `[redacted password 1]`'),
        (f'username="{LOGIN}" password="{SECRET}"', 'username="qa402-ops" password="[redacted password 1]"'),
        (
            f'{russian.PASSWORD} {russian.FOR} {russian.LOGIN_GENITIVE} `svc_north7`',
            f'{russian.PASSWORD} {russian.FOR} {russian.LOGIN_GENITIVE} `[redacted password 1]`',
        ),
    ],
)
def test_a_value_after_no_label_word_or_after_a_separator_stays_replaced(text: str, expected: str) -> None:
    assert redact(text) == expected


def test_a_quote_glued_to_a_label_word_opens_no_label_value() -> None:
    text = f'`password for login` is `{SECRET}`'

    assert redact(text) == '`password for login` is `[redacted password 1]`'


def test_a_value_after_a_quoted_label_and_a_word_that_is_no_connector_comes_back_as_written() -> None:
    """The quote glued to `login` opens no label value, and the word `then` after the label leaves the value."""
    text = f'Enter "Password login" then "{SECRET}"'

    assert redact(text) == text


def test_a_secret_written_right_after_a_label_word_comes_back_as_written() -> None:
    """The documented cost: a secret written as the quoted value right after a label word is not read by the rules."""
    text = f'password, login `{SECRET}`'

    assert redact(text) == text

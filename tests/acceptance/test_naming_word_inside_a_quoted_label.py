"""Acceptance tests of a naming word inside a quoted interface label, through the default rules.

The text of a button, a link or a prompt that holds a naming word, written between `"`, `'` or
backticks, names that label and not the next phrase, so the phrase after it comes back as written.
A value of one token after such a label is still replaced, and so is the value of a label followed
by `:`. The cost the rules page states is pinned too: a value with a blank in it, written in quotes
after such a label, is left. Every secret-like value is built from parts at run time, and every case
asserts that a second call changes nothing.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules

PW = 'Xk9m' + 'Q2vL7p'
PW2 = 'Qw8z' + 'Lm3pVt'
TOK = 'Rt5y' + 'Hn2kWq'
PW3 = 'Vb6n' + 'Mq1xZk'
PW4 = 'Lp3k' + 'Jh8gFd'
PW5 = 'Hq8z' + 'L2vRk9'
TOK2 = 'Tg4h' + 'Jk7lPz'
PW6 = 'Kq9x' + 'P2mZ7w'
ENV = 'Mn4b' + 'Vc8xZq'


def redact(text: str) -> str:
    """Return the redacted text, after asserting that a second call gives it back unchanged."""
    redactor = Redactor(default_rules())
    redacted = redactor.redact(text)
    assert redactor.redact(redacted) == redacted
    return redacted


@pytest.mark.parametrize(
    'text',
    [
        '"Reset password" -> "Send reset link"',
        "Click 'Forgot password' then 'Send the link'",
        'the `Show token` button opens `Copy to clipboard`',
        'кнопка "Сбросить пароль" -> "Отправить ссылку"',
        '| "Change password" | "Save changes" |',
        "O'Brien's 'Reset password' opens 'Send the link'",
        'the "admin password" is "correct horse ' + 'battery staple"',
    ],
)
def test_the_phrase_after_a_quoted_label_comes_back_as_written(text: str) -> None:
    assert redact(text) == text


@pytest.mark.parametrize(
    ('text', 'redacted'),
    [
        ('the `admin password` is `' + PW + '`', 'the `admin password` is `[redacted password 1]`'),
        ('the "service password" is "' + PW2 + '"', 'the "service password" is "[redacted password 1]"'),
        ("'deploy token' set to '" + TOK + "'", "'deploy token' set to '[redacted token 1]'"),
        ('"db password" -> "' + PW3 + '"', '"db password" -> "[redacted password 1]"'),
        ('- "root password": ' + PW4, '- "root password": [redacted password 1]'),
        ("it's the root password don't share: " + PW5, "it's the root password don't share: [redacted password 1]"),
        ("the bot's token wasn't rotated: " + TOK2, "the bot's token wasn't rotated: [redacted token 1]"),
        ('DB_PASSWORD=' + ENV, 'DB_PASSWORD=[redacted password 1]'),
        ('the password is ' + PW6, 'the password is [redacted password 1]'),
    ],
)
def test_a_value_of_one_token_and_an_assigned_value_are_still_replaced(text: str, redacted: str) -> None:
    assert redact(text) == redacted

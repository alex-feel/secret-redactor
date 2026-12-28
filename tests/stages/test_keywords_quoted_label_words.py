"""Tests of how `Keywords` reads a naming word that stands inside a quoted interface label.

Every secret-like value is made up and built from parts at run time.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import Keywords

A191 = 'a' * 191
PW = 'Xk9m' + 'Q2vL7p'
PW2 = 'Qw8z' + 'Lm3pVt'
TOK = 'Rt5y' + 'Hn2kWq'
PW3 = 'Vb6n' + 'Mq1xZk'
PW4 = 'Lp3k' + 'Jh8gFd'
PW5 = 'Hq8z' + 'L2vRk9'
TOK2 = 'Tg4h' + 'Jk7lPz'
PW6 = 'Zx7c' + 'Vb9nMq'
TOK3 = 'Pl0k' + 'Mn8bVc'
PW7 = 'Kq9x' + 'P2mZ7w'
ENV = 'Mn4b' + 'Vc8xZq'

PHRASES = [
    '"Reset password" -> "Send reset link"',
    "Click 'Forgot password' then 'Send the link'",
    'the `Show token` button opens `Copy to clipboard`',
    'кнопка "Сбросить пароль" -> "Отправить ссылку"',
    '| "Change password" | "Save changes" |',
    'press "Forgot password?" and then "Send me a link"',
    "O'Brien's 'Reset password' opens 'Send the link'",
    '"Don\'t share your password" -> "Send the link"',
    "`the 'Reset password' button` shows `Send reset link`",
    '"Reset password" -> "Send\treset"',
    '"Reset password" -> "Send\xa0reset\xa0link"',
    '"' + A191 + ' password" -> "Send reset link"',
]
"""Lines whose phrase after a quoted label the stage leaves."""

COSTS = [
    'the "admin password" is "correct horse ' + 'battery staple"',
    'the `wifi password` is `blue river ' + '42 stone`',
    'the "admin password" is: "correct horse ' + 'battery"',
]
"""Lines whose value with blanks after a quoted label the stage leaves: the cost of the reading."""


def found(text: str, stage: Keywords | None = None) -> list[str]:
    return [text[span.start : span.end] for span in (stage or Keywords()).detect(text)]


@pytest.mark.parametrize('text', PHRASES + COSTS)
def test_the_phrase_after_a_quoted_label_that_names_a_secret_is_left(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('the `admin password` is `' + PW + '`', PW),
        ('the "service password" is "' + PW2 + '"', PW2),
        ("'deploy token' set to '" + TOK + "'", TOK),
        ('"db password" -> "' + PW3 + '"', PW3),
        ('- "root password": ' + PW4, PW4),
        ("it's the root password don't share: " + PW5, PW5),
        ("the bot's token wasn't rotated: " + TOK2, TOK2),
        ('"New password": "' + PW6 + '"', PW6),
        ('"api token" = "' + TOK3 + '"', TOK3),
        ('"New password": "Send reset link"', 'Send reset link'),
        ('"New password"  : "Send reset link"', 'Send reset link'),
        ('"api token"\t= "Send reset link"', 'Send reset link'),
        ("'Don't share your password' -> 'Send the link'", 'Send the link'),
        ("'Reset password don't' -> 'Send the link'", 'Send the link'),
        ('"' + A191 + 'a password" -> "Send reset link"', 'Send reset link'),
        ('"password" -> "Send reset link"', 'Send reset link'),
        ('"please do not ever share your account password with anyone" -> "Send reset link"', 'Send reset link'),
        ('"Reset password 2" -> "Send reset link"', 'Send reset link'),
        ('"Reset\npassword" -> "Send reset link"', 'Send reset link'),
        ('password -> "Send reset link"', 'Send reset link'),
        ('the password is ' + PW7, PW7),
    ],
)
def test_today_s_reading_stays_outside_the_new_rule(text: str, value: str) -> None:
    assert found(text) == [value]


def test_curly_quotes_report_nothing() -> None:
    assert found('“Reset password” -> “Send reset link”') == []


@pytest.mark.parametrize(
    ('opener', 'closer'), [('“', '”'), ('\u2018', '\u2019')], ids=['double curly quotes', 'single curly quotes']
)
def test_a_label_between_curly_quotes_is_read_as_one_between_plain_quotes(opener: str, closer: str) -> None:
    assert found(f'Click {opener}Reset password{closer} then {opener}Send reset link{closer}') == []
    assert found(f'the {opener}service password{closer} is {opener}{PW2}{closer}') == [PW2]


def test_an_environment_assignment_is_no_case_of_this_stage() -> None:
    assert found('DB_PASSWORD=' + ENV) == []


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('"Reset password" -> "Send reset link"', 'Send reset link'),
        ("Click 'Forgot password' then 'Send the link'", 'Send the link'),
        ('the "admin password" is "correct horse ' + 'battery staple"', 'correct horse battery staple'),
        ('the `wifi password` is `blue river ' + '42 stone`', 'blue river 42 stone'),
        ('"' + A191 + ' password" -> "Send reset link"', 'Send reset link'),
    ],
)
def test_a_form_bound_of_zero_turns_the_reading_off(text: str, value: str) -> None:
    assert found(text, Keywords(max_form_length=0)) == [value]


@pytest.mark.parametrize('text', PHRASES + COSTS + ['the `admin password` is `' + PW + '`'])
def test_a_second_pass_changes_nothing(text: str) -> None:
    redactor = Redactor([Keywords()])
    redacted = redactor.redact(text)

    assert redactor.redact(redacted) == redacted

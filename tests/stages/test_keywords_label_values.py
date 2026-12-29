"""Tests of the quoted value right after a label word, such as `username`, in the search after a naming word.

A quoted or backticked value that stands right after a label word of the naming words, with one or
more blanks or tabs and nothing else between, belongs to the label: the search after a naming word
passes it over and reads the value after it. Every value that looks like a secret is joined from
parts at run time.
"""

import pytest

from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords
from tests.stages import russian

LOGIN = 'qa402' + '-ops'
SECRET = 'Xk9#mPq2' + 'vL7wQ'
TOKEN = 'a8F3kQ9z' + 'L2mX7pW4'
SERVICE = 'svc_' + 'north7'
ADDRESS = 'ops7' + '@example.com'
ROLE_VALUE = 'admin-' + 'ro-2'
GROUP_VALUE = 'team-' + 'north-42'


def found(text: str, stage: Keywords | None = None) -> list[tuple[str, str]]:
    return [(text[span.start : span.end], span.kind) for span in (stage or Keywords()).detect(text)]


@pytest.mark.parametrize(
    'text',
    [
        f'a token with `sub` `qa402`, username `{LOGIN}`',
        f'password for login `{SERVICE}`',
        'password for user name "deploy-bot-3"',
        f"token, email '{ADDRESS}'",
        f'token for e-mail `{ADDRESS}`',
        f'api key, role `{ROLE_VALUE}`',
        f'secret for group `{GROUP_VALUE}`',
        f'password for USERNAME `{LOGIN}`',
        f'password for Login `{LOGIN}`',
        f'password for login\t`{LOGIN}`',
        f'password for login "{LOGIN}"',
        f'{russian.PASSWORD} {russian.FOR} {russian.LOGIN} `{SERVICE}`',
        f'{russian.TOKEN}, {russian.USER} `{LOGIN}`',
        f'{russian.PASSWORD}, {russian.MAIL} `{ADDRESS}`',
        f'{russian.KEY}, {russian.ROLE} `{ROLE_VALUE}`',
        f'{russian.PASSWORD}, {russian.GROUP} `{GROUP_VALUE}`',
        f'{russian.PASSWORD} {russian.FOR} {russian.LOGIN.upper()} `{LOGIN}`',
    ],
)
def test_a_quoted_value_right_after_a_label_word_is_no_value_of_the_naming_word(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'password for loginUrl `{LOGIN}`', LOGIN),
        (f'password for group_id `{LOGIN}`', LOGIN),
        (f'password for my-login `{LOGIN}`', LOGIN),
        (f'password for xlogin `{LOGIN}`', LOGIN),
        (f'password for logins `{LOGIN}`', LOGIN),
        (f'password for user  name `{LOGIN}`', LOGIN),
        (f'password for Benutzer `{LOGIN}`', LOGIN),
        ('password for user `viewer-north-1`', 'viewer-north-1'),
        (f'password for username: `{LOGIN}`', LOGIN),
        (f'password for username - `{LOGIN}`', LOGIN),
        (f'password for login, `{SECRET}`', SECRET),
        (f'password for login. `{SECRET}`', SECRET),
        (f'password for login and `{SECRET}`', SECRET),
        (f'{russian.PASSWORD} {russian.FOR} {russian.LOGIN_GENITIVE} `{SERVICE}`', SERVICE),
        (f'{russian.TOKEN} {russian.FOR} {russian.USER_GENITIVE} `{LOGIN}`', LOGIN),
        (f'{russian.PASSWORD} {russian.FROM} {russian.MAIL_GENITIVE} `{ADDRESS}`', ADDRESS),
        (f'{russian.PASSWORD} {russian.USER_GENITIVE} `{SECRET}`', SECRET),
    ],
)
def test_a_value_after_no_label_word_or_after_more_than_blanks_keeps_its_reading(text: str, value: str) -> None:
    assert [text for text, _ in found(text)] == [value]


@pytest.mark.parametrize(
    'text',
    [
        f'password for login `{LOGIN}',
        f'password for login`{LOGIN}`',
        f'password for login"{LOGIN}"',
    ],
)
def test_an_unclosed_value_and_a_quote_glued_to_the_label_word_give_nothing(text: str) -> None:
    assert found(text) == []


def test_an_unclosed_value_after_a_label_word_is_read_by_the_pair_reading() -> None:
    text = f'password for login `deploy:{SECRET}'

    assert found(text) == [(SECRET, 'password')]


def test_a_closing_quote_glued_to_a_label_word_opens_no_label_value() -> None:
    assert found(f'`password for login` is `{SECRET}`') == [(SECRET, 'password')]


@pytest.mark.parametrize(
    'text',
    [
        f'Enter "Password login" then "{SECRET}"',
        f'the `token role` field holds `{TOKEN}`',
    ],
)
def test_a_glued_closing_quote_opens_no_label_value_and_a_word_that_is_no_connector_drops_the_value(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'value', 'kind'),
    [
        (f'password for login `{SERVICE}` is `{SECRET}`', SECRET, 'password'),
        (f'token for username `{LOGIN}` is "{TOKEN}"', TOKEN, 'token'),
        (f'password for username `{LOGIN}` login `svc7` `{SECRET}`', SECRET, 'password'),
        (f'{russian.PASSWORD} {russian.FOR} {russian.LOGIN} `{SERVICE}` {russian.THIS_IS} `{SECRET}`', SECRET, 'password'),
    ],
)
def test_the_value_after_a_label_value_is_read_with_the_kind_of_the_naming_word(text: str, value: str, kind: str) -> None:
    assert found(text) == [(value, kind)]


def test_an_empty_label_value_is_passed_over() -> None:
    assert found(f'password for login "" is "{SECRET}"') == [(SECRET, 'password')]


def test_a_passed_label_value_counts_against_the_reach() -> None:
    assert found(f'password for the account username `qa402-ops-north-7` is `{SECRET}`') == []


def test_code_after_a_label_value_gives_nothing() -> None:
    assert found(f'password for login `{SERVICE}` is `get_secret()`') == []


def test_a_label_before_the_naming_word_changes_nothing() -> None:
    assert found(f'username `{LOGIN}` and password `{SECRET}`') == [(SECRET, 'password')]


@pytest.mark.parametrize(
    'text',
    [
        f'password, login `{SECRET}`',
        f'token for email "{SECRET}"',
        f'{russian.PASSWORD} {russian.MAIL} `{SECRET}`',
        f'the secret role `{SECRET}`',
        f'password for login `deploy:{SECRET}`',
    ],
)
def test_a_secret_written_right_after_a_label_word_is_left(text: str) -> None:
    """The documented cost: a secret written as the quoted value right after a label word is not read."""
    assert found(text) == []


def test_a_label_word_and_its_blanks_reach_forty_characters_before_the_quote() -> None:
    wide = Keywords(max_gap=80)

    assert found('password login' + ' ' * 35 + f'`{LOGIN}`', wide) == []
    assert [value for value, _ in found('password login' + ' ' * 36 + f'`{LOGIN}`', wide)] == [LOGIN]
    assert found('password login' + ' ' * 26 + f'`{LOGIN}`') == []


def test_a_set_without_label_words_reads_the_value_after_a_label_word() -> None:
    stage = Keywords(naming_words=NamingWords(kinds={'password': ['password']}))

    assert [value for value, _ in found(f'password for login `{LOGIN}`', stage)] == [LOGIN]

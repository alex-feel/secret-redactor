"""Tests of the word `password` written as the quoted item after a client's password option in a list.

Every value is a plain word.
"""

import pytest

from secret_redactor.stages._own_names import under_own_name
from secret_redactor.stages._password_option_clients import DEFAULT_PASSWORD_OPTION_CLIENTS
from secret_redactor.stages._password_option_clients import password_options

OPTIONS = password_options(DEFAULT_PASSWORD_OPTION_CLIENTS)


def own(text: str, value: str, options: frozenset[str] = OPTIONS) -> bool:
    """Read the last occurrence of a value in a text with a table's password options.

    Returns:
        Whether that occurrence stands under its own name.
    """
    start = text.rindex(value)
    return under_own_name(text, start, start + len(value), password_options=options)


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('["redis-cli", "-a", "password"]', 'password'),
        ("['cqlsh', '-p', 'password']", 'password'),
        ('["sqlcmd", "-P",\n "password"]', 'password'),
        ('["sqlcmd", "-P", "PASSWORD"]', 'PASSWORD'),
    ],
    ids=['double quotes', 'single quotes', 'across lines', 'capitals'],
)
def test_the_word_password_after_an_option_item_stands_under_its_own_name(text: str, value: str) -> None:
    assert own(text, value)


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('["sqlcmd", "-U", "password"]', 'password'),
        ('["redis-cli", "-a" "password"]', 'password'),
        ('["redis-cli", "-a\', "password"]', 'password'),
        ('["redis-cli", "-x", "password"]', 'password'),
        ('["redis-cli", "-a", "secret"]', 'secret'),
    ],
    ids=['user option', 'no comma', 'two kinds of quote', 'no option of the table', 'other word'],
)
def test_no_other_item_stands_under_the_option_name(text: str, value: str) -> None:
    """Controls on both trees."""
    assert not own(text, value)


def test_the_item_reads_no_option_without_the_table() -> None:
    """A control on both trees."""
    assert not own('["redis-cli", "-a", "password"]', 'password', frozenset())

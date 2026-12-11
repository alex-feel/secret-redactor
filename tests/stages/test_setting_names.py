"""Tests of how a setting name names a secret."""

import pytest

from secret_redactor import Kind
from secret_redactor.stages import NamingWords
from secret_redactor.stages._setting_names import name_components
from secret_redactor.stages._setting_names import secret_name_kind


@pytest.mark.parametrize(
    ('name', 'components'),
    [
        ('DB_PASSWORD', ['db', 'password']),
        ('db.password', ['db', 'password']),
        ('api-key', ['api', 'key']),
        ('dbPassword', ['db', 'password']),
        ('APIKey', ['api', 'key']),
        ('clientSecret2', ['client', 'secret', '2']),
    ],
)
def test_names_split_at_separators_and_camel_case(name: str, components: list[str]) -> None:
    assert name_components(name) == components


@pytest.mark.parametrize(
    'name',
    ['PGPASSWORD', 'MYSQLPASSWORD', 'dbpassword', 'rootpassword', 'APP_DBPASSWORD', 'myDbpassword', 'SSHPASS', 'sshpass'],
)
def test_a_component_that_ends_in_password_or_the_word_sshpass_names_a_password(name: str) -> None:
    assert secret_name_kind(NamingWords.builtin(), name) == Kind.PASSWORD


@pytest.mark.parametrize(
    'name',
    ['BYPASS', 'COMPASS', 'NOPASSWD', 'monkey', 'oauth', 'OLDPWD', 'passwordless', 'PASSWORDS'],
)
def test_no_other_naming_word_is_matched_at_the_end_of_a_component(name: str) -> None:
    assert secret_name_kind(NamingWords.builtin(), name) is None


def test_the_glued_reading_takes_the_kind_password_has_in_the_naming_words_given() -> None:
    assert secret_name_kind(NamingWords(identifiers={'secret': ['password']}), 'PGPASSWORD') == Kind.SECRET
    assert secret_name_kind(NamingWords(identifiers={'password': ['pwd']}), 'PGPASSWORD') is None


def test_the_kind_follows_the_naming_words_given() -> None:
    words = NamingWords(identifiers={'password': ['kennwort']})

    assert secret_name_kind(words, 'DB_KENNWORT') == Kind.PASSWORD
    assert secret_name_kind(NamingWords.builtin(), 'DB_KENNWORT') is None
    assert secret_name_kind(words, 'DB_PASSWORD') is None
    assert secret_name_kind(words, 'APP_KEY') == Kind.SECRET

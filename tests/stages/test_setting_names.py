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


def test_the_kind_follows_the_naming_words_given() -> None:
    words = NamingWords(identifiers={'password': ['kennwort']})

    assert secret_name_kind(words, 'DB_KENNWORT') == Kind.PASSWORD
    assert secret_name_kind(NamingWords.builtin(), 'DB_KENNWORT') is None
    assert secret_name_kind(words, 'DB_PASSWORD') is None
    assert secret_name_kind(words, 'APP_KEY') == Kind.SECRET

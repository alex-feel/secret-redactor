"""Tests of the naming-word data and its file format."""

import random
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import ConfigurationError
from secret_redactor import Kind
from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords
from tests.stages import russian

VALUE = synth.make_password(random.Random(47), 14, alphabet=synth.ALNUM + '!#$%&*+-=@^_~')
"""A generated password with no sentence mark or bracket, so it is found whole after a naming word."""


def test_builtin_words_hold_english_and_russian_forms_with_their_kinds() -> None:
    words = NamingWords.builtin()

    assert words.kinds['password'] == Kind.PASSWORD
    assert words.kinds['access token'] == Kind.TOKEN
    assert words.kinds['api key'] == Kind.API_KEY
    assert words.kinds['key'] == Kind.SECRET
    assert words.kinds[russian.PASSWORD_INSTRUMENTAL] == Kind.PASSWORD
    assert words.kinds[russian.TOKEN_GENITIVE] == Kind.TOKEN
    assert words.kinds[russian.ACCESS_KEY] == Kind.API_KEY
    assert words.kinds[russian.KEY] == Kind.SECRET
    assert 'pass' not in words.kinds
    assert {'creds', russian.LOGIN} <= words.pairs
    assert {'is', 'set to', russian.ON, '—'} <= words.connectors


def test_builtin_identifier_words_carry_their_own_kinds() -> None:
    words = NamingWords.builtin()

    assert dict(words.identifiers) == {
        'password': Kind.PASSWORD,
        'passwd': Kind.PASSWORD,
        'pwd': Kind.PASSWORD,
        'pass': Kind.PASSWORD,
        'sshpass': Kind.PASSWORD,
        'token': Kind.TOKEN,
        'apikey': Kind.API_KEY,
        'secret': Kind.SECRET,
        'auth': Kind.SECRET,
        'credential': Kind.SECRET,
        'credentials': Kind.SECRET,
    }


def test_words_are_compared_lowercased_with_single_spaces() -> None:
    words = NamingWords(
        kinds={'token': ['Bearer   Token']}, pairs=['Creds'], connectors=['Set  To'], identifiers={'password': ['PWD']}
    )

    assert dict(words.kinds) == {'bearer token': 'token'}
    assert words.pairs == {'creds'}
    assert words.connectors == {'set to'}
    assert dict(words.identifiers) == {'pwd': 'password'}


@pytest.mark.parametrize(
    ('text', 'reported'),
    [
        ('the deploy key set to {value}', True),
        ('the DEPLOY KEY set to {value}', True),
        ('the deploy  key set to {value}', False),
        ('the deploy\tkey set to {value}', False),
        ('the deploy key set  to {value}', False),
    ],
)
def test_a_form_of_several_words_matches_text_only_where_its_words_stand_one_space_apart(text: str, reported: bool) -> None:
    words = NamingWords(kinds={'token': ['Deploy   Key']}, connectors=['set\tto'])
    text = text.format(value=VALUE)

    found = [text[span.start : span.end] for span in Keywords(naming_words=words).detect(text)]

    assert found == ([VALUE] if reported else [])


def test_a_toml_file_adds_a_language(tmp_path: Path) -> None:
    path = tmp_path / 'de.toml'
    path.write_text(
        "[kinds]\npassword = ['passwort', 'kennwort']\n'api key' = ['api-schlüssel']\n"
        "[pairs]\nwords = ['zugangsdaten']\n[connectors]\nwords = ['ist']\n"
        "[identifiers]\npassword = ['passwort']\n",
        encoding='utf-8',
    )

    german = NamingWords.from_toml(path)
    merged = NamingWords.builtin().merged(german)

    assert dict(german.kinds) == {'passwort': 'password', 'kennwort': 'password', 'api-schlüssel': 'api key'}
    assert dict(german.identifiers) == {'passwort': 'password'}
    assert merged.kinds['passwort'] == Kind.PASSWORD
    assert merged.kinds['password'] == Kind.PASSWORD
    assert 'zugangsdaten' in merged.pairs
    assert 'ist' in merged.connectors
    assert dict(merged.identifiers) == {**NamingWords.builtin().identifiers, 'passwort': 'password'}


def test_merging_keeps_equal_sets_equal() -> None:
    builtin = NamingWords.builtin()

    assert builtin.merged() == builtin
    assert builtin.merged(builtin) == builtin
    assert hash(builtin.merged(builtin)) == hash(builtin)
    assert builtin != NamingWords()
    assert NamingWords(identifiers={'secret': ['pass']}) != NamingWords(identifiers={'password': ['pass']})
    assert builtin != 'words'


def test_repr_counts_the_words() -> None:
    words = NamingWords(kinds={'token': ['token', 'tokens']}, pairs=['creds'])

    assert repr(words) == 'NamingWords(2 forms, 1 pair words, 0 connectors, 0 identifier words)'


@pytest.mark.parametrize(
    ('content', 'message'),
    [
        ('[kinds\n', 'not valid TOML'),
        ('[colors]\nwords = []\n', 'tables a naming-word file does not have: colors'),
        ('kinds = 3\n', 'must be a table'),
        ('[pairs]\nlist = []\n', 'may hold only the array `words`'),
        ("[pairs]\nwords = 'creds'\n", 'must list its words in an array'),
        ("[kinds]\npassword = 'password'\n", 'must list its words in an array'),
        ('[connectors]\nwords = [3]\n', 'non-empty word'),
        ("[connectors]\nwords = ['  ']\n", 'non-empty word'),
        ("[kinds]\nPassword = ['pw']\n", 'lowercase ASCII words'),
        ("[kinds]\npassword = ['pw']\ntoken = ['PW']\n", 'names two kinds'),
        ('identifiers = 3\n', 'must be a table'),
        ("[identifiers]\npassword = 'pass'\n", 'must list its words in an array'),
        ("[identifiers]\nPassword = ['pass']\n", 'lowercase ASCII words'),
        ("[identifiers]\npassword = ['pass']\nsecret = ['PASS']\n", 'identifier word'),
        ('[identifiers]\npassword = [3]\n', 'non-empty word'),
    ],
)
def test_a_malformed_file_is_a_configuration_error(tmp_path: Path, content: str, message: str) -> None:
    path = tmp_path / 'words.toml'
    path.write_text(content, encoding='utf-8')

    with pytest.raises(ConfigurationError, match=message):
        NamingWords.from_toml(path)


@pytest.mark.parametrize('encoding', ['utf-16', 'cp1252'])
def test_a_file_that_is_not_utf8_is_a_configuration_error(tmp_path: Path, encoding: str) -> None:
    path = tmp_path / 'de.toml'
    path.write_text("[kinds]\npassword = ['passwört']\n", encoding=encoding)

    with pytest.raises(ConfigurationError, match='is not valid TOML') as raised:
        NamingWords.from_toml(path)

    assert isinstance(raised.value.__cause__, UnicodeDecodeError)


def test_a_form_naming_two_kinds_across_merged_sets_is_a_configuration_error() -> None:
    with pytest.raises(ConfigurationError, match='names two kinds'):
        NamingWords.builtin().merged(NamingWords(kinds={'secret': ['token']}))


def test_an_identifier_word_naming_two_kinds_across_merged_sets_is_a_configuration_error() -> None:
    with pytest.raises(ConfigurationError, match='identifier word'):
        NamingWords.builtin().merged(NamingWords(identifiers={'secret': ['pass']}))


def test_identifier_words_given_as_one_string_are_a_configuration_error() -> None:
    with pytest.raises(ConfigurationError, match='array'):
        NamingWords(identifiers={'password': 'pass'})


def test_words_given_as_one_string_are_a_configuration_error() -> None:
    with pytest.raises(ConfigurationError, match='array'):
        NamingWords(pairs='creds')

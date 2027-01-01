"""Tests of the naming-word data and its file format."""

import random
from pathlib import Path
from typing import Any
from typing import cast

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

    assert repr(words) == (
        'NamingWords(2 forms, 1 pair words, 0 connectors, 0 identifier words, '
        '0 record endings, 0 label words, 0 plain endings, 0 key words, 0 type words, 0 command forms, 0 first fields, '
        '0 digest words)'
    )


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
        ('[labels]\nlist = []\n', 'may hold only the array `words`'),
        ("[labels]\nwords = 'login'\n", 'must list its words in an array'),
        ("[labels]\nwords = ['']\n", 'non-empty word'),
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


# the endings of the names of public verification records


def test_the_builtin_words_hold_three_record_endings_of_fifteen_characters() -> None:
    assert dict(NamingWords.builtin().records) == {'site verification': 15, 'domain verification': 15, 'domain verify': 15}


def test_record_endings_are_compared_lowercased_with_single_spaces() -> None:
    words = NamingWords(records={'Site  Verification': 20, ' domain\tproof ': 24})

    assert dict(words.records) == {'site verification': 20, 'domain proof': 24}


def test_the_record_endings_cannot_be_changed_in_place() -> None:
    records = cast(Any, NamingWords(records={'site verification': 15}).records)

    with pytest.raises(TypeError):
        records['domain proof'] = 24


def test_a_set_without_record_endings_holds_none() -> None:
    assert dict(NamingWords().records) == {}
    assert dict(NamingWords(kinds={'password': ['password']}).records) == {}


def test_a_toml_file_adds_record_endings(tmp_path: Path) -> None:
    path = tmp_path / 'records.toml'
    path.write_text("[records]\n'domain proof' = 24\n'Site Check' = 30\n", encoding='utf-8')

    words = NamingWords.from_toml(path)
    merged = NamingWords.builtin().merged(words)

    assert dict(words.records) == {'domain proof': 24, 'site check': 30}
    assert dict(merged.records) == {
        'site verification': 15,
        'domain verification': 15,
        'domain verify': 15,
        'domain proof': 24,
        'site check': 30,
    }
    assert merged.kinds == NamingWords.builtin().kinds


def test_merging_keeps_the_record_endings_of_every_set() -> None:
    first = NamingWords(records={'site verification': 15})
    second = NamingWords(records={'domain proof': 24})

    assert dict(first.merged(second).records) == {'site verification': 15, 'domain proof': 24}


def test_the_same_ending_with_the_same_minimum_in_two_sets_is_no_conflict() -> None:
    builtin = NamingWords.builtin()
    merged = builtin.merged(NamingWords(records={'site verification': 15}))

    assert merged == builtin
    assert hash(merged) == hash(builtin)


def test_equality_and_hash_see_the_record_endings() -> None:
    plain = NamingWords(kinds={'password': ['password']})
    with_records = NamingWords(kinds={'password': ['password']}, records={'site verification': 15})
    other_minimum = NamingWords(kinds={'password': ['password']}, records={'site verification': 20})

    assert plain != with_records
    assert with_records != other_minimum
    assert with_records == NamingWords(kinds={'password': ['password']}, records={'Site Verification': 15})
    assert hash(with_records) == hash(NamingWords(kinds={'password': ['password']}, records={'site verification': 15}))
    assert hash(with_records) != hash(other_minimum)


def test_repr_counts_the_record_endings() -> None:
    assert repr(NamingWords(records={'site verification': 15, 'domain proof': 24})) == (
        'NamingWords(0 forms, 0 pair words, 0 connectors, 0 identifier words, '
        '2 record endings, 0 label words, 0 plain endings, 0 key words, 0 type words, 0 command forms, 0 first fields, '
        '0 digest words)'
    )


@pytest.mark.parametrize('minimum', [0, -1, True, False, 15.0, '15', None])
def test_a_record_minimum_that_is_no_whole_number_of_at_least_one_is_a_configuration_error(minimum: object) -> None:
    with pytest.raises(ConfigurationError, match='whole number of at least 1'):
        NamingWords(records={'site verification': cast(Any, minimum)})


@pytest.mark.parametrize('ending', ['', '   ', 3])
def test_an_empty_record_ending_is_a_configuration_error(ending: object) -> None:
    with pytest.raises(ConfigurationError, match=r'non-empty word'):
        NamingWords(records={cast(Any, ending): 15})


@pytest.mark.parametrize(
    ('content', 'message'),
    [
        ('records = 3\n', r'\[records\] .* must be a table'),
        ("[records]\n'site verification' = 0\n", 'whole number of at least 1'),
        ("[records]\n'site verification' = -1\n", 'whole number of at least 1'),
        ("[records]\n'site verification' = true\n", 'whole number of at least 1'),
        ("[records]\n'site verification' = 15.0\n", 'whole number of at least 1'),
        ("[records]\n'site verification' = '15'\n", 'whole number of at least 1'),
        ("[records]\n'' = 15\n", 'non-empty word'),
        ("[records]\n'site verification' = 15\n'Site  Verification' = 20\n", "'site verification' has two minimums"),
    ],
)
def test_a_malformed_records_table_is_a_configuration_error(tmp_path: Path, content: str, message: str) -> None:
    path = tmp_path / 'words.toml'
    path.write_text(content, encoding='utf-8')

    with pytest.raises(ConfigurationError, match=message):
        NamingWords.from_toml(path)


def test_two_keys_of_one_mapping_giving_one_ending_two_minimums_are_a_configuration_error() -> None:
    with pytest.raises(ConfigurationError, match="'site verification' has two minimums"):
        NamingWords(records={'site verification': 15, 'Site Verification': 20})


def test_two_keys_of_one_mapping_giving_one_ending_the_same_minimum_are_accepted() -> None:
    assert dict(NamingWords(records={'site verification': 15, 'Site Verification': 15}).records) == {'site verification': 15}


def test_one_ending_given_two_minimums_across_merged_sets_is_a_configuration_error() -> None:
    with pytest.raises(ConfigurationError, match="'site verification' has two minimums"):
        NamingWords(records={'site verification': 15}).merged(NamingWords(records={'site verification': 20}))


# the label words, which name the quoted value right after them as something other than a secret


def test_the_builtin_words_hold_twelve_label_words() -> None:
    assert NamingWords.builtin().labels == {
        'username',
        'user name',
        'login',
        'email',
        'e-mail',
        'role',
        'group',
        russian.LOGIN,
        russian.USER,
        russian.MAIL,
        russian.ROLE,
        russian.GROUP,
    }


def test_label_words_are_stored_lowercased_with_single_spaces() -> None:
    assert NamingWords(labels=['User  Name', 'LOGIN']).labels == {'user name', 'login'}


def test_a_toml_file_adds_label_words(tmp_path: Path) -> None:
    path = tmp_path / 'labels.toml'
    path.write_text("[labels]\nwords = ['account id']\n", encoding='utf-8')

    assert NamingWords.from_toml(path).labels == {'account id'}


@pytest.mark.parametrize('content', ["[pairs]\nwords = ['creds']\n", '[labels]\n', '[labels]\nwords = []\n'])
def test_a_file_without_label_words_holds_none(tmp_path: Path, content: str) -> None:
    path = tmp_path / 'words.toml'
    path.write_text(content, encoding='utf-8')

    assert NamingWords.from_toml(path).labels == frozenset()


def test_merging_keeps_the_label_words_of_every_set() -> None:
    merged = NamingWords(labels=['login']).merged(NamingWords(labels=['role']))

    assert merged.labels == {'login', 'role'}


def test_equality_and_hash_see_the_label_words() -> None:
    plain = NamingWords(kinds={'password': ['password']})
    with_labels = NamingWords(kinds={'password': ['password']}, labels=['user name'])

    assert plain != with_labels
    assert with_labels == NamingWords(kinds={'password': ['password']}, labels=['User  Name'])
    assert hash(with_labels) == hash(NamingWords(kinds={'password': ['password']}, labels=['USER NAME']))
    assert hash(plain) != hash(with_labels)


def test_repr_counts_the_label_words() -> None:
    assert repr(NamingWords(labels=['login'])) == (
        'NamingWords(0 forms, 0 pair words, 0 connectors, 0 identifier words, '
        '0 record endings, 1 label words, 0 plain endings, 0 key words, 0 type words, 0 command forms, 0 first fields, '
        '0 digest words)'
    )


PLAIN_ENDINGS = {
    'public key token',
    'public key',
    'next page token',
    'start page token',
    'next token',
    'previous token',
    'pagination token',
    'starting token',
    'continuation token',
}


def test_the_built_in_words_hold_exactly_the_nine_plain_endings() -> None:
    assert NamingWords.builtin().plain == PLAIN_ENDINGS


def test_plain_endings_are_stored_lowercased_with_single_spaces() -> None:
    assert NamingWords(plain=['Next  Page Token']).plain == {'next page token'}


def test_a_toml_file_adds_plain_endings(tmp_path: Path) -> None:
    path = tmp_path / 'plain.toml'
    path.write_text("[plain]\nwords = ['resume token']\n", encoding='utf-8')

    assert NamingWords.from_toml(path).plain == {'resume token'}


@pytest.mark.parametrize(
    'content',
    [
        "plain = 'next token'\n",
        "[plain]\nwords = 'next token'\n",
        "[plain]\nwords = ['next token']\nextra = []\n",
        "[plain]\nwords = ['']\n",
    ],
    ids=['no table', 'no array', 'other key', 'empty word'],
)
def test_a_malformed_plain_table_is_refused(tmp_path: Path, content: str) -> None:
    path = tmp_path / 'plain.toml'
    path.write_text(content, encoding='utf-8')

    with pytest.raises(ConfigurationError):
        NamingWords.from_toml(path)


@pytest.mark.parametrize('plain', ['next token', ['next token', 7]], ids=['string', 'entry no string'])
def test_plain_endings_that_are_no_list_of_words_are_refused(plain: object) -> None:
    with pytest.raises(ConfigurationError):
        NamingWords(plain=cast(Any, plain))


def test_merging_keeps_the_plain_endings_of_every_set() -> None:
    builtin = NamingWords.builtin()
    merged = builtin.merged(NamingWords(plain=['resume token']))

    assert merged.plain == PLAIN_ENDINGS | {'resume token'}
    assert builtin.merged(builtin) == builtin
    assert hash(builtin.merged(builtin)) == hash(builtin)


def test_a_file_of_a_caller_merged_with_the_built_in_words_keeps_the_nine(tmp_path: Path) -> None:
    path = tmp_path / 'words.toml'
    path.write_text("[kinds]\ntoken = ['jeton']\n", encoding='utf-8')

    assert NamingWords.builtin().merged(NamingWords.from_toml(path)).plain == PLAIN_ENDINGS


def test_equality_and_hash_see_the_plain_endings() -> None:
    plain = NamingWords(kinds={'token': ['token']})
    with_endings = NamingWords(kinds={'token': ['token']}, plain=['next token'])

    assert plain != with_endings
    assert with_endings == NamingWords(kinds={'token': ['token']}, plain=['Next  Token'])
    assert hash(with_endings) == hash(NamingWords(kinds={'token': ['token']}, plain=['NEXT TOKEN']))
    assert hash(plain) != hash(with_endings)


def test_repr_counts_the_plain_endings() -> None:
    assert repr(NamingWords(plain=['next token'])) == (
        'NamingWords(0 forms, 0 pair words, 0 connectors, 0 identifier words, '
        '0 record endings, 0 label words, 1 plain endings, 0 key words, 0 type words, 0 command forms, 0 first fields, '
        '0 digest words)'
    )

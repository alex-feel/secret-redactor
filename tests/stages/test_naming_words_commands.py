"""Tests of the command forms of the naming-word data: the forms that are also names of shell commands."""

from pathlib import Path

import pytest

from secret_redactor import ConfigurationError
from secret_redactor.stages import NamingWords


def test_the_built_in_words_hold_pwd_and_passwd_as_command_forms() -> None:
    assert NamingWords.builtin().commands == {'pwd', 'passwd'}


def test_a_command_form_is_stored_lowercased_and_trimmed() -> None:
    assert NamingWords(commands=[' PWD ']).commands == {'pwd'}


def test_no_command_form_when_omitted() -> None:
    assert NamingWords().commands == frozenset()


def test_a_toml_file_gives_its_command_forms(tmp_path: Path) -> None:
    path = tmp_path / 'words.toml'
    path.write_text("[kinds]\npassword = ['pwd', 'kennwort']\n[commands]\nwords = ['pwd']\n", encoding='utf-8')

    assert NamingWords.from_toml(path).commands == {'pwd'}


def test_a_commands_table_with_another_key_is_refused(tmp_path: Path) -> None:
    path = tmp_path / 'words.toml'
    path.write_text("[kinds]\npassword = ['pwd']\n[commands]\nforms = ['pwd']\n", encoding='utf-8')

    with pytest.raises(ConfigurationError):
        NamingWords.from_toml(path)


def test_merging_unites_the_command_forms() -> None:
    merged = NamingWords.builtin().merged(NamingWords(commands=['secret']))

    assert merged.commands == {'pwd', 'passwd', 'secret'}


def test_sets_that_differ_only_in_their_command_forms_are_unequal() -> None:
    first = NamingWords(kinds={'password': ['pwd']}, commands=['pwd'])
    second = NamingWords(kinds={'password': ['pwd']})

    assert first != second
    assert first == NamingWords(kinds={'password': ['pwd']}, commands=['PWD'])
    assert hash(first) == hash(NamingWords(kinds={'password': ['pwd']}, commands=['PWD']))
    assert hash(first) != hash(second)


def test_repr_counts_the_command_forms() -> None:
    words = NamingWords(kinds={'password': ['pwd', 'passwd']}, commands=['pwd', 'passwd'])

    assert repr(words) == (
        'NamingWords(2 forms, 0 pair words, 0 connectors, 0 identifier words, '
        '0 record endings, 0 label words, 0 plain endings, 0 key words, 0 type words, 2 command forms, '
        '0 first fields, 0 digest words)'
    )

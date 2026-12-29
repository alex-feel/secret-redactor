"""Tests of the `[fields]` table of the naming words: the field names of a setting written as two fields."""

from pathlib import Path

import pytest

from secret_redactor import ConfigurationError
from secret_redactor.stages import NamingWords
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._field_pairs import field_pairs
from secret_redactor.stages._text import TextView


def read(tmp_path: Path, content: str) -> NamingWords:
    path = tmp_path / 'words.toml'
    path.write_text(content, encoding='utf-8')
    return NamingWords.from_toml(path)


def test_a_file_s_fields_table_is_read_lowercased(tmp_path: Path) -> None:
    words = read(tmp_path, "[fields]\nVariable = ['Default', 'fallback-value']\n")

    assert dict(words.fields) == {'variable': frozenset({'default', 'fallback-value'})}


@pytest.mark.parametrize(
    'table',
    [
        "'my field' = ['value']",
        "'a:b' = ['value']",
        "'1field' = ['value']",
        "field = ['second value']",
        "field = ['']",
        "field = 'value'",
        'field = 3',
    ],
)
def test_a_field_that_is_no_field_name_or_second_fields_outside_an_array_are_refused(tmp_path: Path, table: str) -> None:
    with pytest.raises(ConfigurationError):
        read(tmp_path, f'[fields]\n{table}\n')


def test_the_refusal_of_a_field_that_opens_with_a_digit_names_the_opening_character(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match='opens with an ASCII letter or `_`'):
        read(tmp_path, "[fields]\n'1field' = ['value']\n")


def test_merged_unites_the_second_fields_of_one_first_field() -> None:
    words = NamingWords(fields={'key': ['value']}).merged(NamingWords(fields={'Key': ['val'], 'variable': ['default']}))

    assert dict(words.fields) == {'key': frozenset({'value', 'val'}), 'variable': frozenset({'default'})}


def test_the_built_in_set_holds_the_three_pairs_of_field_names() -> None:
    assert dict(NamingWords.builtin().fields) == {
        'key': frozenset({'value'}),
        'name': frozenset({'value'}),
        'parameterkey': frozenset({'parametervalue'}),
    }


def test_a_set_built_without_the_table_holds_none_and_reads_no_pair() -> None:
    text = 'Key=DbPassword,Value=prod'
    view = TextView(text)
    fields = NamingWords().fields

    assert dict(fields) == {}
    assert field_pairs(view, fields) == []
    found = [(text[slice(*item.name)], text[slice(*item.value)]) for item in assignments(view, fields)]
    assert ('DbPassword', 'prod') not in found


def test_the_table_counts_for_equality_and_the_hash() -> None:
    plain = NamingWords(fields={'key': ['value']})

    assert plain == NamingWords(fields={'KEY': ['Value']})
    assert hash(plain) == hash(NamingWords(fields={'KEY': ['Value']}))
    assert plain != NamingWords(fields={'key': ['val']})

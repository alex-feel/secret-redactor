"""Tests of the mark kind words, the setting that tells which kinds another tool's redaction mark may name."""

import re
import tomllib
from collections.abc import Collection
from importlib.resources import files
from typing import cast

import pytest

from secret_redactor.errors import ConfigurationError
from secret_redactor.stages import DEFAULT_MARK_KIND_WORDS
from secret_redactor.stages._mark_kind_words import mark_kind_words_setting


def test_the_default_words_ship_as_package_data() -> None:
    data = tomllib.loads((files('secret_redactor') / 'data' / 'mark_kind_words.toml').read_text(encoding='utf-8'))

    assert set(data) == {'words'}
    assert data['words'] == sorted(data['words'])
    assert frozenset(data['words']) == DEFAULT_MARK_KIND_WORDS


def test_the_default_holds_335_lowercase_ascii_words() -> None:
    assert len(DEFAULT_MARK_KIND_WORDS) == 335
    assert all(re.fullmatch('[a-z]+', word) for word in DEFAULT_MARK_KIND_WORDS)
    assert {'password', 'api', 'key', 'token', 'ner', 'email', 'redacted'} - DEFAULT_MARK_KIND_WORDS == {'redacted'}


def test_the_setting_folds_the_case_of_its_words() -> None:
    assert mark_kind_words_setting(['Token', 'S3']) == frozenset({'token', 's3'})
    assert mark_kind_words_setting(()) == frozenset()


@pytest.mark.parametrize('words', ['token', 5, None])
def test_a_single_string_or_a_value_that_cannot_be_iterated_is_refused(words: object) -> None:
    with pytest.raises(ConfigurationError, match='mark_kind_words'):
        mark_kind_words_setting(cast(Collection[str], words))


@pytest.mark.parametrize('words', [[''], ['api-key'], ['tok en'], ['api_key'], ['pässword'], [1]])
def test_a_word_that_is_no_run_of_ascii_letters_and_digits_is_refused(words: list[object]) -> None:
    with pytest.raises(ConfigurationError, match='mark_kind_words'):
        mark_kind_words_setting(cast(Collection[str], words))

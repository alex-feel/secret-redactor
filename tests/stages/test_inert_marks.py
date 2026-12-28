"""Tests of the marks other redaction tools leave, which the inert-value test takes for no secret when their kind is a
listed word, and of the inert values built from other words.
"""

import random

import pytest

from benchmark import synth
from secret_redactor.stages import DEFAULT_MARK_KIND_WORDS
from secret_redactor.stages._inert import DEFAULT_INERT_VALUES
from secret_redactor.stages._inert import _mark_pattern
from secret_redactor.stages._inert import inert_values
from tests.stages.pattern_lint import lint_violations

is_inert = DEFAULT_INERT_VALUES.is_inert


KIND_RNG = random.Random(20261226)


def random_letters(count: int, alphabet: str = 'abcdefghijklmnopqrstuvwxyz') -> str:
    return synth.random_string(KIND_RNG, alphabet, count)


@pytest.mark.parametrize(
    'value',
    [
        '[REDACTED:password]',
        '[REDACTED:generic-api-key]',
        '[REDACTED:cloud-access-token-id]',
        '[REDACTED:api_key]',
        '[REDACTED:api.key]',
        '[REDACTED:api:key]',
        '[REDACTED:Api-Token]',
        '[redacted:password]',
        '[REDACTED:ner:EMAIL]',
        '[REDACTED:EMAIL]',
        '<redacted:api-key>',
        '<REDACTED:PASSWORD>',
        '**REDACTED:password**',
        '***REDACTED:token***',
        '***REDACTED***',
        '**REDACTED**',
        '**REDACTED****',
        '[REDACTED:auth]',
    ],
)
def test_another_tools_mark_with_a_listed_kind_is_inert(value: str) -> None:
    assert is_inert(value)


@pytest.mark.parametrize(
    'value',
    [
        '[REDACTED:cloud-access-token-id-key]',
        '[REDACTED:api--key]',
        '[REDACTED:-token]',
        '[REDACTED:token-]',
        '[REDACTED:]',
        '[REDACTED:token1]',
        '[REDACTED:sha256:9f2c41ab]',
        '[REDACTED:api key]',
        '[REDACTED:password]x',
        'x[REDACTED:password]',
        '*REDACTED:password*',
        '*REDACTED**',
        '**REDACTED*',
        '*REDACTED*',
        '(REDACTED:password)',
        '[REDACTED:password>',
        '<REDACTED:password]',
        '**REDACTED:password*',
    ],
)
def test_values_near_another_tools_mark_are_not_inert(value: str) -> None:
    assert not is_inert(value)


def test_a_mark_whose_kind_is_random_letters_is_not_inert() -> None:
    assert not is_inert(f'[REDACTED:{random_letters(12)}]')
    assert not is_inert(f'[REDACTED:{random_letters(12, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")}]')
    assert not is_inert(f'[REDACTED:ner:{random_letters(12)}]')
    assert not is_inert(f'**REDACTED:{random_letters(12)}**')


def test_the_bare_word_redacted_is_inert_in_any_case_and_not_when_glued() -> None:
    assert is_inert('REDACTED')
    assert is_inert('redacted')
    assert is_inert('Redacted')
    assert not is_inert('REDACTEDKq7vT9pLm2')
    assert not is_inert('Kq7vT9pLm2REDACTED')


def test_the_mark_kinds_follow_the_words_the_inert_values_are_built_from() -> None:
    own = inert_values(frozenset({'mytool'}))
    empty = inert_values(frozenset())

    assert own.is_inert('[REDACTED:mytool]')
    assert own.is_inert('[REDACTED:MyTool-mytool]')
    assert not own.is_inert('[REDACTED:password]')
    assert not empty.is_inert('[REDACTED:password]')
    assert not empty.is_inert('**REDACTED:password**')
    assert empty.is_inert('**REDACTED**')
    assert empty.is_inert('***REDACTED***')
    assert empty.is_inert('REDACTED')
    assert empty.is_inert('$env:DB_PASSWORD')


def test_equal_word_sets_share_one_inert_value_object() -> None:
    assert inert_values(frozenset({'a', 'b'})) is inert_values(frozenset({'b', 'a'}))
    assert inert_values(DEFAULT_MARK_KIND_WORDS) is DEFAULT_INERT_VALUES


@pytest.mark.parametrize('words', [DEFAULT_MARK_KIND_WORDS, frozenset({'token'}), frozenset()])
def test_the_built_mark_pattern_passes_the_shape_lint(words: frozenset[str]) -> None:
    assert lint_violations(_mark_pattern(words)) == []

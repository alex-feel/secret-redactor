"""Tests of the default rule list and of the patterns every rule stage compiles."""

import random
import re
from types import ModuleType

import pytest

from benchmark import synth
from secret_redactor import PlaceholderFormat
from secret_redactor import Redactor
from secret_redactor.stages import NamingWords
from secret_redactor.stages import _anchors
from secret_redactor.stages import _candidates
from secret_redactor.stages import _closed_tokens
from secret_redactor.stages import _connection
from secret_redactor.stages import _harmless
from secret_redactor.stages import _inert
from secret_redactor.stages import _key_blocks
from secret_redactor.stages import _naming_values
from secret_redactor.stages import _positions
from secret_redactor.stages import _setting_names
from secret_redactor.stages import _text
from secret_redactor.stages import _urls
from secret_redactor.stages import auth_headers
from secret_redactor.stages import default_rules
from secret_redactor.stages import entropy
from secret_redactor.stages import key_values
from secret_redactor.stages import url_credentials
from tests.stages.pattern_lint import lint_violations

RULE_MODULES = (
    _anchors,
    _candidates,
    _closed_tokens,
    _connection,
    _harmless,
    _inert,
    _key_blocks,
    _naming_values,
    _positions,
    _setting_names,
    _text,
    _urls,
    auth_headers,
    entropy,
    key_values,
    url_credentials,
)
"""The modules of the rule stages and of the readers they share whose patterns run over the text.

The allowlist lints its own patterns, and the token-shape table has a lint of its own."""


RULE_NAMES = ('private-keys', 'token-shapes', 'url-credentials', 'auth-headers', 'key-values', 'keywords', 'entropy')


def test_default_rules_are_the_seven_rule_stages_in_order() -> None:
    names = [stage.name for stage in default_rules()]

    assert names == list(RULE_NAMES)


def test_default_rules_are_new_objects_on_every_call() -> None:
    first, second = default_rules(), default_rules()

    assert all(one is not other for one, other in zip(first, second, strict=True))


def test_default_rules_carry_the_placeholder_form_they_are_given() -> None:
    form = PlaceholderFormat('<<{kind}#{n}>>')
    rules = default_rules(placeholder=form)

    assert all(getattr(stage, 'placeholder', None) == form for stage in rules)
    redactor = Redactor(rules, placeholder=form)
    assert redactor.redact('export DB_PASSWORD=Xy7-pw-1234') == 'export DB_PASSWORD=<<password#1>>'
    assert redactor.redact('export DB_PASSWORD=<<password#1>>') == 'export DB_PASSWORD=<<password#1>>'


GERMAN = NamingWords(kinds={'password': ['kennwort']}, connectors=['lautet'], identifiers={'password': ['kennwort']})
"""A German naming word and identifier word, as a caller adding a language would give them."""
VALUE = synth.random_string(random.Random(20261210), synth.ALNUM, 16)
"""A value long enough for `KeyValues` and `Keywords` and too short for `Entropy` by itself."""
NAMING_WORD_STAGES = ('key-values', 'keywords', 'entropy')


def german_words() -> NamingWords:
    return NamingWords.builtin().merged(GERMAN)


@pytest.mark.parametrize(
    ('text', 'redacted'),
    [
        (f'das neue Kennwort lautet {VALUE}', 'das neue Kennwort lautet [redacted password 1]'),
        (f'DB_KENNWORT={VALUE}', 'DB_KENNWORT=[redacted password 1]'),
        (f'Server=db.example.com;Kennwort={VALUE}', 'Server=db.example.com;Kennwort=[redacted password 1]'),
    ],
)
def test_default_rules_given_naming_words_find_the_values_those_words_name(text: str, redacted: str) -> None:
    assert Redactor(default_rules(naming_words=german_words())).redact(text) == redacted


@pytest.mark.parametrize(
    ('text', 'redacted'),
    [
        (f'das neue Kennwort lautet {VALUE}', f'das neue Kennwort lautet {VALUE}'),
        (f'DB_KENNWORT={VALUE}', f'DB_KENNWORT={VALUE}'),
        (f'Server=db.example.com;Kennwort={VALUE}', 'Server=[redacted secret 1]'),
    ],
)
def test_default_rules_without_naming_words_read_only_the_built_in_words(text: str, redacted: str) -> None:
    assert Redactor(default_rules()).redact(text) == redacted


def test_default_rules_hand_the_very_naming_words_given_to_each_stage_that_reads_them() -> None:
    words = german_words()

    rules = default_rules(naming_words=words)

    assert [stage.name for stage in rules] == list(RULE_NAMES)
    readers = [stage for stage in rules if stage.name in NAMING_WORD_STAGES]
    assert [stage.name for stage in readers] == list(NAMING_WORD_STAGES)
    assert all(getattr(stage, 'naming_words', None) is words for stage in readers)


def test_default_rules_without_naming_words_give_each_stage_that_reads_them_the_built_in_words() -> None:
    readers = [stage for stage in default_rules() if stage.name in NAMING_WORD_STAGES]

    assert [stage.name for stage in readers] == list(NAMING_WORD_STAGES)
    assert all(getattr(stage, 'naming_words', None) == NamingWords.builtin() for stage in readers)


@pytest.mark.parametrize(
    ('text', 'redacted'),
    [
        (
            'Server=db.example.com;User Id=app;Password=Xy7&pw;rd;',
            'Server=db.example.com;User Id=app;Password=[redacted password 1];',
        ),
        ('Server=db.example.com;Password=changeme;', 'Server=db.example.com;Password=changeme;'),
        ('Password=Xy7&pw;rd;', 'Password=[redacted password 1];'),
        ('host=db.example.com password=Xy7&pw;rd;', 'host=db.example.com password=[redacted password 1];'),
        ('Password=changeme;', 'Password=changeme;'),
    ],
)
def test_the_default_rules_keep_the_semicolon_that_ends_a_connection_string(text: str, redacted: str) -> None:
    assert Redactor(default_rules()).redact(text) == redacted


@pytest.mark.parametrize('prefix', ['host=db.example.com password=', 'Password=', 'Server=db.example.com;Password='])
@pytest.mark.parametrize('length', [31, 32])
def test_the_semicolon_that_closes_a_connection_string_stays_whatever_the_password_length(prefix: str, length: int) -> None:
    value = synth.random_string(random.Random(7), synth.ALNUM, length)
    redactor = Redactor(default_rules())

    assert redactor.redact(f'{prefix}{value}; next') == f'{prefix}[redacted password 1]; next'
    assert redactor.redact(f'{prefix}{value};') == f'{prefix}[redacted password 1];'


@pytest.mark.parametrize('module', RULE_MODULES, ids=lambda module: module.__name__)
def test_every_rule_pattern_passes_the_shape_lint(module: ModuleType) -> None:
    patterns = [value for value in vars(module).values() if isinstance(value, re.Pattern)]

    for pattern in patterns:
        assert lint_violations(pattern.pattern) == [], pattern.pattern


def test_the_rule_module_patterns_are_seen_by_the_lint() -> None:
    assert lint_violations('(?:a+)+') != []
    assert _naming_values._PAIR_USER.pattern in {
        value.pattern for value in vars(_naming_values).values() if isinstance(value, re.Pattern)
    }
    assert _setting_names._COMPONENT in vars(_setting_names).values()


def test_the_naming_word_matchers_pass_the_shape_lint() -> None:
    search = _naming_values.NamingValues(NamingWords.builtin(), max_gap=40, min_length=8)

    for matcher in (search._naming, search._pairs, search._connectors):
        assert matcher is not None
        assert lint_violations(matcher.pattern) == []

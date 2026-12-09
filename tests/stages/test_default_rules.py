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
from secret_redactor.stages import _naming_values
from secret_redactor.stages import _setting_names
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
    _naming_values,
    _setting_names,
    auth_headers,
    entropy,
    key_values,
    url_credentials,
)
"""The modules of the rule stages and their helpers whose patterns run over the text."""


def test_default_rules_are_the_seven_rule_stages_in_order() -> None:
    names = [stage.name for stage in default_rules()]

    assert names == ['private-keys', 'token-shapes', 'url-credentials', 'auth-headers', 'key-values', 'keywords', 'entropy']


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


def test_a_sentence_mark_after_a_value_one_character_short_of_the_entropy_length_is_masked_with_it() -> None:
    value = synth.random_string(random.Random(7), synth.ALNUM, 31)
    redactor = Redactor(default_rules())
    masked = 'host=db.example.com password=[redacted password 1]'

    assert redactor.redact(f'host=db.example.com password={value}; next') == f'{masked} next'
    assert redactor.redact(f'host=db.example.com password={value}x; next') == f'{masked}; next'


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

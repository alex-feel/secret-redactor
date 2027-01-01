"""Tests of the default rule list and of the patterns every rule stage compiles."""

import pkgutil
import random
import re
from types import ModuleType

import pytest

from benchmark import synth
from secret_redactor import PlaceholderFormat
from secret_redactor import Redactor
from secret_redactor import stages
from secret_redactor._types import KIND_GRAMMAR
from secret_redactor.stages import NamingWords
from secret_redactor.stages import _allowlist_exclusions
from secret_redactor.stages import _allowlist_regions
from secret_redactor.stages import _anchors
from secret_redactor.stages import _assignments
from secret_redactor.stages import _candidates
from secret_redactor.stages import _client_ports
from secret_redactor.stages import _closed_tokens
from secret_redactor.stages import _code_values
from secret_redactor.stages import _command_lines
from secret_redactor.stages import _command_words
from secret_redactor.stages import _components
from secret_redactor.stages import _connection
from secret_redactor.stages import _counts
from secret_redactor.stages import _credential_values
from secret_redactor.stages import _default_rules
from secret_redactor.stages import _digest_names
from secret_redactor.stages import _endpoint_suffixes
from secret_redactor.stages import _entropy_shapes
from secret_redactor.stages import _escaped_quotes
from secret_redactor.stages import _field_name_letters
from secret_redactor.stages import _field_pairs
from secret_redactor.stages import _field_runs
from secret_redactor.stages import _fillers
from secret_redactor.stages import _harmless
from secret_redactor.stages import _host_names
from secret_redactor.stages import _html_comments
from secret_redactor.stages import _inert
from secret_redactor.stages import _inert_tokens
from secret_redactor.stages import _key_blocks
from secret_redactor.stages import _key_values_left
from secret_redactor.stages import _link_phrases
from secret_redactor.stages import _list_items
from secret_redactor.stages import _list_option_passwords
from secret_redactor.stages import _mark_kind_words
from secret_redactor.stages import _marks
from secret_redactor.stages import _name_values
from secret_redactor.stages import _naming_values
from secret_redactor.stages import _naming_words
from secret_redactor.stages import _next_field
from secret_redactor.stages import _open_brackets
from secret_redactor.stages import _option_passwords
from secret_redactor.stages import _own_names
from secret_redactor.stages import _password_option_clients
from secret_redactor.stages import _password_shape
from secret_redactor.stages import _paths
from secret_redactor.stages import _plain_values
from secret_redactor.stages import _positions
from secret_redactor.stages import _prompts
from secret_redactor.stages import _records
from secret_redactor.stages import _resource_names
from secret_redactor.stages import _scopes
from secret_redactor.stages import _setting_names
from secret_redactor.stages import _technical_values
from secret_redactor.stages import _text
from secret_redactor.stages import _token_shapes_data
from secret_redactor.stages import _token_splits
from secret_redactor.stages import _typography
from secret_redactor.stages import _url_bounds
from secret_redactor.stages import _url_examples
from secret_redactor.stages import _urls
from secret_redactor.stages import _value_shapes
from secret_redactor.stages import _written_forms
from secret_redactor.stages import allowlist
from secret_redactor.stages import auth_headers
from secret_redactor.stages import default_rules
from secret_redactor.stages import entropy
from secret_redactor.stages import key_values
from secret_redactor.stages import keywords
from secret_redactor.stages import lone_passwords
from secret_redactor.stages import newmean
from secret_redactor.stages import password_shapes
from secret_redactor.stages import private_keys
from secret_redactor.stages import token_shapes
from secret_redactor.stages import url_credentials
from secret_redactor.stages._written_forms import builtin_written_forms
from tests.stages.pattern_lint import lint_violations

STAGE_MODULES = (
    _allowlist_exclusions,
    _allowlist_regions,
    _anchors,
    _assignments,
    _candidates,
    _client_ports,
    _closed_tokens,
    _code_values,
    _command_lines,
    _command_words,
    _components,
    _connection,
    _counts,
    _credential_values,
    _default_rules,
    _digest_names,
    _endpoint_suffixes,
    _entropy_shapes,
    _escaped_quotes,
    _field_name_letters,
    _field_pairs,
    _field_runs,
    _fillers,
    _harmless,
    _host_names,
    _html_comments,
    _inert,
    _inert_tokens,
    _key_blocks,
    _key_values_left,
    _link_phrases,
    _list_items,
    _list_option_passwords,
    _mark_kind_words,
    _marks,
    _name_values,
    _naming_values,
    _naming_words,
    _next_field,
    _open_brackets,
    _option_passwords,
    _own_names,
    _password_option_clients,
    _password_shape,
    _plain_values,
    _paths,
    _positions,
    _prompts,
    _records,
    _resource_names,
    _scopes,
    _setting_names,
    _technical_values,
    _text,
    _token_shapes_data,
    _token_splits,
    _typography,
    _url_bounds,
    _url_examples,
    _urls,
    _value_shapes,
    _written_forms,
    allowlist,
    auth_headers,
    entropy,
    key_values,
    keywords,
    lone_passwords,
    newmean,
    password_shapes,
    private_keys,
    token_shapes,
    url_credentials,
)
"""Every module of `secret_redactor.stages` that the core install imports, whose patterns the shape lint reads.

A test walks the package, so a new module fails until it is listed here or in `EXTRA_MODULES`."""

EXTRA_MODULES = ('_token_classification', 'onnx', 'transformers')
"""The modules that only the `onnx` and `transformers` extras can import; they compile no pattern."""


RULE_NAMES = (
    'private-keys',
    'token-shapes',
    'url-credentials',
    'auth-headers',
    'key-values',
    'keywords',
    'entropy',
    'lone-passwords',
)


def test_default_rules_are_the_eight_rule_stages_in_order() -> None:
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
NAMING_WORD_STAGES = ('key-values', 'keywords', 'entropy', 'lone-passwords')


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


def linted_patterns(module: ModuleType) -> set[str]:
    """Return the patterns the shape lint reads in a module: those of its module-level compiled patterns."""
    return {value.pattern for value in vars(module).values() if isinstance(value, re.Pattern)}


@pytest.mark.parametrize('module', STAGE_MODULES, ids=lambda module: module.__name__)
def test_every_rule_pattern_passes_the_shape_lint(module: ModuleType) -> None:
    """Every module-level pattern passes, except the kind grammar, which checks a kind word and never reads the text."""
    for pattern in linted_patterns(module) - {KIND_GRAMMAR}:
        assert lint_violations(pattern) == [], pattern


def test_every_module_of_the_stages_package_is_linted_or_needs_an_extra() -> None:
    names = {info.name for info in pkgutil.iter_modules(stages.__path__)}
    linted = {module.__name__.rpartition('.')[2] for module in STAGE_MODULES}

    assert {'_paths', 'entropy', 'onnx'} <= names
    assert linted.isdisjoint(EXTRA_MODULES)
    assert names == linted | set(EXTRA_MODULES)


def test_the_rule_module_patterns_are_seen_by_the_lint() -> None:
    assert lint_violations('(?:a+)+') != []
    assert _paths._OUTSIDE_POSIX_PATH.pattern in linted_patterns(_paths)
    assert _naming_values._PAIR_USER.pattern in linted_patterns(_naming_values)
    assert _naming_values._START_TAG.pattern in linted_patterns(_naming_values)
    technical = {_technical_values._HTTP_STATUS.pattern, _technical_values._SQL_COLUMN.pattern}
    assert technical <= linted_patterns(_technical_values)
    assert _setting_names._COMPONENT.pattern in linted_patterns(_setting_names)
    assert {_counts._PAIR.pattern, _counts._PERCENTAGE.pattern} <= linted_patterns(_counts)
    command = {_command_lines._COMMAND.pattern, _command_lines._OPTION.pattern, _command_lines._NUMBER.pattern}
    assert command <= linted_patterns(_command_lines)
    assert _value_shapes._METHOD.pattern in linted_patterns(_value_shapes)


def test_the_naming_word_matchers_pass_the_shape_lint() -> None:
    search = _naming_values.NamingValues(NamingWords.builtin(), max_gap=40, min_length=8, forms=builtin_written_forms())

    for matcher in (search._naming, search._pairs, search._connectors, search._labels):
        assert matcher is not None
        assert lint_violations(matcher.pattern) == []
    types = _key_values_left.LeftKeyValues(NamingWords.builtin().types)._types
    assert types is not None
    assert lint_violations(types.pattern) == []

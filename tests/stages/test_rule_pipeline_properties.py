"""Property tests of redaction pipelines made of the built-in rule stages, over generated chat texts."""

import functools
import itertools
from collections.abc import Callable
from collections.abc import Sequence

import pytest
from hypothesis import example
from hypothesis import given
from hypothesis import settings
from hypothesis import strategies as st

from secret_redactor import DEFAULT_PLACEHOLDER
from secret_redactor import PlaceholderFormat
from secret_redactor import Redactor
from secret_redactor import Stage
from secret_redactor.stages import AuthHeaders
from secret_redactor.stages import Entropy
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import LonePasswords
from secret_redactor.stages import PasswordShapes
from secret_redactor.stages import PrivateKeys
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages import default_rules
from tests.helpers import check_redaction
from tests.stages.chat_texts import assert_no_span_holds_a_spaced_name_without_its_equals_sign
from tests.stages.chat_texts import assert_nothing_reported_beside_a_placeholder
from tests.stages.chat_texts import chat_texts
from tests.stages.chat_texts import make_alnum_value
from tests.stages.chat_texts import make_connection_string
from tests.stages.chat_texts import make_naming_phrase_after_a_semicolon
from tests.stages.chat_texts import make_shaped_value
from tests.stages.chat_texts import make_substituted_text
from tests.stages.chat_texts import make_value_after_a_name_through_a_secret
from tests.stages.chat_texts import make_value_before_a_spaced_name
from tests.stages.chat_texts import make_value_ending_at_a_spaced_name
from tests.stages.chat_texts import spaced_name_starts
from tests.stages.plain_names import plain_name_line

STAGES: dict[str, Callable[..., Stage]] = {
    'private keys': PrivateKeys,
    'token shapes': TokenShapes,
    'url credentials': UrlCredentials,
    'headers': AuthHeaders,
    'key values': KeyValues,
    'keywords': Keywords,
    'entropy': Entropy,
    'lone passwords': LonePasswords,
    'password shapes': PasswordShapes,
}
"""Every built-in rule stage; `PasswordShapes` is the one `default_rules()` leaves out."""


def alone(make: Callable[[], Stage]) -> Callable[[], Sequence[Stage]]:
    return lambda: [make()]


def after_private_keys(make: Callable[[], Stage]) -> Callable[[], Sequence[Stage]]:
    return lambda: [PrivateKeys(), make()]


def before_password_shapes(make: Callable[[], Stage]) -> Callable[[], Sequence[Stage]]:
    return lambda: [make(), PasswordShapes()]


def default_rules_and_password_shapes() -> list[Stage]:
    return [*default_rules(), PasswordShapes()]


PASSWORD_SHAPES_PIPELINES: dict[str, Callable[[], Sequence[Stage]]] = {
    'password shapes alone': alone(PasswordShapes),
    **{
        f'{name} and password shapes': before_password_shapes(make)
        for name, make in STAGES.items()
        if make not in {PrivateKeys, PasswordShapes}
    },
    'default rules and password shapes': default_rules_and_password_shapes,
}
"""The opt-in `PasswordShapes` alone, after every other rule stage but `PrivateKeys`, and after the default rules."""
PIPELINES: dict[str, Callable[[], Sequence[Stage]]] = {
    'default rules': default_rules,
    **{f'{name} alone': alone(make) for name, make in STAGES.items() if make is not PasswordShapes},
    'token shapes and keywords': lambda: [TokenShapes(), Keywords()],
    'token shapes and key values': lambda: [TokenShapes(), KeyValues()],
    'token shapes and headers': lambda: [TokenShapes(), AuthHeaders()],
    'token shapes and url credentials': lambda: [TokenShapes(), UrlCredentials()],
    'token shapes and entropy': lambda: [TokenShapes(), Entropy()],
    'private keys and password shapes': after_private_keys(PasswordShapes),
    **PASSWORD_SHAPES_PIPELINES,
}
KEY_BLOCK_PIPELINES: dict[str, Callable[[], Sequence[Stage]]] = {
    'default rules': default_rules,
    'private keys alone': alone(PrivateKeys),
    **{f'private keys and {name}': after_private_keys(make) for name, make in STAGES.items() if make is not PrivateKeys},
    **PASSWORD_SHAPES_PIPELINES,
}
"""The pipelines a second pass is checked for over texts that hold private key blocks: every pairing of `PrivateKeys`,
and every pipeline with `PasswordShapes`."""


def pair_redactors(form: PlaceholderFormat) -> dict[str, Redactor]:
    """Build the redactors of the parameter-name properties with a placeholder form.

    They are the default rules, alone and with `PasswordShapes`, `PasswordShapes` alone, and every
    pairing of two rule stages.

    Returns:
        The redactors by pipeline name.
    """
    return {
        'default rules': Redactor(default_rules(placeholder=form), placeholder=form),
        'default rules and password shapes': Redactor(
            [*default_rules(placeholder=form), PasswordShapes(placeholder=form)], placeholder=form
        ),
        'password shapes alone': Redactor([PasswordShapes(placeholder=form)], placeholder=form),
        **{
            f'{first} and {second}': Redactor([make_first(placeholder=form), make_second(placeholder=form)], placeholder=form)
            for (first, make_first), (second, make_second) in itertools.combinations(STAGES.items(), 2)
        },
    }


WORD_LIKE_PLACEHOLDER = PlaceholderFormat('Redacted{kind}No{n}x')
"""A placeholder form that reads like a capitalized word, and like two words for a kind word that holds a space."""
REDACTORS = {name: Redactor(make()) for name, make in PIPELINES.items()}
KEY_BLOCK_REDACTORS = {name: Redactor(make()) for name, make in KEY_BLOCK_PIPELINES.items()}
PAIR_REDACTORS = pair_redactors(DEFAULT_PLACEHOLDER)
"""The default rules, alone and with `PasswordShapes`, `PasswordShapes` alone, and every pairing of two rule stages."""
WORD_LIKE_PAIR_REDACTORS = pair_redactors(WORD_LIKE_PLACEHOLDER)
SUBSTITUTION_REDACTORS = {**PAIR_REDACTORS, **{name: REDACTORS[name] for name in REDACTORS if name.endswith(' alone')}}
"""The default rules, alone and with `PasswordShapes`, every rule stage alone and every pairing of two rule stages."""


def every_rule_redactor(form: PlaceholderFormat) -> dict[str, Redactor]:
    """Build the default rules, alone and with `PasswordShapes`, every rule stage alone and every pairing of two.

    Returns:
        The redactors by pipeline name, with the placeholder form given.
    """
    alone_with_form = {f'{name} alone': Redactor([make(placeholder=form)], placeholder=form) for name, make in STAGES.items()}
    return {**pair_redactors(form), **alone_with_form}


EVERY_RULE_REDACTORS = {form: every_rule_redactor(form) for form in (DEFAULT_PLACEHOLDER, WORD_LIKE_PLACEHOLDER)}
DIRECTED_MAKERS: tuple[Callable[[int], str], ...] = (
    make_value_before_a_spaced_name,
    make_value_after_a_name_through_a_secret,
    functools.partial(make_value_after_a_name_through_a_secret, make_value=make_shaped_value),
    make_substituted_text,
    make_value_ending_at_a_spaced_name,
    functools.partial(make_value_ending_at_a_spaced_name, make_value=make_shaped_value),
    lambda seed: make_connection_string(seed)[0],
    make_naming_phrase_after_a_semicolon,
)
"""The makers of the directed second-pass properties and of the connection strings."""
DIRECTED_TEXTS = st.one_of(chat_texts(key_blocks=True), *(st.integers(0, 2**32).map(make) for make in DIRECTED_MAKERS))


KEY_KINDS = {'AccountKey': 'secret', 'SharedAccessKey': 'api key'}
"""The kind each key parameter name gives; every other connection-string secret is a password."""


PROSE = st.lists(
    st.sampled_from(['the', 'staging', 'database', 'connection', 'string', 'is', 'password', 'token', 'key', 'use', 'it']),
    max_size=8,
).map(' '.join)
"""A line of prose that may hold naming words, to stand on the lines around a connection string."""


_PASSWORD_PLACEHOLDER = '[redacted ' + 'password 1]'
_SEMICOLON_VALUE = 'Rt5%kLm' + 'Np2;'
_CONNECTION = (
    'the Driver={ODBC Driver 18 for SQL Server};Server=db.example.com;Database=orders;Uid=app;Pwd=' + 'Q7!m8D7' + '[WidA;'
)
_TOUCHED_VALUE = 'Rt5%k' + ';LmNp2'
_GLUED_VALUE = '+' + 'Wz8&uVb' + 'Hq4Ys7'
COPIED_SEMICOLON_TEXTS = (
    _CONNECTION
    + _PASSWORD_PLACEHOLDER
    + ' Password='
    + 'Q7s3M*BZ9AmG$HImK9Tr'
    + '@j~Q8mrT8bN4O'
    + '] '
    + _CONNECTION
    + ', the',
    'Pwd='
    + _SEMICOLON_VALUE
    + _PASSWORD_PLACEHOLDER
    + ' Host='
    + 'a8F3kQ9zX2'
    + 'mV7pL4wR1t'
    + 'Y6nB0cH5jD'
    + ' Pwd="'
    + _SEMICOLON_VALUE
    + '"',
    'Pwd='
    + _TOUCHED_VALUE
    + _PASSWORD_PLACEHOLDER
    + ' Host='
    + _GLUED_VALUE
    + " Pwd='"
    + _TOUCHED_VALUE
    + "' see postgres://app:"
    + _TOUCHED_VALUE
    + _GLUED_VALUE
    + ' end',
)
"""Texts whose first run replaces, with a copy of a value, the `;` a token skipped beside a placeholder rested on."""


@pytest.mark.parametrize('pipeline', sorted(REDACTORS))
@settings(max_examples=150, deadline=None)
@given(text=chat_texts())
@example(text=COPIED_SEMICOLON_TEXTS[0])
@example(text=COPIED_SEMICOLON_TEXTS[1])
@example(text=COPIED_SEMICOLON_TEXTS[2])
def test_rule_pipelines_keep_the_invariants_and_a_second_pass_changes_nothing(pipeline: str, text: str) -> None:
    redactor = REDACTORS[pipeline]

    redaction = redactor.redact_with_findings(text)

    check_redaction(text, redaction)
    assert redactor.redact(redaction.text) == redaction.text


@pytest.mark.parametrize('pipeline', sorted(KEY_BLOCK_REDACTORS))
@settings(max_examples=100, deadline=None)
@given(text=chat_texts(key_blocks=True))
def test_a_second_pass_changes_nothing_over_texts_with_private_key_blocks(pipeline: str, text: str) -> None:
    redactor = KEY_BLOCK_REDACTORS[pipeline]

    redaction = redactor.redact_with_findings(text)

    check_redaction(text, redaction)
    assert redactor.redact(redaction.text) == redaction.text


@pytest.mark.parametrize('pipeline', sorted(PAIR_REDACTORS))
@settings(max_examples=100, deadline=None)
@given(seed=st.integers(0, 2**32))
def test_a_second_pass_changes_nothing_when_a_secret_stands_in_a_parameter_name_after_a_semicolon(
    pipeline: str, seed: int
) -> None:
    text = make_value_before_a_spaced_name(seed)
    redactor = PAIR_REDACTORS[pipeline]

    redaction = redactor.redact_with_findings(text)

    check_redaction(text, redaction)
    assert redactor.redact(redaction.text) == redaction.text


@pytest.mark.parametrize(
    ('form', 'redactors'),
    [(DEFAULT_PLACEHOLDER, PAIR_REDACTORS), (WORD_LIKE_PLACEHOLDER, WORD_LIKE_PAIR_REDACTORS)],
    ids=['default form', 'word-like form'],
)
@pytest.mark.parametrize('pipeline', sorted(PAIR_REDACTORS))
@settings(max_examples=100, deadline=None)
@given(seed=st.integers(0, 2**32))
@example(seed=5)
def test_a_second_pass_changes_nothing_when_a_parameter_name_runs_through_a_secret_to_a_later_word(
    form: PlaceholderFormat, redactors: dict[str, Redactor], pipeline: str, seed: int
) -> None:
    text = make_value_after_a_name_through_a_secret(seed)
    redactor = redactors[pipeline]

    redaction = redactor.redact_with_findings(text)

    check_redaction(text, redaction, placeholder=form)
    assert redactor.redact(redaction.text) == redaction.text


@pytest.mark.parametrize(
    ('form', 'redactors'),
    [(DEFAULT_PLACEHOLDER, PAIR_REDACTORS), (WORD_LIKE_PLACEHOLDER, WORD_LIKE_PAIR_REDACTORS)],
    ids=['default form', 'word-like form'],
)
@pytest.mark.parametrize('pipeline', sorted(name for name in PAIR_REDACTORS if 'password shapes' in name))
@settings(max_examples=100, deadline=None)
@given(seed=st.integers(0, 2**32))
def test_a_second_pass_changes_nothing_when_a_parameter_name_runs_through_a_secret_to_a_value_with_the_password_shape(
    form: PlaceholderFormat, redactors: dict[str, Redactor], pipeline: str, seed: int
) -> None:
    text = make_value_after_a_name_through_a_secret(seed, make_value=make_shaped_value)
    redactor = redactors[pipeline]

    redaction = redactor.redact_with_findings(text)

    check_redaction(text, redaction, placeholder=form)
    assert redactor.redact(redaction.text) == redaction.text


@pytest.mark.parametrize('pipeline', sorted(SUBSTITUTION_REDACTORS))
@settings(max_examples=100, deadline=None)
@given(seed=st.integers(0, 2**32))
@example(seed=951879)
@example(seed=412020232)
@example(seed=17693)
def test_a_second_pass_changes_nothing_when_a_word_of_a_chat_text_gives_way_to_a_secret(pipeline: str, seed: int) -> None:
    text = make_substituted_text(seed)
    redactor = SUBSTITUTION_REDACTORS[pipeline]

    redaction = redactor.redact_with_findings(text)

    check_redaction(text, redaction)
    assert redactor.redact(redaction.text) == redaction.text


@pytest.mark.parametrize('stage', sorted(STAGES))
@settings(max_examples=100, deadline=None)
@given(text=chat_texts(key_blocks=True))
def test_no_rule_stage_reports_anything_beside_a_placeholder(stage: str, text: str) -> None:
    assert_nothing_reported_beside_a_placeholder(STAGES[stage](), text)


@settings(max_examples=300, deadline=None)
@given(before=PROSE, seed=st.integers(0, 2**32), after=PROSE, wrap=st.sampled_from(['{}', '`{}`', '"{}"', '{};']))
def test_the_default_rules_mask_the_secret_of_a_connection_string_and_keep_every_other_part(
    before: str, seed: int, after: str, wrap: str
) -> None:
    connection, template, secret = make_connection_string(seed)
    # A `;` closes the string, after its secret or after another parameter, unless the template ends
    # in the `;` that closes it already.
    if wrap == '{};' and connection.endswith(';'):
        wrap = '{}'
    text = f'{before}\n{wrap.format(connection)}\n{after}'
    redactor = REDACTORS['default rules']

    redaction = redactor.redact_with_findings(text)

    check_redaction(text, redaction)
    assert [text[finding.start : finding.end] for finding in redaction.findings] == [secret]
    placeholder = f'[redacted {KEY_KINDS.get(template.partition("={secret}")[0].rpartition(";")[2], "password")} 1]'
    assert redaction.text == f'{before}\n{wrap.format(template.format(secret=placeholder))}\n{after}'
    assert redactor.redact(redaction.text) == redaction.text


@pytest.mark.parametrize('form', [DEFAULT_PLACEHOLDER, WORD_LIKE_PLACEHOLDER], ids=['default form', 'word-like form'])
@pytest.mark.parametrize('pipeline', sorted(EVERY_RULE_REDACTORS[DEFAULT_PLACEHOLDER]))
@settings(max_examples=100, deadline=None)
@given(seed=st.integers(0, 2**32), shaped=st.booleans())
def test_a_second_pass_changes_nothing_when_a_value_ends_where_a_parameter_name_of_several_words_starts(
    form: PlaceholderFormat, pipeline: str, seed: int, shaped: bool
) -> None:
    text = make_value_ending_at_a_spaced_name(seed, make_value=make_shaped_value if shaped else make_alnum_value)
    redactor = EVERY_RULE_REDACTORS[form][pipeline]

    redaction = redactor.redact_with_findings(text)

    check_redaction(text, redaction, placeholder=form)
    assert redactor.redact(redaction.text) == redaction.text


@pytest.mark.parametrize('form', [DEFAULT_PLACEHOLDER, WORD_LIKE_PLACEHOLDER], ids=['default form', 'word-like form'])
@pytest.mark.parametrize('pipeline', sorted(EVERY_RULE_REDACTORS[DEFAULT_PLACEHOLDER]))
@settings(max_examples=100, deadline=None)
@given(seed=st.integers(0, 2**32), shaped=st.booleans())
def test_a_second_pass_changes_nothing_when_a_naming_phrase_of_several_words_follows_a_semicolon(
    form: PlaceholderFormat, pipeline: str, seed: int, shaped: bool
) -> None:
    text = make_naming_phrase_after_a_semicolon(seed, make_value=make_shaped_value if shaped else make_alnum_value)
    redactor = EVERY_RULE_REDACTORS[form][pipeline]

    redaction = redactor.redact_with_findings(text)

    check_redaction(text, redaction, placeholder=form)
    assert redactor.redact(redaction.text) == redaction.text


def test_every_text_of_the_maker_holds_the_semicolon_of_a_parameter_name_of_several_words() -> None:
    for seed in range(500):
        assert spaced_name_starts(make_value_ending_at_a_spaced_name(seed)), seed
        assert spaced_name_starts(make_value_ending_at_a_spaced_name(seed, make_value=make_shaped_value)), seed


@pytest.mark.parametrize('stage', sorted(STAGES))
@settings(max_examples=200, deadline=None)
@given(text=DIRECTED_TEXTS)
def test_no_rule_stage_reports_the_semicolon_of_a_parameter_name_of_several_words_without_its_equals_sign(
    stage: str, text: str
) -> None:
    assert_no_span_holds_a_spaced_name_without_its_equals_sign(STAGES[stage](), text)


PLAIN_NAME_REDACTORS = {
    'default rules': Redactor(default_rules()),
    'entropy': Redactor([Entropy()]),
    'default rules and password shapes': Redactor(default_rules_and_password_shapes()),
}


@pytest.mark.parametrize('pipeline', sorted(PLAIN_NAME_REDACTORS))
@settings(max_examples=200, deadline=None)
@given(seed=st.integers(0, 2**32))
def test_a_second_pass_changes_nothing_on_a_value_under_a_plain_name(pipeline: str, seed: int) -> None:
    text = plain_name_line(seed)
    redactor = PLAIN_NAME_REDACTORS[pipeline]

    redaction = redactor.redact_with_findings(text)

    check_redaction(text, redaction)
    assert redactor.redact(redaction.text) == redaction.text, text

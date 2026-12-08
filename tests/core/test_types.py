"""Tests of the value types that stages return and the redactor reports."""

import dataclasses
import re

import pytest

from secret_redactor._types import KIND_GRAMMAR
from secret_redactor._types import Finding
from secret_redactor._types import Kind
from secret_redactor._types import Redaction
from secret_redactor._types import Span


@pytest.mark.parametrize(
    ('member', 'word'),
    [
        (Kind.PASSWORD, 'password'),
        (Kind.TOKEN, 'token'),
        (Kind.API_KEY, 'api key'),
        (Kind.PRIVATE_KEY, 'private key'),
        (Kind.SECRET, 'secret'),
    ],
)
def test_kind_members_compare_equal_to_their_words(member: str, word: str) -> None:
    assert member == word
    assert hash(member) == hash(word)


def test_kind_has_exactly_the_five_built_in_kinds() -> None:
    assert [kind.value for kind in Kind] == ['password', 'token', 'api key', 'private key', 'secret']


def test_kind_renders_as_its_word() -> None:
    assert str(Kind.API_KEY) == 'api key'
    assert f'{Kind.PRIVATE_KEY}' == 'private key'


@pytest.mark.parametrize('kind', list(Kind))
def test_every_built_in_kind_matches_the_kind_grammar(kind: Kind) -> None:
    assert re.fullmatch(KIND_GRAMMAR, kind)


@pytest.mark.parametrize('word', ['foo', 'database password', 'a b c'])
def test_kind_grammar_accepts_lowercase_words_separated_by_single_spaces(word: str) -> None:
    assert re.fullmatch(KIND_GRAMMAR, word)


@pytest.mark.parametrize(
    'word',
    ['', 'Token', 'key2', 'api  key', ' token', 'token ', 'api_key', 'api-key', 'пароль', 'tab\tkey', 'token\n'],
)
def test_kind_grammar_rejects_anything_else(word: str) -> None:
    assert re.fullmatch(KIND_GRAMMAR, word) is None


def test_span_holds_offsets_and_kind() -> None:
    span = Span(3, 9, Kind.TOKEN)

    assert (span.start, span.end, span.kind) == (3, 9, 'token')


def test_finding_holds_offsets_kind_stages_and_placeholder() -> None:
    finding = Finding(0, 4, 'password', ('keywords', 'newmean'), '[redacted password 1]')

    assert finding.start == 0
    assert finding.end == 4
    assert finding.kind == 'password'
    assert finding.stages == ('keywords', 'newmean')
    assert finding.placeholder == '[redacted password 1]'


def test_redaction_holds_text_and_findings() -> None:
    finding = Finding(4, 25, 'token', (), '[redacted token 1]')
    redaction = Redaction('see [redacted token 1]', (finding,))

    assert redaction.text == 'see [redacted token 1]'
    assert redaction.findings == (finding,)


@pytest.mark.parametrize(
    ('value', 'field'),
    [
        (Span(0, 1, 'token'), 'start'),
        (Finding(0, 1, 'token', (), '[redacted token 1]'), 'kind'),
        (Redaction('text', ()), 'text'),
    ],
)
def test_value_types_are_immutable(value: object, field: str) -> None:
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(value, field, 0)


@pytest.mark.parametrize('value', [Span(0, 1, 'token'), Finding(0, 1, 'token', (), '[redacted token 1]'), Redaction('', ())])
def test_value_types_take_no_new_attributes(value: object) -> None:
    attribute = 'secret_value'

    with pytest.raises((AttributeError, TypeError)):
        setattr(value, attribute, 'x')


def test_value_types_compare_and_hash_by_value() -> None:
    assert Span(1, 2, 'token') == Span(1, 2, 'token')
    assert hash(Span(1, 2, 'token')) == hash(Span(1, 2, 'token'))
    assert Span(1, 2, 'token') != Span(1, 3, 'token')
    assert Finding(1, 2, 'token', ('a',), 'p') == Finding(1, 2, 'token', ('a',), 'p')


def test_a_finding_and_a_redaction_carry_no_secret_value() -> None:
    text = 'pass s3cr3t-Value!'
    finding = Finding(5, 18, 'password', ('keywords',), '[redacted password 1]')
    redaction = Redaction('pass [redacted password 1]', (finding,))

    assert text[finding.start : finding.end] == 's3cr3t-Value!'
    assert 's3cr3t-Value!' not in repr(finding)
    assert 's3cr3t-Value!' not in repr(redaction)
    assert 's3cr3t-Value!' not in str(redaction)

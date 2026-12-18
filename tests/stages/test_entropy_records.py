"""Tests of how the entropy rule reads a public verification record written in one piece with its name."""

import random
from collections.abc import Callable
from collections.abc import Iterable
from collections.abc import Mapping

import pytest
from hypothesis import given
from hypothesis import settings

from benchmark import synth
from secret_redactor.stages import Entropy
from secret_redactor.stages import NamingWords
from tests.stages.chat_texts import chat_texts

NAME = 'example-site-verification'
SEEDS = range(400)


def grouped(words: Mapping[str, str]) -> dict[str, list[str]]:
    kinds: dict[str, list[str]] = {}
    for word, kind in words.items():
        kinds.setdefault(kind, []).append(word)
    return kinds


def without_records(words: NamingWords) -> NamingWords:
    """Return the same words without record endings, which make no name a record name."""
    return NamingWords(
        kinds=grouped(words.kinds),
        pairs=words.pairs,
        connectors=words.connectors,
        identifiers=grouped(words.identifiers),
    )


ENTROPY = Entropy()
PLAIN = Entropy(naming_words=without_records(NamingWords.builtin()))
"""The entropy rule with words that hold no record endings, which reads every assignment as any other."""


def found(stage: Entropy, text: str) -> list[str]:
    return [text[span.start : span.end] for span in stage.detect(text)]


def drawn(seed: int, length: int, alphabet: str = synth.ALNUM) -> str:
    return synth.random_string(random.Random(seed), alphabet, length)


def first_value(length: int, holds: Callable[[str], bool], seeds: Iterable[int] = SEEDS) -> str:
    """Return the first seeded value of letters and digits for which a premise holds.

    Returns:
        The value.

    Raises:
        AssertionError: When no seed gives such a value.
    """
    for seed in seeds:
        value = drawn(seed, length)
        if holds(value):
            return value
    raise AssertionError('no seeded value holds the premise')


def whole_piece(template: str, length: int = 28) -> tuple[str, str]:
    """Find a value for which the plain reading reports the record of a template with its name.

    Returns:
        The text and the value.
    """
    value = first_value(length, lambda value: bool(found(PLAIN, template.format(n=NAME, v=value))))
    return template.format(n=NAME, v=value), value


def neighbor(value: str, separator: str, session: str) -> str:
    return f'owner-site-verification={value}{separator}session={session}'


def scoring(length: int) -> str:
    return first_value(length, lambda value: found(PLAIN, f'see {value} there') == [value], range(1000, 1400))


@pytest.mark.parametrize(
    'template',
    [
        '{n}={v}',
        '"{n}={v}"',
        '--{n}={v}',
        '(set {n}={v}).',
        'Value: {n}={v}',
        '- Value: {n}={v}',
        '{{"content": "{n}={v}"}}',
        'x={n}={v}',
    ],
)
def test_a_record_written_in_one_piece_is_not_reported(template: str) -> None:
    text, value = whole_piece(template)

    assert any(value in finding for finding in found(PLAIN, text))
    assert found(ENTROPY, text) == []


@pytest.mark.parametrize('name', [NAME, 'exampleSiteVerification', 'ACME_DOMAIN_VERIFICATION'])
def test_a_record_the_plain_reading_reports_whole_with_its_name_is_not_reported(name: str) -> None:
    value = first_value(28, lambda value: found(PLAIN, f'{name}={value}') == [f'{name}={value}'])

    assert found(ENTROPY, f'{name}={value}') == []


def test_a_record_with_a_host_name_written_in_one_piece_is_not_reported() -> None:
    value = first_value(20, lambda value: bool(found(PLAIN, f'acme-domain-verify=app.example.com,{value}')))
    text = f'acme-domain-verify=app.example.com,{value}'

    assert found(ENTROPY, text) == []


@pytest.mark.parametrize(
    'template',
    [
        '{n}: {v}',
        '{n} = {v}',
        '{n} := {v}',
        '{{"{n}": "{v}"}}',
        "'{n}': {v}",
        '{n}="{v}"',
        '{n}=`{v}`',
    ],
)
def test_a_record_written_apart_from_its_name_keeps_the_finding_of_any_assignment(template: str) -> None:
    value = first_value(43, lambda value: found(PLAIN, template.format(n=NAME, v=value)) == [value])
    text = template.format(n=NAME, v=value)

    assert found(ENTROPY, text) == [value]


def test_what_else_the_token_of_a_record_holds_is_scored_as_if_the_record_were_not_there() -> None:
    session = scoring(40)
    value = first_value(30, lambda value: found(PLAIN, neighbor(value, ';', session)) == [f'{value};session={session}'])
    text = neighbor(value, ';', session)

    assert found(ENTROPY, text) == [f';session={session}']


def test_a_neighbor_in_its_own_json_field_is_reported_as_before() -> None:
    session = scoring(40)
    value = drawn(5, 30)
    text = f'{{"{NAME}": "{value}", "session": "{session}"}}'

    assert session in found(PLAIN, text)
    assert found(ENTROPY, text) == found(PLAIN, text)


@pytest.mark.parametrize(
    'template',
    [
        '<!-- {n}={v} -->',
        'password: {n}={v}',
        'DB_PASS: {n}={v}',
    ],
)
def test_an_assignment_inside_a_comment_or_a_secret_named_value_keeps_its_finding(template: str) -> None:
    value = first_value(28, lambda value: bool(found(PLAIN, template.format(n=NAME, v=value))))
    text = template.format(n=NAME, v=value)

    assert found(ENTROPY, text) == found(PLAIN, text)


def test_a_value_beside_a_record_value_after_a_comma_keeps_its_finding() -> None:
    session = scoring(40)
    value = first_value(30, lambda value: found(PLAIN, neighbor(value, ',', session)) == [f'{value},session={session}'])
    text = neighbor(value, ',', session)

    assert found(ENTROPY, text) == [f'{value},session={session}']


@pytest.mark.parametrize('name', ['example-site-verification-id', 'token-site-verification'])
def test_a_name_that_is_no_record_name_keeps_its_finding(name: str) -> None:
    value = scoring(40)
    text = f'{name}={value}'

    assert found(PLAIN, text)
    assert found(ENTROPY, text) == found(PLAIN, text)


def test_a_secret_named_record_name_keeps_its_value_alone_reported() -> None:
    value = scoring(40)

    assert found(ENTROPY, f'token-site-verification={value}') == [value]


@settings(max_examples=200, deadline=None)
@given(chat_texts())
def test_a_text_without_a_record_gives_the_findings_of_the_plain_reading(text: str) -> None:
    assert ENTROPY.detect(text) == PLAIN.detect(text)

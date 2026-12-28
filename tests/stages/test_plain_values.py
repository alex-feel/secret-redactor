"""Tests of the values assigned to names that end in a plain ending, read the same way by `Entropy` and the `Allowlist`."""

import random

import pytest

from benchmark import synth
from secret_redactor import Span
from secret_redactor.stages import NamingWords
from secret_redactor.stages._plain_values import PAGE_CURSOR
from secret_redactor.stages._plain_values import PUBLIC_KEY_TOKEN
from secret_redactor.stages._plain_values import blanked_plain_values
from secret_redactor.stages._plain_values import commands_only
from secret_redactor.stages._plain_values import marked_plain_values
from secret_redactor.stages._plain_values import plain_assignments
from secret_redactor.stages._text import TextView
from tests.stages.allowlist_marks import token

WORDS = NamingWords.builtin()
RNG = random.Random(20261225)


def cursor(length: int = 24, alphabet: str = synth.ALNUM) -> str:
    return synth.random_string(RNG, alphabet, length)


def lower(length: int) -> str:
    return synth.random_string(RNG, 'abcdefghijklmnopqrstuvwxyz', length)


HEX = synth.make_hex(RNG, 16)
CURSOR = cursor()
LONG = cursor(38)
KEY_ID = token('aws-access-token', 3)
PROVIDER = token('github-pat', 3)


def values(text: str, words: NamingWords = WORDS) -> list[tuple[str, str]]:
    found = sorted((value, kind) for _, value, kind in plain_assignments(TextView(text), words))
    return [(text[start:end], kind) for (start, end), kind in found]


def marked_values(text: str) -> list[str]:
    return [text[start:end] for (start, end), _ in marked_plain_values(TextView(text), WORDS)]


@pytest.mark.parametrize(
    'form',
    [
        '{name}={value}',
        '{name} = {value}',
        '{name}: {value}',
        '{name} := {value}',
        '"{name}": "{value}"',
        "'{name}': {value}",
        '--{name}={value}',
    ],
)
def test_every_assignment_form_gives_a_public_key_token_and_a_cursor(form: str) -> None:
    assert values(form.format(name='PublicKeyToken', value=HEX)) == [(HEX, PUBLIC_KEY_TOKEN)]
    assert values(form.format(name='nextPageToken', value=CURSOR)) == [(CURSOR, PAGE_CURSOR)]


@pytest.mark.parametrize('after', [']]', '],[Lib.Core.Invoice, Lib', ', Culture=neutral', "'", ']].Invoke()', '-x', '.dll'])
@pytest.mark.parametrize('value', [HEX, HEX.upper(), 'null'], ids=['hex', 'upper hex', 'null'])
def test_a_public_key_token_ends_before_what_follows_it(value: str, after: str) -> None:
    assert values(f'Lib, Version=1.0.0.0, PublicKeyToken={value}{after}') == [(value, PUBLIC_KEY_TOKEN)]


@pytest.mark.parametrize('value', [HEX[:15], HEX + 'a', 'NULL', 'Null', 'nullable', HEX + '_x', 'Qw7xZp2LmN4vB8kR'], ids=str)
def test_a_value_that_is_no_public_key_token_gives_none(value: str) -> None:
    assert values(f'PublicKeyToken={value}') == []


@pytest.mark.parametrize('text', ['continuationToken={value}.', '(continuationToken={value})', 'continuationToken={value};'])
def test_a_cursor_loses_the_mark_a_sentence_puts_after_it(text: str) -> None:
    assert values(text.format(value=CURSOR)) == [(CURSOR, PAGE_CURSOR)]


@pytest.mark.parametrize(
    'text',
    [
        f'nextToken={cursor(10)}.{cursor(10)}.{cursor(10)}',
        f'ContinuationToken: 1!48!{cursor(40)}--',
        f'nextToken={cursor(10)}&{cursor(10)}',
        f'nextPageToken: "{cursor(10)} {cursor(10)}"',
        'nextToken=.',
    ],
    ids=['dot', 'mark', 'ampersand', 'blank', 'empty'],
)
def test_a_cursor_with_another_character_inside_or_none_gives_none(text: str) -> None:
    assert values(text) == []


@pytest.mark.parametrize('value', ['changeme', 'xxxx-xxxx'])
def test_a_word_of_one_run_is_a_cursor_too(value: str) -> None:
    assert values(f'nextToken={value}') == [(value, PAGE_CURSOR)]


def test_an_assignment_inside_an_html_comment_gives_none() -> None:
    assert values(f'<!-- nextPageToken={CURSOR} -->') == []
    assert values(f'see nextPageToken={CURSOR} here') == [(CURSOR, PAGE_CURSOR)]


def test_an_assignment_inside_a_secret_value_gives_none() -> None:
    value = cursor(20)

    assert values(f'password: nextToken={value}') == []
    assert values(f'auth: nextToken={value}') == []
    assert values(f'Value: nextToken={value}') == [(value, PAGE_CURSOR)]


@pytest.mark.parametrize(
    'text',
    [
        f'Authorization: Bearer nextPageToken = {LONG}',
        f'Authorization: Basic next_token = {LONG}',
        f'curl -u admin:NextToken := {LONG}',
        f'key=continuationToken: {CURSOR}',
        f'token nextToken={CURSOR}',
        f'the token is nextToken={CURSOR}',
    ],
)
def test_a_name_in_a_credential_position_or_after_a_naming_word_gives_none(text: str) -> None:
    assert values(text) == []


@pytest.mark.parametrize(
    'text',
    [
        f'{{"token": {{"nextPageToken": "{CURSOR}"}}}}',
        f'pass the token, nextToken={CURSOR}, back',
        f'api key rotated\nnextPageToken: {CURSOR}',
    ],
)
def test_a_naming_word_that_reads_no_value_holding_the_name_leaves_the_cursor(text: str) -> None:
    assert values(text) == [(CURSOR, PAGE_CURSOR)]


@pytest.mark.parametrize(
    'text',
    [f'{KEY_ID}.NextToken := {LONG}', f'{KEY_ID};NextToken := {LONG}', f'{PROVIDER}.nextPageToken = {LONG}'],
    ids=['key id dot', 'key id semicolon', 'provider dot'],
)
def test_a_shape_glued_before_the_name_gives_none(text: str) -> None:
    assert values(text) == []


@pytest.mark.parametrize(
    'text',
    [f'{KEY_ID}NextToken := {LONG}', f'Qw7x{cursor(6)}.continuationToken = {LONG}', f'response.nextPageToken = {LONG}'],
    ids=['key id glued', 'mixed head', 'plain word'],
)
def test_a_head_no_shape_takes_leaves_the_cursor(text: str) -> None:
    assert values(text) == [(LONG, PAGE_CURSOR)]


def test_a_route_whose_path_holds_a_digit_gives_none_and_one_without_gives_the_cursor() -> None:
    assert values(f'GET /v1/items?nextToken={CURSOR}') == []
    assert values(f'GET /api/items?nextToken={CURSOR}') == [(CURSOR, PAGE_CURSOR)]


def test_nested_plain_names_give_both_values() -> None:
    text = f'nextToken=continuationToken={CURSOR}'

    assert values(text) == [(f'continuationToken={CURSOR}', PAGE_CURSOR), (CURSOR, PAGE_CURSOR)]


def test_a_middle_name_is_bounded_by_the_reading_from_the_name_before() -> None:
    first, middle, last = cursor(32), lower(12), lower(12)
    text = f'see page.startPageToken={first};startPageToken={middle};next_page_token={last})'

    assert values(text) == [(first, PAGE_CURSOR), (last, PAGE_CURSOR)]


def test_a_last_name_is_bounded_by_the_reading_of_its_whole_token() -> None:
    text = (
        f'/a/b?startPageToken:=Qw7xZp2LmN4vB8kR{cursor(8)};/v1/items?PublicKeyToken:={lower(14)};previous_token={lower(14)}.'
    )

    assert values(text) == []


def test_a_longer_ending_of_a_caller_reads_its_value_as_a_cursor() -> None:
    words = WORDS.merged(NamingWords(plain=['assembly public key token']))

    assert values(f'AssemblyPublicKeyToken={CURSOR}', words) == [(CURSOR, PAGE_CURSOR)]


def test_naming_words_without_plain_endings_give_no_values() -> None:
    assert values(f'nextToken={CURSOR}', NamingWords(kinds={'token': ['token']})) == []


def test_every_value_form_is_marked_and_a_value_that_shares_its_component_with_its_name_is_not() -> None:
    assert marked_values(f'nextToken={CURSOR}') == [CURSOR]
    assert marked_values(f'/api/items?limit=20&next_token={CURSOR}') == [CURSOR]
    assert marked_values(f'client.list(limit=20, nextToken={CURSOR})') == [CURSOR]
    assert marked_values(f'tool --from-literal=nextToken={CURSOR}') == [CURSOR]
    assert marked_values(f'"nextPageToken": "{CURSOR}"') == [CURSOR]
    assert marked_values(f'GET /api/items?nextToken={CURSOR}') == [CURSOR]
    assert marked_values(f'GET items?nextToken={CURSOR}') == []
    assert marked_values(f'client.list(nextToken={CURSOR})') == []
    assert marked_values(f'nextToken=continuationToken={CURSOR}') == [f'continuationToken={CURSOR}']


def test_the_first_query_value_and_the_glued_call_argument_are_plain_values() -> None:
    assert values(f'GET /api/items?nextToken={CURSOR}') == [(CURSOR, PAGE_CURSOR)]
    assert values(f'client.list(nextToken={CURSOR})') == [(CURSOR, PAGE_CURSOR)]


def test_commands_only_keeps_the_whole_command_that_holds_the_region() -> None:
    lines = ['run --a 1 \\', f'  nextToken={CURSOR}', 'echo one', 'echo two']
    text = '\n'.join(lines)
    start = text.index(CURSOR)

    kept = ''.join(commands_only(TextView(text), [(start, start + len(CURSOR))]))

    assert kept == '\n'.join([lines[0], lines[1], ' ' * len(lines[2]), ' ' * len(lines[3])])


def test_commands_only_keeps_the_lines_a_command_continues_onto() -> None:
    lines = [f'nextToken={CURSOR} \\', '  --flag 1', 'echo one']
    text = '\n'.join(lines)
    start = text.index(CURSOR)

    kept = ''.join(commands_only(TextView(text), [(start, start + len(CURSOR))]))

    assert kept == '\n'.join([lines[0], lines[1], ' ' * len(lines[2])])


def test_commands_only_keeps_every_command_that_holds_a_part_of_the_region() -> None:
    text = f'a nextToken={CURSOR}\nb\nc nextToken={CURSOR}'
    first = text.index(CURSOR)
    last = text.rindex(CURSOR)

    kept = ''.join(commands_only(TextView(text), [(first, first + 3), (last, last + 3)]))

    assert kept == f'a nextToken={CURSOR}\n \nc nextToken={CURSOR}'


def test_a_value_whose_name_a_finding_takes_from_outside_is_not_blanked() -> None:
    text = f'sid=abc;nextToken = {LONG}'
    view = TextView(text)
    value = (text.index(LONG), len(text))

    assert blanked_plain_values(view, WORDS, [Span(4, text.index(' '), 'secret')]) == []
    assert blanked_plain_values(view, WORDS, [Span(value[0], value[1], 'secret')]) == [value]
    assert blanked_plain_values(view, WORDS, []) == [value]

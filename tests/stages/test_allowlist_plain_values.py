"""Tests of what the allowlist marks of a public key token and a page cursor under a name that ends in a plain ending."""

import pytest

from secret_redactor.stages import Allowlist
from secret_redactor.stages import TokenShape
from tests.stages.allowlist_marks import marked
from tests.stages.allowlist_marks import token
from tests.stages.plain_names import WITHOUT_PLAIN_ENDINGS
from tests.stages.plain_names import base64_cursor
from tests.stages.plain_names import cursor
from tests.stages.plain_names import hex_digits

PAGE_CURSOR = 'page cursor'
PUBLIC_KEY_TOKEN = 'public key token'
WITHOUT_ENDINGS = Allowlist(naming_words=WITHOUT_PLAIN_ENDINGS)
"""An allowlist whose naming words hold no plain ending, so it marks no value under a name that ends in one."""

HEX = hex_digits(21)
CURSOR = cursor(22)


def kinds_of(text: str, value: str, stage: Allowlist | None = None) -> list[str]:
    """Return the kinds of the marks that cover exactly the value, wherever it stands in the text."""
    return [kind for marked_text, kind in (marked(text) if stage is None else marked(text, stage)) if marked_text == value]


@pytest.mark.parametrize(
    'form',
    ['{name}={value}', '{name} = {value}', '{name}: {value}', '{name} := {value}', '"{name}": "{value}"', "'{name}': {value}"],
)
@pytest.mark.parametrize(
    ('name', 'value', 'kind'), [('PublicKeyToken', HEX, PUBLIC_KEY_TOKEN), ('next_page_token', CURSOR, PAGE_CURSOR)]
)
def test_a_plain_value_is_marked_whole_with_its_kind_and_its_name_is_not(form: str, name: str, value: str, kind: str) -> None:
    text = form.format(name=name, value=value)

    assert kinds_of(text, value) == [kind]
    assert all(name not in marked_text for marked_text, _ in marked(text))


@pytest.mark.parametrize('after', [']].Invoke()', ', Culture=neutral', "'"])
def test_what_follows_a_public_key_token_is_not_marked_as_the_token(after: str) -> None:
    text = f'Lib, PublicKeyToken={HEX}{after}'

    assert kinds_of(text, HEX) == [PUBLIC_KEY_TOKEN]
    assert all(after not in marked_text for marked_text, kind in marked(text) if kind == PUBLIC_KEY_TOKEN)


def test_a_cursor_mark_leaves_out_the_sentence_mark_after_it() -> None:
    assert kinds_of(f'Send it back as continuationToken={CURSOR}.', CURSOR) == [PAGE_CURSOR]


@pytest.mark.parametrize('value', [hex_digits(23, 40), cursor(24, 32)], ids=['hex', 'cursor'])
def test_a_long_cursor_entropy_reported_before_is_marked(value: str) -> None:
    text = f'nextToken={value}'

    assert kinds_of(text, value, WITHOUT_ENDINGS) == []
    assert kinds_of(text, value) == [PAGE_CURSOR]


def test_a_cursor_beside_a_secret_in_one_value_is_not_marked() -> None:
    text = f'nextToken={cursor(25, 30)}&client_secret={cursor(26, 40)}'

    assert not any(kind == PAGE_CURSOR for _, kind in marked(text))


def test_a_cursor_parameter_of_a_connection_string_is_marked() -> None:
    value = cursor(27, 38)

    assert kinds_of(f'Server=db.example.com;NextToken={value}', value) == [PAGE_CURSOR]


def test_a_filler_under_a_plain_name_takes_the_kind_of_the_plain_value() -> None:
    assert kinds_of('nextToken=' + 'x' * 20, 'x' * 20) == [PAGE_CURSOR]
    assert kinds_of('PublicKeyToken=' + '0' * 16, '0' * 16) == [PUBLIC_KEY_TOKEN]


def test_a_uuid_under_a_cursor_name_is_marked_as_a_cursor_alone() -> None:
    digits = hex_digits(28, 32)
    uuid = '-'.join([digits[:8], digits[8:12], digits[12:16], digits[16:20], digits[20:]])

    assert kinds_of(f'nextPageToken: {uuid}', uuid) == [PAGE_CURSOR]


@pytest.mark.parametrize(
    'text',
    [
        f'next-token={CURSOR}',
        f'continuation-token: {CURSOR}',
        f'next.token={CURSOR}',
        f'Authorization: Bearer nextPageToken = {cursor(29, 38)}',
        f'key=continuationToken: {CURSOR}',
        f'the token is nextToken={CURSOR}',
        f'the next page token is {cursor(30, 40)}',
        f'nextToken={base64_cursor(31)}',
    ],
    ids=['hyphen', 'hyphen colon', 'dot', 'credential position', 'after key', 'after token', 'prose', 'base64 control'],
)
def test_a_cursor_a_rule_reads_or_that_no_name_holds_is_not_marked_as_a_cursor(text: str) -> None:
    expected = [PAGE_CURSOR] if text.startswith('nextToken=') else []

    assert [kind for _, kind in marked(text) if kind == PAGE_CURSOR] == expected


def test_the_label_of_a_marker_comment_that_named_a_token_is_marked() -> None:
    marker_id = hex_digits(32, 32)
    text = f'<!-- next-token:{marker_id} -->'

    assert all(marker_id not in marked_text for marked_text, _ in marked(text))
    assert any('next-token:' in marked_text for marked_text, _ in marked(text))
    assert not any('next-token:' in marked_text for marked_text, _ in marked(text, WITHOUT_ENDINGS))


def test_a_value_a_given_token_shape_matches_is_not_marked() -> None:
    shape = TokenShape(id='made-up-cursor', pattern=r'cur_[A-Za-z0-9]{20}', kind='token')
    value = 'cur_' + cursor(33, 20)

    assert kinds_of(f'nextToken={value}', value) == [PAGE_CURSOR]
    assert kinds_of(f'nextToken={value}', value, Allowlist(token_shapes=[shape])) == []


@pytest.mark.parametrize(
    'link',
    [
        f'https://storage.example.com/?list-type=2&continuation-token={CURSOR}',
        f'https://api.example.com/v1/items?nextToken={CURSOR}',
    ],
)
def test_a_cursor_in_a_url_query_stays_unmarked(link: str) -> None:
    assert CURSOR not in ''.join(marked_text for marked_text, _ in marked(link))
    assert any(kind == 'url part' for _, kind in marked(link))


def test_a_record_inside_a_cursor_value_keeps_its_own_kind() -> None:
    record = f'example-site-verification={cursor(34, 20)}'
    text = f'nextToken={record}'

    assert ('page cursor' in [kind for _, kind in marked(text)]) and (
        'verification record' in [kind for _, kind in marked(text)]
    )


def test_an_option_value_and_a_route_query_value_are_marked_and_a_glued_call_argument_is_not() -> None:
    assert kinds_of(f'tool --from-literal=nextToken={CURSOR}', CURSOR) == [PAGE_CURSOR]
    assert kinds_of(f'tool --from-literal=PublicKeyToken={HEX}', HEX) == [PUBLIC_KEY_TOKEN]
    assert kinds_of(f'helm upgrade api ./chart --set=continuationToken={CURSOR}', CURSOR) == [PAGE_CURSOR]
    assert kinds_of(f'/api/items?limit=20&next_token={CURSOR}', CURSOR) == [PAGE_CURSOR]
    assert kinds_of(f'client.list(limit=20, nextToken={CURSOR})', CURSOR) == [PAGE_CURSOR]
    assert kinds_of(f'GET /api/items?nextToken={CURSOR}', CURSOR) == [PAGE_CURSOR]
    assert kinds_of(f'POST /api/items?continuationToken={cursor(35, 20)} HTTP/1.1', cursor(35, 20)) == [PAGE_CURSOR]
    assert kinds_of(f'GET items?nextToken={CURSOR}', CURSOR) == []
    assert kinds_of(f'client.list(nextToken={CURSOR})', CURSOR) == []


def test_a_cursor_after_a_route_whose_path_holds_a_digit_is_not_marked() -> None:
    assert kinds_of(f'GET /v1/items?nextToken={CURSOR}', CURSOR) == []


def test_a_provider_token_under_a_cursor_name_is_not_marked() -> None:
    value = token('github-pat', 36)

    assert kinds_of(f'nextToken={value}', value) == []

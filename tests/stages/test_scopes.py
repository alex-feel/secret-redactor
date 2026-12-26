"""Tests of the permission-scope clause of the shared value-shape test."""

import pytest

from secret_redactor.stages._inert import DEFAULT_INERT_VALUES
from secret_redactor.stages._scopes import is_scope
from secret_redactor.stages._value_shapes import has_value_shape
from secret_redactor.stages._written_forms import builtin_written_forms

ACCESS_WORDS = ('read', 'write', 'manage', 'create', 'delete', 'update', 'view', 'edit', 'history')
FRAGMENTS = ('pass', 'pwd', 'secret', 'token', 'key', 'auth', 'cred', 'login')

SCOPES = (
    'read:org',
    'chat:write',
    'read:org,',
    'read:org:user',
    'org:read:all',
    'admin:read',
    'read:repo_hook',
    'read:audit_log',
    'delete:packages',
    'manage:org',
    'create:org',
    'update:org',
    'view:org',
    'edit:org',
    'history:org',
    'read:write',
)
"""Values that are scopes, so the clause makes them fail the value-shape test."""

NOT_SCOPES = (
    'read:org:user:team',
    'Read:org',
    'read:Org',
    'READ:ORG',
    'read:org2',
    'read2:org',
    'read:org-x',
    'read:org.x',
    'read:org.',
    'read:org,,',
    'read:org,write:org',
    ':read:org',
    'read:org:',
    'read:_org',
    'read:org_',
    'read:o',
    'repo:status',
    'admin:org',
    'user:email',
    'readonly:org',
    'reads:org',
    'read:read',
    'read:org:read',
    'read:passwords',
    'read:pwd_list',
    'read:secrets',
    'read:tokens',
    'read:public_key',
    'write:auth_rules',
    'read:creds',
    'read:login_page',
    'write:keyboard',
    'read:monkey',
    'update:author',
    'read:bypass',
)
"""Values that are no scopes and keep passing the value-shape test."""


def has_shape(value: str) -> bool:
    return has_value_shape(value, 0, len(value), min_length=1, forms=builtin_written_forms(), inert=DEFAULT_INERT_VALUES)


@pytest.mark.parametrize('value', SCOPES)
def test_a_scope_is_a_scope_alone_and_inside_a_longer_text(value: str) -> None:
    assert is_scope(value, 0, len(value))
    text = f'x {value} y'
    assert is_scope(text, 2, 2 + len(value))


@pytest.mark.parametrize('value', SCOPES)
def test_a_scope_fails_the_value_shape_test(value: str) -> None:
    assert not has_shape(value)


@pytest.mark.parametrize('value', NOT_SCOPES)
def test_a_value_outside_the_bounds_is_no_scope(value: str) -> None:
    assert not is_scope(value, 0, len(value))


@pytest.mark.parametrize('value', NOT_SCOPES)
def test_a_value_outside_the_bounds_keeps_passing_the_value_shape_test(value: str) -> None:
    assert has_shape(value)


@pytest.mark.parametrize('value', ['read', 'read::org'])
def test_a_word_and_a_code_call_are_no_scopes_and_fail_the_test_by_their_own_clauses(value: str) -> None:
    assert not is_scope(value, 0, len(value))
    assert not has_shape(value)


def test_only_the_given_range_is_read() -> None:
    text = 'x read:org y'
    assert is_scope(text, 2, 10)
    assert not is_scope(text, 0, len(text))
    assert not is_scope(text, 1, 10)
    assert not is_scope(text, 2, 11)


def test_a_value_with_a_blank_is_no_scope() -> None:
    value = 'read:org write:org'
    assert not is_scope(value, 0, len(value))


@pytest.mark.parametrize('word', ACCESS_WORDS)
def test_each_access_word_makes_a_scope(word: str) -> None:
    value = f'{word}:org'
    assert is_scope(value, 0, len(value))


@pytest.mark.parametrize(('value', 'expected'), [('read:write', True), ('readonly:org', False), ('reads:org', False)])
def test_an_access_word_counts_only_as_a_whole_part(value: str, expected: bool) -> None:
    assert is_scope(value, 0, len(value)) is expected


@pytest.mark.parametrize(
    ('value', 'expected'), [('read', False), ('read:org', True), ('read:org:user', True), ('read:org:user:team', False)]
)
def test_a_scope_has_two_or_three_parts(value: str, expected: bool) -> None:
    assert is_scope(value, 0, len(value)) is expected


@pytest.mark.parametrize(('value', 'expected'), [('read:org,', True), ('read:org,,', False), ('read:org,write:org', False)])
def test_one_comma_may_end_a_scope(value: str, expected: bool) -> None:
    assert is_scope(value, 0, len(value)) is expected


@pytest.mark.parametrize(
    'value',
    [
        'Read:org',
        'rEad:org',
        'reaD:org',
        'read:Org',
        'read:oRg',
        'read:orG',
        'READ:ORG',
        'read2:org',
        'read:org2',
        'read:org-x',
        'read-x:org',
        'read:org.x',
        ':read:org',
        'read:org:',
        'read::org',
        'read:_org',
        'read:org_',
        '_read:org',
        'read_:org',
        'read:o',
    ],
)
def test_a_part_holds_lowercase_letters_and_inner_underscores_and_two_characters_at_least(value: str) -> None:
    assert not is_scope(value, 0, len(value))


@pytest.mark.parametrize('value', ['read:read', 'read:org:read', 'org:read:org'])
def test_a_repeated_part_makes_no_scope(value: str) -> None:
    assert not is_scope(value, 0, len(value))


@pytest.mark.parametrize('fragment', FRAGMENTS)
def test_a_part_that_names_a_secret_makes_no_scope(fragment: str) -> None:
    value = f'read:{fragment}'
    assert not is_scope(value, 0, len(value))


@pytest.mark.parametrize('value', ['write:keyboard', 'update:author', 'read:bypass', 'read:monkey'])
def test_a_fragment_inside_an_ordinary_word_makes_no_scope(value: str) -> None:
    assert not is_scope(value, 0, len(value))

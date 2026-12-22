"""Acceptance tests of how the default rules read a permission scope after a name or a word that names a secret.

A text that tells which permissions a token needs writes the scope right after the naming word:
lowercase words joined by `:`, one of them the access the scope grants. Such a scope comes back as
written, a value outside the scope's bounds keeps its reading, and the credential positions still
replace whatever stands in them. Every value that looks like a password is joined from parts at run
time, and every case asserts that a second call changes nothing.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules

MIXED = 'Nq4$' + 'wSx9'
"""A made-up password of eight mixed characters."""
WORD = 'aut' + 'umn'
"""A made-up password that is one lowercase word."""
MASTER = 'mas' + 'ter'
"""Another made-up password that is one lowercase word."""


def redact(text: str) -> str:
    """Return the redacted text, after asserting that a second call gives it back unchanged."""
    redactor = Redactor(default_rules())
    redacted = redactor.redact(text)
    assert redactor.redact(redacted) == redacted
    return redacted


def stages(text: str) -> list[tuple[str, tuple[str, ...]]]:
    redaction = Redactor(default_rules()).redact_with_findings(text)
    return [(text[f.start : f.end], tuple(sorted(f.stages))) for f in redaction.findings]


@pytest.mark.parametrize(
    'text',
    [
        'The token needs the `read:user` scope.',
        'the token needs "read:packages" to pull',
        'the bot token needs `chat:write`',
        'token read:packages is enough',
        'Give the token read:org.',
        'token scopes: read:org, write:org',
        'scopes for the token: read:org',
        'TOKEN_SCOPES=read:org',
        'token_scopes = read:packages',
        'export CI_TOKEN_SCOPES=read:org',
        'creds bot:read:org',
        'token read:packages and token: read:packages',
    ],
)
def test_a_permission_scope_after_a_naming_word_or_under_a_secret_name_comes_back_as_written(text: str) -> None:
    assert redact(text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('token scopes: repo:status, read:org', 'token scopes: [redacted token 1] read:org'),
        ('a token with the `admin:repo_hook` scope', 'a token with the `[redacted token 1]` scope'),
        ('token needs `read:org:team:all`', 'token needs `[redacted token 1]`'),
        ('token needs `read:jira-work`', 'token needs `[redacted token 1]`'),
        ('token needs `users:read.email`', 'token needs `[redacted token 1]`'),
        ('token needs `read:public_key`', 'token needs `[redacted token 1]`'),
        ('creds bot:read:org2', 'creds bot:[redacted password 1]'),
        ('token: read:org.', 'token: [redacted token 1]'),
        ('the token (read:org) works', 'the token [redacted token 1] works'),
        ('A token with read:packages. Next sentence.', 'A token with read:[redacted token 1]. Next sentence.'),
    ],
)
def test_a_value_outside_the_scope_bounds_keeps_its_reading(text: str, expected: str) -> None:
    assert redact(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('password=read:org', 'password=[redacted password 1]'),
        ('pwd=read:org', 'pwd=[redacted password 1]'),
    ],
)
def test_a_scope_glued_to_a_password_name_is_replaced_by_the_credential_rule_alone(text: str, expected: str) -> None:
    assert redact(text) == expected
    assert stages(text) == [('read:org', ('url-credentials',))]


def test_a_scope_in_a_header_value_is_replaced_by_the_header_rule_alone() -> None:
    text = 'X-Api-Key: read:packages'
    assert redact(text) == 'X-Api-Key: [redacted api key 1]'
    assert stages(text) == [('read:packages', ('auth-headers',))]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('https://bot:read:org@example.com/', 'https://bot:[redacted password 1]@example.com/'),
        ('Authorization: Bearer read:packages', 'Authorization: Bearer [redacted token 1]'),
        (
            'password=view:' + MASTER + ' and the copy view:' + MASTER,
            'password=[redacted password 1] and the copy [redacted password 1]',
        ),
        ('--password=view:' + MASTER, '--password=[redacted password 1]'),
        (
            'Server=db.example.com;User Id=app;Password=read:org;',
            'Server=db.example.com;User Id=app;Password=[redacted password 1];',
        ),
        ('https://example.com/api?token=read:org&page=2', 'https://example.com/api?token=[redacted token 1]&page=2'),
    ],
)
def test_a_credential_position_still_replaces_a_scope_shaped_value(text: str, expected: str) -> None:
    assert redact(text) == expected


@pytest.mark.parametrize('text', ['the token read:org is "' + MIXED + '"', 'the token read:org is "good enough"'])
def test_a_scope_right_after_a_naming_word_does_not_end_the_search(text: str) -> None:
    """After a naming word a token the rules leave does not end the search.

    So a later quoted value is read in its place, harmless or not.
    """
    assert redact(text) == 'the token read:org is "[redacted token 1]"'


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('token read:packages is "' + MIXED + '"', 'token read:packages is "' + MIXED + '"'),
        ('the token org:read:all is set', 'the token org:read:all is set'),
        ('Give the token read:packages.', 'Give the token read:[redacted token 1]'),
        ('the token read:packages, then retry', 'the token read:[redacted token 1] then retry'),
        ('the token read:org:user is set', 'the token read:[redacted token 1] is set'),
    ],
)
def test_the_search_that_goes_on_reads_the_rest_after_the_scope_colon_as_a_separated_value(text: str, expected: str) -> None:
    """The search that goes on reads the rest of the token after the scope's first colon as a value after a separator."""
    assert redact(text) == expected


@pytest.mark.parametrize(
    'text',
    [
        'password: write:' + WORD,
        'DB_PASSWORD=read:' + 'sun' + 'shine',
        'secret=view:' + MASTER,
        '--password view:' + MASTER,
    ],
)
def test_a_pair_shaped_like_a_scope_outside_the_credential_positions_is_left_by_the_rules(text: str) -> None:
    """A `user:password` pair shaped like a scope is left by the rules outside a credential position.

    Such a pair has one part that is an access word and other parts that are lowercase words.
    """
    assert redact(text) == text

"""Acceptance tests of how the default rules read markup and technical text after a word that names a secret.

API tables, status pages and database schemas put an HTML tag, a status code with its reason phrase
or a column type right after a secret's name. An HTML start tag after a naming word is passed over,
a registered status line and an SQL column definition come back as written, and a value of any
other shape keeps its reading. Every value that looks like a secret is joined from parts at run
time, and every case asserts that a second call changes nothing.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules

TOK = 'a8F3kQ9z' + 'L2mX7pW4'
"""Sixteen letters and digits, as a token is written."""
PW = 'Xk9#mPq2' + 'vL7wQ'
"""A generated password with a mark."""
GREEN = 'color: #1a7f37; font-weight: 600'


def redacted(text: str) -> str:
    """Return the text the default rules give, after asserting that a second call changes nothing."""
    redactor = Redactor(default_rules())
    once = redactor.redact(text)
    assert redactor.redact(once) == once
    return once


@pytest.mark.parametrize(
    'text',
    [
        f'| Token | <span style="{GREEN}">active</span> |',
        '| API key | <td align="center" style="width: 120px">v2</td> |',
        f'The secret store is <span style="{GREEN}">healthy</span> today.',
        f'Token: <span style="{GREEN}">active</span>',
        'An invalid token gives `401 Unauthorized` and the code `invalid_token`.',
        'If the token is missing the API returns "403 Forbidden".',
        '| token | expired | `429 TOO_MANY_REQUESTS` |',
        'token: `token_hash BYTEA[] NOT NULL`',
        'token: `VARCHAR(255)`',
    ],
)
def test_markup_a_status_line_and_a_column_definition_after_a_naming_word_come_back_as_written(text: str) -> None:
    assert redacted(text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('token <input name="password" value="' + PW + '">', 'token <input name="password" value="[redacted password 1]">'),
        ('token: `401 Token Expired`', 'token: `[redacted token 1]`'),
        ("token: `api_key TEXT DEFAULT ''`", 'token: `[redacted token 1]`'),
        ('token: `HTTP 401 Unauthorized`', 'token: `[redacted token 1]`'),
        ('token: `api_key VARCHAR (64)`', 'token: `[redacted token 1]`'),
        (
            'Token: <textarea class="status-badge status-ok">x</textarea>',
            'Token: [redacted token 1] class="status-badge status-ok">x</textarea>',
        ),
    ],
)
def test_a_naming_word_inside_a_tag_and_values_of_no_such_shape_stay_replaced(text: str, expected: str) -> None:
    assert redacted(text) == expected


@pytest.mark.parametrize(
    'text',
    ['token <input type="hidden" value="' + TOK + '">', 'password = "404 Not Found"', 'password: `tiger UUID`'],
)
def test_the_documented_costs_of_the_three_rules(text: str) -> None:
    """A secret inside a tag after a naming word outside it, and a password shaped as a status line or a column definition.

    These are the documented costs of passing a start tag over and of rejecting a status line and
    a column definition: the rule stages leave such a value as written.
    """
    assert redacted(text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (
            'token <div class="container"> see `the setup guide` </div>',
            'token <div class="container"> see `[redacted token 1]` </div>',
        ),
        ('api_key VARCHAR(64) is `' + TOK + '` here', 'api_key VARCHAR(64) is `[redacted api key 1]` here'),
        (
            'API token <img src="https://example.com/a.png"> "' + TOK + '"',
            'API token <img src="https://example.com/a.png"> "[redacted token 1]"',
        ),
    ],
)
def test_a_value_after_a_passed_tag_or_a_rejected_column_type_is_read(text: str, expected: str) -> None:
    assert redacted(text) == expected

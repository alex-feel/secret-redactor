"""Tests of the code, permission scopes, relative file paths and prompts after a naming word, which `Keywords` reads as
no value, and of the values near them that it still reports.
"""

import pytest

from secret_redactor.stages import Keywords
from tests.stages.code_values import TOK
from tests.stages.code_values import WORD

MIXED = 'Nq4$' + 'wSx9'
"""A made-up password of eight mixed characters."""


def found(text: str, stage: Keywords | None = None) -> list[tuple[str, str]]:
    return [(text[span.start : span.end], span.kind) for span in (stage or Keywords()).detect(text)]


@pytest.mark.parametrize(
    'text',
    [
        'the owner of the token, `partition = 3 AND NOT enabled` (WS).',
        'token: `partition = 3 AND NOT enabled`',
        'Check the token. `partition = 3 AND NOT enabled` is the filter.',
        'see the token). `revoked_at IS NULL` holds.',
        'token `partition = 3 AND NOT enabled`',
        'api_key = os.environ.get("API_KEY")',
        'password = encrypt("' + WORD + '")',
        'token gen_random_uuid()',
        'creds admin:get_token()',
    ],
)
def test_a_query_clause_or_a_code_call_is_no_value(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('password: `Blue Moon 5255 Rising`', 'Blue Moon 5255 Rising'),
        ('token `status = "active"`', 'status = "active"'),
        ('password = check("' + WORD + '")', WORD),
        ('creds admin:' + WORD, WORD),
    ],
)
def test_a_value_that_is_neither_a_query_clause_nor_a_code_call_is_still_reported(text: str, value: str) -> None:
    assert [found_value for found_value, _ in found(text)] == [value]


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('the token get_token() returns "' + TOK + '"', TOK),
        ('token created_at::timestamptz', ':timestamptz'),
        ('the token now()::timestamptz is set', ':timestamptz'),
    ],
)
def test_a_code_call_right_after_a_naming_word_is_no_candidate_and_the_search_goes_on(text: str, value: str) -> None:
    assert [found_value for found_value, _ in found(text)] == [value]


@pytest.mark.parametrize(
    'text',
    [
        'the password self._token here',
        'the password is self._token, then',
        'api token - settings.API_TOKEN;',
        'the password "self._token" is used',
        'the token `settings.API_TOKEN,` is read',
        'creds admin:self._token',
        'token settings.SECRET_KEY, here',
    ],
)
def test_a_name_after_a_naming_word_is_no_value_in_any_form(text: str) -> None:
    assert found(text) == []


def test_a_plain_word_before_a_code_mark_after_a_naming_word_is_still_reported() -> None:
    assert [found_value for found_value, _ in found('password: sunflowers,')] == ['sunflowers,']


@pytest.mark.parametrize(
    'text',
    [
        'The token needs the `read:user` scope.',
        'token read:packages is enough',
        'token scopes: read:org, write:org',
        'creds bot:read:org',
        'the bot token needs `chat:write`',
    ],
)
def test_a_permission_scope_after_a_naming_word_is_not_reported(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'value'), [('token scopes: repo:status, read:org', 'repo:status,'), ('token: read:org.', 'read:org.')]
)
def test_a_scope_outside_the_bounds_or_with_the_sentence_period_is_still_reported(text: str, value: str) -> None:
    assert [found_value for found_value, _ in found(text)] == [value]


def test_a_scope_right_after_a_naming_word_is_no_candidate_and_the_search_goes_on() -> None:
    assert [found_value for found_value, _ in found('the token read:org is "' + MIXED + '"')] == [MIXED]


PATH_PASSWORD = '7/K_x3m8' + 'qrtvw.Q'
"""A generated password of path shape whose pieces mix cases and digits."""


@pytest.mark.parametrize(
    'text',
    [
        'the private key keys/deploy.pem',
        'api_key: config/keys/server.pem',
        'the token is in `secrets/token.txt`',
        'creds admin:conf/app.ini',
    ],
)
def test_a_relative_file_path_written_as_words_is_no_value(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('Prod DB Password - `' + PATH_PASSWORD + '`', PATH_PASSWORD),
        ('creds: admin / ' + PATH_PASSWORD, PATH_PASSWORD),
        ('token: dir/.env', 'dir/.env'),
    ],
)
def test_a_relative_path_not_written_as_words_is_still_a_value(text: str, value: str) -> None:
    assert [found_value for found_value, _ in found(text)] == [value]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('password = input("Password: ")', []),
        ('The password prompt reads `Enter passphrase for key: ` here.', []),
        ('const password = await rl.question("Enter password: ");', []),
        ('password = input("Password for %s: ")', ['Password for %s: ']),
        ('password = input("Password:")', ['Password:']),
    ],
)
def test_a_quoted_prompt_after_a_naming_word_is_no_value(text: str, expected: list[str]) -> None:
    assert [found_value for found_value, _ in found(text)] == expected

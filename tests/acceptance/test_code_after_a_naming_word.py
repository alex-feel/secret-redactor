"""Acceptance tests of how the default rules read code after a name or a word that names a secret, through the public API.

Settings, queries and code put more than secrets after a secret name: a call assigned to a token
column, a query condition quoted after the word `token`, the first piece of a longer expression. A
query clause and a code call come back as written, while a value of any other shape keeps its
reading. Every value that looks like a secret is joined from parts at run time, and every case
asserts that a second call changes nothing.
"""

import random

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import builtin_token_shapes
from secret_redactor.stages import default_rules
from tests.stages.code_values import GEN
from tests.stages.code_values import HIGH
from tests.stages.code_values import TOK
from tests.stages.code_values import UUID
from tests.stages.code_values import WORD

SEED = 20261219
"""The fixed seed of the generated token."""

SHAPED = synth.make_token(next(shape for shape in builtin_token_shapes() if shape.id == 'github-pat'), random.Random(SEED))
"""A made-up token of a built-in shape, made of letters, digits and `_`."""

Finding = tuple[str, str, tuple[str, ...]]


def redact(text: str) -> str:
    """Return the redacted text, after asserting that a second call gives it back unchanged."""
    redactor = Redactor(default_rules())
    redacted = redactor.redact(text)
    assert redactor.redact(redacted) == redacted
    return redacted


def findings(text: str) -> list[Finding]:
    redaction = Redactor(default_rules()).redact_with_findings(text)
    return [(text[f.start : f.end], f.kind, f.stages) for f in redaction.findings]


@pytest.mark.parametrize(
    'text',
    [
        'UPDATE account SET access_token = uuid_in(md5(random()::text || clock_timestamp()::text))::uuid WHERE owner_id = 5;',
        'UPDATE account SET access_token = gen_random_uuid() WHERE owner_id = 5;',
        'the owner of the token, `partition = 3 AND NOT enabled` (WS).',
        'token: `partition = 3 AND NOT enabled`',
        'Check the token. `partition = 3 AND NOT enabled` is the filter.',
        'see the token). `revoked_at IS NULL` holds.',
        'token `partition = 3 AND NOT enabled`',
        'the owner of the token, `partition = 3`\n```sql\nSELECT * FROM jobs WHERE partition = 3;\n```\n',
        'token `count(*) > 0`',
        'token `id IN (1, 2, 3)`',
        'token `expires_at < now()`',
        'api_key = os.environ.get("API_KEY")',
        'access_token = secrets.token_hex(32)',
        'password = getpass.getpass()',
        "password = config.get('db',",
        'token = Secret.from_env()',
        'token = jwt.encode(payload,',
        'token = make_token();',
        'api_key = load_api_key()',
        'UPDATE account SET cached_token = NULL WHERE owner_id = 5;',
    ],
)
def test_a_query_clause_or_a_code_call_after_a_secret_name_or_a_naming_word_comes_back_as_written(text: str) -> None:
    assert findings(text) == []
    assert redact(text) == text


@pytest.mark.parametrize(
    'text',
    ['password: `' + 'Summer()' + '2024`', 'password: `blue(moon) river 42`', 'password: `Rock = Roll 42`'],
)
def test_a_value_the_bounds_read_as_code_comes_back_as_written(text: str) -> None:
    """A capital start beside `()`, a word glued to `(` and one operator written apart are read as code."""
    assert redact(text) == text


@pytest.mark.parametrize(
    ('text', 'redacted'),
    [
        ('the token get_token() returns "' + TOK + '"', 'the token get_token() returns "[redacted token 1]"'),
        ('token gen_random_uuid()', 'token gen_random_uuid()'),
        ('creds admin:get_token()', 'creds admin:get_token()'),
        ('token: created_at::timestamptz', 'token: created_at::timestamptz'),
        ('token `created_at::timestamptz`', 'token `created_at::timestamptz`'),
        ('creds admin:' + WORD, 'creds admin:[redacted password 1]'),
    ],
)
def test_a_code_call_right_after_a_naming_word_is_no_candidate_and_the_search_goes_on(text: str, redacted: str) -> None:
    assert redact(text) == redacted


def test_the_piece_after_the_first_colon_of_a_cast_right_after_a_naming_word_is_read_as_a_value_after_a_separator() -> None:
    """After a naming word with no separator, the cast is no candidate and the search reads its first colon as a separator."""
    assert redact('token created_at::timestamptz') == 'token created_at:[redacted token 1]'


@pytest.mark.parametrize(
    ('text', 'redacted'),
    [
        ("token `key = '" + UUID + "'`", "token `key = '[redacted secret 1]'`"),
        ("token `WHERE token IN ('" + UUID + "')`", "token `WHERE token IN ('[redacted token 1]')`"),
        ('token `WHERE id = ' + UUID + '`', 'token `[redacted token 1]`'),
    ],
)
def test_a_naming_word_inside_a_freed_query_clause_reads_its_own_value(text: str, redacted: str) -> None:
    assert redact(text) == redacted


@pytest.mark.parametrize(
    ('text', 'redacted'),
    [
        ('password = ' + GEN, 'password = [redacted password 1]'),
        ('password = Xq(7Lp' + ')9!z', 'password = [redacted password 1]'),
        ('password = ' + 'Summer' + '(2024)', 'password = [redacted password 1]'),
        ('api_token = ENV.fetch("API_TOKEN")', 'api_token = [redacted token 1]"API_TOKEN")'),
        ("password = $_POST['pwfield']", "password = [redacted password 1]'pwfield']"),
        ('token = -make_token()', 'token = [redacted token 1]'),
        ('token = make_token();;', 'token = [redacted token 1]'),
        ('token `SELECT * FROM tokens`', 'token `[redacted token 1]`'),
        ('token `status = "active"`', 'token `[redacted token 1]`'),
        ('password: `' + 'Blue Moon ' + '5255 Rising`', 'password: `[redacted password 1]`'),
        ('password: `' + 'BLUE MOON ' + '5255 RISING`', 'password: `[redacted password 1]`'),
    ],
)
def test_a_value_that_is_neither_a_query_clause_nor_a_code_call_stays_replaced(text: str, redacted: str) -> None:
    assert redact(text) == redacted


@pytest.mark.parametrize(
    ('inner', 'kind', 'stages'),
    [(HIGH, Kind.SECRET, ('entropy',)), (SHAPED, Kind.TOKEN, ('token-shapes', 'entropy'))],
    ids=['random value', 'token of a built-in shape'],
)
def test_a_finding_of_another_stage_inside_a_call_stays(inner: str, kind: str, stages: tuple[str, ...]) -> None:
    text = 'token = wrap(' + inner + ')'

    assert findings(text) == [('wrap(' + inner + ')', kind, stages)]
    assert redact(text) == f'token = [redacted {kind} 1]'


@pytest.mark.parametrize(
    ('text', 'redacted'),
    [
        ('password = encrypt("' + WORD + '")', 'password = encrypt("[redacted password 1]")'),
        ('password = check("' + WORD + '")', 'password = check("[redacted password 1]")'),
    ],
    ids=['call name of eight characters or more', 'shorter call name'],
)
def test_a_quoted_argument_of_a_call_under_a_secret_name_is_replaced_after_any_call_name(text: str, redacted: str) -> None:
    assert redact(text) == redacted


@pytest.mark.parametrize(
    ('text', 'redacted'),
    [
        ('DB_PASSWORD = f("' + WORD + '")', 'DB_PASSWORD = f("[redacted password 1]")'),
        (
            'password = encrypt(getpass("Password: "), "' + WORD + '")',
            'password = encrypt(getpass("Password: "), "[redacted password 1]")',
        ),
    ],
)
def test_a_quoted_argument_that_holds_a_value_is_replaced(text: str, redacted: str) -> None:
    assert redact(text) == redacted


@pytest.mark.parametrize(
    'text',
    [
        'password = getpass.getpass("' + WORD + '")',
        'password = encrypt("' + 'correct horse ' + 'battery")',
        'secret = os.environ.get("APP_SECRET_2")',
        'SECRET_KEY = config("SECRET_KEY", default="' + WORD + '")',
        'password = input("Password: ")',
        'user = user.encode("latin-1")\npassword = password.encode("latin-1")',
    ],
    ids=['prompt', 'words with blanks', 'variable name', 'keyword argument', 'bare input prompt', 'encoding name'],
)
def test_a_quoted_argument_that_names_something_or_is_an_assignment_of_its_own_comes_back_as_written(text: str) -> None:
    assert redact(text) == text


@pytest.mark.parametrize(
    'text',
    [
        'DB_PASSWORD=' + 'monkey' + '(123)abc',
        'password = ' + 'hello()' + 'world7',
        'api_token: ' + 'dragon::' + 'fire99',
        'the password is `' + 'Rock AND ' + 'Roll 8470' + '`',
        'the password is `' + 'pin = ' + '763399' + '`',
        'token = bearer(' + TOK + ')',
    ],
)
def test_a_secret_shaped_like_a_query_clause_or_a_code_call_comes_back_as_written(text: str) -> None:
    """These are the documented costs of the two clauses: the rules leave such a secret to the model."""
    assert redact(text) == text

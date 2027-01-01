"""Tests of the key names and forms that name no secret, and of the values left under a key name.

A setting name whose last two components are a word of the naming words' `keys` and `key`, and the bare
naming word `key` right after such a word, name no secret. Under a name that names a secret only
through `key`, a key notation or a type word is no value. Every value is made up; the long ones are
assembled at run time.
"""

import functools
import gc
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from secret_redactor import ConfigurationError
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import NamingWords
from secret_redactor.stages import default_rules
from secret_redactor.stages._key_values_left import LeftKeyValues
from secret_redactor.stages._naming_values import NamingValues
from secret_redactor.stages._setting_names import names_value_alone
from secret_redactor.stages._setting_names import secret_name_kind
from secret_redactor.stages._text import TextView
from secret_redactor.stages._written_forms import builtin_written_forms
from secret_redactor.stages.key_values import KeyValues
from secret_redactor.stages.keywords import Keywords
from tests.helpers import FakeStage

R = 'Qz7RkP2mWx9'
LONG = ''.join(['k3Jx9QpL2m', 'Z7vR4tN8wY', '1bC6dF0gH5', 'sAeT'])
L17, L20, L21, L24, L25 = LONG[:17], LONG[:20], LONG[:21], LONG[:24], LONG[:25]
B44 = LONG + '+u/Lq8Rw4='
A52 = LONG + ''.join(['Xc4Vb8Nm2L', 'k6Jh0Gfw'])
M16 = 'q7w2e9r4t1y8u3i6'
V16 = R + 'a1b2c'
HEX = '9f86d081884c7d65'
H32, H40, H64, H128, H130 = HEX * 2, HEX * 2 + HEX[:8], HEX * 4, HEX * 8, HEX * 8 + HEX[:2]
UUID = '7f8ab19d-d5b6-9c5b-5517-51c6a3c01d10'
DIGEST = 'sha256:' + H64
KEY_WORDS = ('foreign', 'partition', 'sort', 'range', 'row', 'object', 'public')
SECRET = '[redacted secret 1]'

LEFT = [
    f'foreign_key={R}', f'partitionKey: "{R}"', f'sort_key = "{R}"', f'RANGE_KEY={R}', f'rowKey: {R}',
    f'object_key: {R}', f'publicKey: "{R}"', f'public_key = "{R}"',
    f'public key: {R}', f'public-key: {R}', f'Public Key: {R}', f'PUBLIC-KEY: {R}', f'the foreign key is {R}',
    f'sort key: {R}', f'partition-key: {R}', f'row.key: {R}', f'object key: {R}', f'my-public key: {R}',
    'for (Object key : (List<?>) scan.get(1))', 'for (String key : (List<?>) scan.get(1))',
    '{"key": "ctrl+shift+p", "command": "x"}', '{"key": "cmd+k cmd+s", "command": "x"}', '  key: Ctrl+Shift+K,',
    '  "key": "CmdOrCtrl+Shift+F12",', '  "key": "ctrl+k ctrl+0",',
    '  <li key={item.id}>', '  key={`item-${i}`}', '  :key="`${a}-${b}`"', '  key={index}',
    '  key: ValueKey(index),', '  key: GlobalKey<FormState>(),', '  key: ObjectKey(item),', '  key: UniqueKey(),',
    '  apiKey: string;', '  privateKey: string;', '  key: boolean,', '  apikey: undefined,',
    '  api_key: Optional[str] = None,', '  apiKey: Array<string>;', '  api_key: Option<String>,',
    '  ApiKey: Nullable<int>;', '  apiKey: string;;', '  apiKey?: string[];', '  apiKey: string[],',
    '  api_key: Optional[str],', '  apiKey: Array<string>,', '  apiKey: string[]', '  private_key: None,',
    '  "api_key": True,', '  key: str)',
    f'public_key: {H64}', f'public_key: {H130}', f'public key: {H64}', f'public_key: {H32}', f'public_key: {H128}',
    f'publicKey: {UUID}', f'public key: {UUID}',
    f'Server=db01.example.com;PublicKey={R}', f'Server=db01.example.com;PublicKey={M16}',
    f'Server=db01.example.com;PartitionKey={R};Port=5432', f'tool --from-literal=public_key={M16}',
    f'tool --from-literal=row_key={M16}', f'run --set config=publicKey={R} now',
    f'GET /api/items?public_key={V16} HTTP/1.1', f'GET /api/items?x=1&public_key={V16} HTTP/1.1',
    f'PARTITION_KEY={L17}', f'public_key={L20}', f'SORT_KEY:={L20}', f'public_key: {L24}', f'"publicKey": "{L24}"',
    f'public_key = "{L24}"', f'public key: {L24}', f'public-key: {L24}',
    f'the public key for the server is "{R}"', f'the public key of this host: {R}', f"public key = '{R}';",
    f'public key: string = "{R}";', f'Object key = "{R}";',
    '"key": "ctrl+shift+f24",', '"key": "shift+enter",', '"key": "ctrl+arrowup",',
    'apiKey: List<string>;', 'api_key: List<str>,', 'apiKey: string?;', 'ApiKey: bool?,', 'signing_key: string;',
    'encryption_key: ctrl+shift+p,', 'apiKey={item.id}', f'apiKey={{{R}}}', f'key={{{R}}}',
    '"api_key": "${prefix}-abcdefgh",',
    'auth_key: string;', 'credentials_key: boolean,', 'auth_key: ctrl+shift+p,', 'api key: undefined,',
    'access key: ctrl+shift+p', 'api_key: false,', 'api_key: false;', 'key: ValueKey(_index),', 'key: ValueKey($index),',
    f'non-public key: {R}', f'my.public key: {R}', f'Object key: {R}', f'Range key = "{R}";', f'public.key={R}',
    f'public key id: {R}',
    f'jwt_public_key: {R}', f'ssh_public_key: {R}', f'db_public_key: {R}', f'api_public_key: {R}',
    f'auth_public_key: {R}', f'credentials_public_key = "{R}"', f'secret_public_key: {R}', f'TOKEN_PUBLIC_KEY={R}',
    f'access_token_public_key: {R}', f'"tokenPublicKey": "{R}",', f'tokenPublicKey = "{M16}"',
    f'"tokenPublicKey": "{H40}"', f'token_sort_key: {R}', f'password_public_key: {R}', f'passwordSortKey: {R}',
    f'secret_partition_key = {M16}', f'Server=db01.example.com;TokenPublicKey={R}',
    f'https://example.com/v1/items?auth_public_key={M16}', f'public_key_token: {R}',
    f'public_key = load("{R}")', f'public_key := {R}',
    f'the token public key is {R}', f'auth public key: {R}', f'API public key: {R}', f'the password sort key is {R}',
    f'auth-public-key: {R}', f'--auth-public-key={R}', f'-Dauth.public.key={R}', f'credentials.public.key={R}',
    'apiKeyAuth: boolean;', 'apiKeyAuth: string,',
    f'<add key="PublicKey" value="{R}" />', f'<!-- public-key:{H32} -->',
    f'public_key: {LONG}', f'publicKey: "{LONG}"', f'public_key: {B44}', f'public_key: {A52}', f'publicKey={L24}',
    f'--public-key={L24}', f'PUBLIC_KEY={LONG}', f'export PUBLIC_KEY={L24}', f'Server=db.example.com;PublicKey={LONG}',
    f'tool --from-literal=public_key={LONG}', f'Server=db.example.com;PublicKey={LONG};Port=5432',
    f'tool --public-key={LONG}', f'TOKEN_PUBLIC_KEY={L20}', f'AUTH_PUBLIC_KEY={B44}', f'ACCESS_TOKEN_PUBLIC_KEY={B44}',
    f'export JWT_AUTH_PUBLIC_KEY="{B44}"', f'<add key="PublicKey" value="{LONG}" />',
    '  apiKey: apiKey,', '  api_key: strings,', '  client_secret: string;', '  password: string;', '  token: string;',
    'pass_key: string;', 'pwd_key: string;', 'token_key: string;', 'secret_key: string;', 'password: string,',
    'secret key: boolean,',
]  # fmt: skip

REPLACED = [
    (f'primary_key: {R}', 'secret'), (f'my_primary_key: {R}', 'secret'), (f'"primaryKey": "{R}",', 'secret'),
    (f'PRIMARY_KEY={R}', 'secret'), (f'Primary key: {R}', 'secret'), (f'"primaryKey": "{H32}",', 'secret'),
    (f'"secondaryKey": "{R}",', 'secret'), (f'hash_key: {R}', 'secret'), (f'hashKey: "{R}"', 'secret'),
    (f'access_key: {R}', 'api key'), (f'api_key: {R}', 'api key'), (f'primary_key: {LONG}', 'secret'),
    (f'public key: {LONG}', 'secret'), (f'the primary key is {R}', 'secret'), (f'primary.key: {R}', 'secret'),
    (f'public  key: {R}', 'secret'), (f'public\tkey: {R}', 'secret'), (f'republic key: {R}', 'secret'),
    (f'hash key: {R}', 'secret'), (f'private key: {R}', 'secret'), (f'the key is {R}', 'secret'),
    (f'public api key: {R}', 'api key'), (f'public access key: {R}', 'api key'),
    ('  "key": "ctrl+shift+alt+meta+super+x",', 'secret'), (f'  "key": "ctrl+{R}",', 'secret'),
    (f'  key={{"{R}"}}', 'secret'), ('  key: {item.id},', 'secret'), (f'  "key": "${{prefix}}-{R}",', 'secret'),
    ("  key: PageStorageKey('list'),", 'secret'), (f"  key: ValueKey('{R}'),", 'secret'),
    ('  key: SecretKey(index),', 'secret'), ('  password = ctrl+shift+p', 'password'),
    ('  secret_key: ctrl+shift+p,', 'secret'), ('  "api_token": "ctrl+shift+p",', 'token'),
    ('  apiKey: Map<string>;', 'api key'), ('  api_key: strings[],', 'api key'), ('  key: (string);', 'secret'),
    ('  password: string[];', 'password'), ('  token: string[];', 'token'),
    ('  client_secret: string[];', 'secret'), ('  apiKey: apiKey2,', 'api key'), ('  key: 1234567890', 'secret'),
    ('  key: user:123', 'secret'),
    (f'"primaryKey": "{H32}",', 'secret'), (f'PRIMARY_KEY={H32}', 'secret'), (f'Primary key: {H32}', 'secret'),
    (f'"primaryKey": "{B44}",', 'secret'), (f'"primaryKey": "{A52}",', 'secret'), (f'Primary key: {B44}', 'secret'),
    (f'"secondaryKey": "{H32}",', 'secret'),
    (f'the primary key for the account is "{R}"', 'secret'), (f"private key = '{R}';", 'secret'),
    (f"public static key = '{R}';", 'secret'), (f'public String key = "{R}";', 'secret'),
    (f"public $key = '{R}';", 'secret'), (f'public- key: {R}', 'secret'), (f'public\nkey: {R}', 'secret'),
    ('"key": "ctrl+shift+f25",', None), ('"key": "ctrl+k ctrl+shift+alt+meta+super+x",', None),
    ('"key": "ctrl+k  ctrl+s",', None),
    ('apiKey: Set<string>;', None), ('pass_key: string[];', None), ('pwd_key: string[];', None),
    ('token_key: string[];', None), ('secret_key: string[];', None), ('apiKey: string.', None),
    ('api_key = {item.id}', None),
    ('api-key: string;', 'api key'), ('x-api-key: boolean,', 'api key'), ('X-API-Key: ctrl+shift+p', 'api key'),
    ('api_key: string.', None), ('api_key: false!', None), ('password: string[],', None), ('secret key: boolean[],', None),
    ('secret key: ctrl+shift+p', None), ('api_key = get("ctrl+shift+p")', None),
    ('key: ValueKey(Index),', None), ('key: LocalKey(index),', None),
    (f'my_public key: {R}', 'secret'), (f'nonpublic key: {R}', 'secret'), (f'public key token: {R}', 'token'),
    (f'auth_key: {R}', 'secret'), (f'auth_public_key_secret={R}', 'secret'),
    (f'token public key: {R}', 'token'), (f'access token public key: {R}', 'token'),
    (f'password public key: {R}', 'password'), (f'secret public key: {R}', 'secret'),
    (f'api key public key: {R}', 'api key'),
    (f'token-public-key: {R}', 'token'), (f'token.public.key={R}', 'token'), (f'TOKEN-PUBLIC-KEY={R}', 'token'),
    (f'--token-public-key={R}', 'token'), (f'access-token-public-key: {R}', 'token'),
    (f'jwt.token.public-key: {R}', 'token'), (f'auth.token.publicKey: {R}', 'token'), (f'token-sort-key: {R}', 'token'),
    (f'secret-public-key: {R}', 'secret'), (f'app.secret.public_key={R}', 'secret'),
    (f'secret.partition.key={R}', 'secret'), (f'password.public.key={R}', 'password'),
    (f'api-key-public-key: {R}', 'api key'),
    (f'<add key="ApiKey" value="{R}" />', 'api key'), (f'<!-- api-key:{H32} -->', 'api key'),
]  # fmt: skip

WRITTEN = [
    (f'foreign_key={LONG}', f'foreign_key={SECRET}'), (f'public key: {B44}', f'public key: {SECRET}'),
    (f'PARTITION_KEY={L20}', f'PARTITION_KEY={SECRET}'),
    (f'sort-key={L24}', f'sort-key={SECRET}'), (f'row.key={L25}', f'row.key={SECRET}'),
    (f'public_key:{L21}', f'public_key:{SECRET}'),
    (f'kubectl create secret generic db --from-literal=public_key={M16}',
     f'kubectl create secret generic db --from-literal=public_key={SECRET}'),
    (f'run --set secret=publicKey={R} now', f'run --set secret={SECRET} now'), (f'SESSION_REF={L20}', SECRET),
    (f'Server=db01.example.com;Password={R}', 'Server=db01.example.com;Password=[redacted password 1]'),
    (f'tool --from-literal=password={M16}', 'tool --from-literal=password=[redacted password 1]'),
    (f'Server=db.example.com;PartitionKey={LONG}', f'Server=db.example.com;PartitionKey={SECRET}'),
    (f'tool --from-literal=row_key={LONG}', f'tool --from-literal=row_key={SECRET}'),
    (f'Server=db.example.com;PartitionKey={LONG};Port=5432', f'Server=db.example.com;PartitionKey={SECRET};Port=5432'),
    (f'Server=db.example.com;PrimaryKey={LONG};Port=5432', f'Server=db.example.com;PrimaryKey={SECRET};Port=5432'),
    (f'tool --sort-key={LONG}', f'tool --sort-key={SECRET}'), (f'--row-key={L24}', f'--row-key={SECRET}'),
    (f'export RANGE_KEY={L24}', f'export RANGE_KEY={SECRET}'),
    (f'TOKEN_SORT_KEY={L20}', f'TOKEN_SORT_KEY={SECRET}'), (f'AUTH_PARTITION_KEY={B44}', f'AUTH_PARTITION_KEY={SECRET}'),
    (f'export JWT_AUTH_ROW_KEY="{B44}"', f'export JWT_AUTH_ROW_KEY="{SECRET}"'),
    (f'<add key="PartitionKey" value="{LONG}" />', f'<add key="PartitionKey" value="{SECRET}" />'),
    (f'api_public_key: {M16} and api_key: {M16}',
     'api_public_key: [redacted api key 1] and api_key: [redacted api key 1]'),
    (f'curl -d "user=bob&password={R}&public_key=demo"',
     'curl -d "user=bob&password=[redacted password 1]&public_key=demo"'),
    (f'token={R}&public_key=abcdef&scope=read', 'token=[redacted token 1]&public_key=abcdef&scope=read'),
    (f'curl -d "user=bob&password={R}&public_key={R}"', 'curl -d "user=bob&password=[redacted password 1]"'),
]  # fmt: skip

REDACTOR = Redactor(default_rules())


def redacted(text: str) -> tuple[str, set[str]]:
    """Redact a text with the rule stages and assert that a second call changes nothing.

    Returns:
        The redacted text and the kinds of its findings.
    """
    redaction = REDACTOR.redact_with_findings(text)
    assert REDACTOR.redact(redaction.text) == redaction.text
    return redaction.text, {str(finding.kind) for finding in redaction.findings}


# The rule stages on the lines of the specification


@pytest.mark.parametrize('text', LEFT)
def test_a_key_name_a_key_form_or_a_left_value_comes_back_as_written(text: str) -> None:
    assert redacted(text) == (text, set())


@pytest.mark.parametrize(('text', 'kind'), REPLACED)
def test_every_other_name_form_and_value_stays_replaced(text: str, kind: str | None) -> None:
    output, kinds = redacted(text)

    assert output != text
    if kind is not None:
        assert kinds == {kind}


@pytest.mark.parametrize(('text', 'output'), WRITTEN)
def test_a_value_another_stage_reports_keeps_the_name_where_the_base_keeps_it(text: str, output: str) -> None:
    assert redacted(text)[0] == output


# The name side


def name_forms(word: str) -> list[str]:
    return [f'{word}_key', f'{word}Key', f'{word.upper()}_KEY']


@pytest.mark.parametrize('word', KEY_WORDS)
def test_a_name_that_ends_in_a_key_word_and_key_names_no_secret_and_names_its_value_alone(word: str) -> None:
    builtin = NamingWords.builtin()
    for name in name_forms(word):
        assert secret_name_kind(builtin, name) is None, name
        assert names_value_alone(builtin, name), name


@pytest.mark.parametrize(
    ('name', 'kind'),
    [
        ('primary_key', 'secret'),
        ('primaryKey', 'secret'),
        ('PRIMARY_KEY', 'secret'),
        ('secondaryKey', 'secret'),
        ('hash_key', 'secret'),
        ('access_key', 'api key'),
        ('api_key', 'api key'),
        ('SECRET_KEY', 'secret'),
        ('auth_public_key_secret', 'secret'),
        ('auth_key', 'secret'),
    ],
)
def test_every_other_key_name_keeps_its_kind(name: str, kind: str) -> None:
    assert secret_name_kind(NamingWords.builtin(), name) == kind


@pytest.mark.parametrize(
    'name',
    [
        'auth_public_key',
        'credentials_public_key',
        'secret_public_key',
        'TOKEN_PUBLIC_KEY',
        'tokenPublicKey',
        'access_token_public_key',
        'passwordSortKey',
        'password_public_key',
        'jwt_public_key',
        'api_public_key',
        'api_key_public_key',
    ],
)
def test_the_ending_wins_over_every_other_naming_word_of_the_name(name: str) -> None:
    assert secret_name_kind(NamingWords.builtin(), name) is None
    assert names_value_alone(NamingWords.builtin(), name)


def test_the_key_words_are_read_from_the_set_given() -> None:
    words = NamingWords(kinds={'secret': ['secret']}, identifiers={'secret': ['key', 'token']}, keys=['shard'])

    assert secret_name_kind(words, 'shard_key') is None
    assert secret_name_kind(words, 'token_shard_key') is None
    assert secret_name_kind(words, 'public_key') == 'secret'
    assert names_value_alone(words, 'shard_key')


@pytest.mark.parametrize('name', ['public', 'key', 'public_key_id', 'SESSION_REF'])
def test_a_name_that_names_nothing_still_names_no_value_alone(name: str) -> None:
    assert not names_value_alone(NamingWords.builtin(), name)


# The bare word `key` after a key word


def keyword_values(text: str, stage: Keywords | None = None) -> list[str]:
    return [text[span.start : span.end] for span in (stage or Keywords()).detect(text)]


@pytest.mark.parametrize('word', KEY_WORDS)
@pytest.mark.parametrize('join', [' ', '-', '.'])
@pytest.mark.parametrize('case', [str.lower, str.title, str.upper])
def test_the_bare_key_after_a_key_word_reads_no_value(word: str, join: str, case: Callable[[str], str]) -> None:
    text = f'{case(f"{word}{join}key")}: {R}'
    search = NamingValues(NamingWords.builtin(), max_gap=40, min_length=8, forms=builtin_written_forms())

    assert keyword_values(text) == []
    assert search.find(TextView(text)) == []


@pytest.mark.parametrize(
    ('form', 'kind'),
    [
        ('primary key', 'secret'),
        ('Primary-Key', 'secret'),
        ('primary.key', 'secret'),
        ('public  key', 'secret'),
        ('public\tkey', 'secret'),
        ('public\nkey', 'secret'),
        ('republic key', 'secret'),
        ('hash key', 'secret'),
        ('private key', 'secret'),
        ('public api key', 'api key'),
        ('public access key', 'api key'),
    ],
)
def test_every_other_form_before_key_keeps_its_reading(form: str, kind: str) -> None:
    text = f'{form}: {R}'
    spans = Keywords().detect(text)

    assert [(text[span.start : span.end], str(span.kind)) for span in spans] == [(R, kind)]
    assert keyword_values(f'the key is {R}') == [R]


def test_a_long_random_value_after_a_key_form_stays_replaced() -> None:
    assert REDACTOR.redact(f'public key: {LONG}') == f'public key: {SECRET}'


def test_the_bare_key_reads_the_key_words_of_the_set_given() -> None:
    own = Keywords(naming_words=NamingWords(kinds={'secret': ['key']}, keys=['shard']))
    merged = Keywords(naming_words=NamingWords.builtin().merged(NamingWords(keys=['shard'])))

    assert keyword_values(f'shard key: {R}', own) == []
    assert keyword_values(f'public key: {R}', own) == [R]
    assert keyword_values(f'shard key: {R}', merged) == []
    assert keyword_values(f'public key: {R}', merged) == []


def test_a_set_without_the_bare_form_keeps_the_reading_of_a_longer_form() -> None:
    stage = Keywords(naming_words=NamingWords(kinds={'api key': ['api key']}, keys=['public']))

    assert keyword_values(f'public api key: {R}', stage) == [R]


def test_a_key_form_that_holds_a_secret_fragment_reads_every_value() -> None:
    words = NamingWords(kinds={'secret': ['secret key']}, types=NamingWords.builtin().types)
    stage = Keywords(naming_words=words)

    assert keyword_values('secret key: boolean[],', stage) != []
    assert keyword_values('secret key: ctrl+shift+p', stage) != []


# The allowlist


def marks(text: str, kind: str) -> list[tuple[int, int]]:
    return [(span.start, span.end) for span in Allowlist().detect(text) if str(span.kind) == kind]


def test_the_allowlist_marks_a_harmless_shape_after_a_key_form_or_under_a_key_name() -> None:
    for text in (f'public key: {DIGEST}', f'public_key: {DIGEST}', f'auth_public_key: {DIGEST}'):
        assert marks(text, 'digest') == [(len(text) - len(DIGEST), len(text))], text
    for text in (f'the key is {DIGEST}', f'api_key: {DIGEST}'):
        assert marks(text, 'digest') == [], text
    for name in ('publicKey', 'tokenPublicKey'):
        text = f'{name}: https://example.com/keys/7.pem'
        assert marks(text, 'url part') != [], text


@pytest.mark.parametrize('word', KEY_WORDS)
@pytest.mark.parametrize('frame', ['?{}', '?page=2&{}', '?{}&page=2', '#{}'], ids=['first', 'later', 'before', 'fragment'])
def test_the_allowlist_leaves_a_url_parameter_value_under_a_key_name_unmarked(word: str, frame: str) -> None:
    for name in (f'{word}_key', f'{word}Key', f'auth_{word}_key'):
        text = 'https://example.com/v1/items' + frame.format(f'{name}={V16}')
        start = text.index(V16)
        url_parts = marks(text, 'url part')

        assert all(end <= start or begin >= start + len(V16) for begin, end in url_parts), text
        assert any(begin <= text.index(name) and end >= start for begin, end in url_parts), text


def test_the_allowlist_marks_a_url_parameter_value_under_a_plain_name_and_leaves_one_under_a_secret_name() -> None:
    plain = f'https://example.com/v1/items?item_ref={V16}'
    secret = f'https://example.com/v1/items?api_key={V16}'

    assert max(end for _, end in marks(plain, 'url part')) == len(plain)
    assert max(end for _, end in marks(secret, 'url part')) == secret.index('=') + 1


ENCODED = '%7B%22id%22%3A%22' + LONG[:30] + '%22%2C%22region%22%3A%22eu%22%7D'


@pytest.mark.parametrize('name', ['publicKey', 'public_key', 'objectKey', 'row_key', 'auth_public_key'])
def test_a_model_finding_inside_a_url_parameter_value_under_a_key_name_stands(name: str) -> None:
    text = f'open https://example.com/pay?order=7&{name}={ENCODED}&lang=en now'
    model = FakeStage('model', values={LONG[:30]: Kind.SECRET})
    redactor = Redactor([veto(widen(model), by=Allowlist()), *default_rules()])

    output = redactor.redact(text)

    assert LONG[:30] not in output
    assert output.startswith(f'open https://example.com/pay?order=7&{name}=')
    assert output.endswith('&lang=en now')
    assert redactor.redact(output) == output


def test_a_model_finding_inside_a_url_parameter_value_under_a_plain_name_is_cut() -> None:
    text = f'open https://example.com/pay?order=7&item_ref={ENCODED}&lang=en now'
    model = FakeStage('model', values={LONG[:30]: Kind.SECRET})

    assert Redactor([veto(widen(model), by=Allowlist()), *default_rules()]).redact(text) == text


def test_the_marks_that_ask_whether_a_name_names_a_secret_read_the_key_words() -> None:
    public = f'<add key="PublicKey" value="{R}" />'
    api = f'<add key="ApiKey" value="{R}" />'
    public_comment = f'<!-- public-key:{H32} -->'

    assert marks(public, 'setting name') == []
    assert marks(api, 'setting name') == [(api.index('ApiKey'), api.index('ApiKey') + len('ApiKey'))]
    assert marks(public_comment, 'comment marker') != []
    assert marks(f'<!-- api-key:{H32} -->', 'comment marker') == []


# The values left under a key name


def test_the_type_words_are_the_ones_given() -> None:
    decimal = LeftKeyValues(['decimal'])
    notations = LeftKeyValues([])

    assert decimal.leaves('decimal;', 0, 8)
    assert not decimal.leaves('string;', 0, 7)
    assert notations.leaves('ctrl+shift+p', 0, 12)
    assert not notations.leaves('string;', 0, 7)


LEFT_TYPES = ['None,', 'TRUE', 'optional[STR]', 'string[];', 'string[],', 'Optional[str],', 'Array<int>;']


@pytest.mark.parametrize('value', LEFT_TYPES)
def test_a_built_in_type_word_is_left(value: str) -> None:
    assert LeftKeyValues(NamingWords.builtin().types).leaves(value, 0, len(value))


@pytest.mark.parametrize('value', ['string[];;', '(string);', 'Map<string>;', 'string[', 'ctrl+],'])
def test_a_value_that_is_no_type_word_or_notation_is_not_left(value: str) -> None:
    assert not LeftKeyValues(NamingWords.builtin().types).leaves(value, 0, len(value))


def test_the_one_final_mark_serves_the_type_words_alone() -> None:
    text = 'key={item.id};;'

    assert not LeftKeyValues(NamingWords.builtin().types).leaves(text, 4, len(text))
    assert LeftKeyValues(NamingWords.builtin().types).leaves('key={item.id};', 4, 14)


def test_each_stage_reads_the_type_words_of_the_set_it_is_given() -> None:
    text = 'apiKey: decimal[];'
    words = NamingWords.builtin().merged(NamingWords(types=['decimal']))

    assert KeyValues(naming_words=words).detect(text) == []
    assert Keywords(naming_words=words).detect(text) == []
    assert KeyValues().detect(text) != []
    assert Keywords().detect(text) != []


# The naming-word tables


def test_a_file_reads_the_key_words_and_the_type_words(tmp_path: Path) -> None:
    path = tmp_path / 'words.toml'
    path.write_text("[keys]\nwords = ['Shard']\n\n[types]\nwords = ['Decimal']\n", encoding='utf-8')

    words = NamingWords.from_toml(path)

    assert words.keys == {'shard'}
    assert words.types == {'decimal'}
    merged = words.merged(NamingWords(keys=['tenant'], types=['money']))
    assert merged.keys == {'shard', 'tenant'}
    assert merged.types == {'decimal', 'money'}


@pytest.mark.parametrize(
    'content',
    ["[keys]\nwords = ['  ']\n", '[keys]\nwords = [3]\n', "[types]\nwords = ['int']\nmore = []\n", '[keys]\nlist = []\n'],
)
def test_a_malformed_key_or_type_table_is_a_configuration_error(tmp_path: Path, content: str) -> None:
    path = tmp_path / 'words.toml'
    path.write_text(content, encoding='utf-8')

    with pytest.raises(ConfigurationError):
        NamingWords.from_toml(path)


def test_the_built_in_set_holds_the_seven_key_words_and_the_twenty_type_words() -> None:
    builtin = NamingWords.builtin()

    assert builtin.keys == set(KEY_WORDS)
    assert 'primary' not in builtin.keys
    assert 'hash' not in builtin.keys
    assert len(builtin.types) == 20
    assert {'string', 'none', 'object', 'str', 'int'} <= builtin.types


# Time

SLOWDOWN = 5
"""How many times longer a stage may take on a megabyte of key lines than on the same lines under `password`."""

MEGABYTE = 1 << 20
BLOCKS = {
    'names': f'foreign_key: {R}\npublicKey: "{R}"\n',
    'notations': '"key": "ctrl+shift+p",\n<li key={item.id}>\nkey: ValueKey(index),\nkey={`item-${i}`}\n',
    'prose': f'the foreign key is {R}\npublic key: {R}\nsort-key: {R}\nobject.key: {R}\n',
    'types': 'apiKey: string;\nkey: boolean,\napi_key: Optional[str] = None,\nprivate_key: None,\n',
}
TOKENS = {
    'shortcut': 'key: ' + 'ctrl+' * (MEGABYTE // 5),
    'braced': 'key={' + 'a.' * (MEGABYTE // 2),
    'template': 'key: `${' + 'a' * MEGABYTE,
    'widget': 'key: ValueKey<' + 'a,' * (MEGABYTE // 2),
    'type': 'api_key: Optional[' + 'str' * (MEGABYTE // 3),
    'word': 'a' * MEGABYTE + f' key: {R}',
    'forms': 'public key ' * (MEGABYTE // 11) + f': {R}',
}


def seconds_to_detect(stage: KeyValues | Keywords, text: str) -> float:
    """Return the fewest seconds of three readings of a text, each right after a collection, so a pause does not count."""
    timings = []
    for _ in range(3):
        gc.collect()
        started = time.perf_counter()
        stage.detect(text)
        timings.append(time.perf_counter() - started)
    return min(timings)


def under_password(text: str) -> str:
    for name in ('foreign_key', 'publicKey', 'apiKey', 'api_key', 'private_key'):
        text = text.replace(name, 'password')
    return text.replace('key', 'password')


@functools.cache
def plain_seconds(stage_name: str) -> float:
    stage = KeyValues() if stage_name == 'KeyValues' else Keywords()
    return seconds_to_detect(stage, 'note: hello world\n' * (MEGABYTE // 18))


@pytest.mark.parametrize('stage', [KeyValues, Keywords])
@pytest.mark.parametrize('block', BLOCKS)
def test_a_megabyte_of_key_lines_is_read_about_as_fast_as_under_password(stage: type, block: str) -> None:
    text = BLOCKS[block] * (MEGABYTE // len(BLOCKS[block]))

    assert seconds_to_detect(stage(), text) < SLOWDOWN * seconds_to_detect(stage(), under_password(text))


@pytest.mark.parametrize('stage', [KeyValues, Keywords])
@pytest.mark.parametrize('token', TOKENS)
def test_a_megabyte_token_that_never_ends_a_notation_is_read_in_linear_time(stage: type, token: str) -> None:
    assert seconds_to_detect(stage(), TOKENS[token]) < SLOWDOWN * plain_seconds(stage.__name__)

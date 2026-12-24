"""The benchmark's labeled cases, generated from a seed.

`generate(seed, size)` returns `size` cases. Case `i` takes its category from `TURNS` in turn and its
language from `LANGUAGES` once every category of a round has had a turn. `password-look-alike` has no
turn of its own: in each block of one round per language it takes the `identifier` turn of one round,
in a language that moves on from block to block, so it holds a third of those turns. Any size of at
least `len(LANGUAGES) ** 2` rounds therefore holds every category in every language. Each case draws
its randomness from its own `random.Random` seeded with the seed and its index, so a case never
depends on the size asked for or on the process, and a smaller set is always the start of a larger one.

A case writes one or more sentences from `vocab_en` or `vocab_ru`. A `mixed` case writes the
sentence of its category in one of the two languages, chosen at random, and an ordinary chat sentence
in the other, in random order, except a `long-message` case, whose chat sentences each take one of the
two languages at random and whose last sentence, the one holding the secret, takes the first. Every
secret comes from the seeded makers of `benchmark.synth`, and its offsets are recorded as the
template is filled, so the labels are exact by construction. The provider-token cases take the
built-in token shapes in turn, one per round, so a set of `len(TURNS)` times the number of shapes cases
holds a token of every shape. Only `password-look-alike` cases hold the Windows paths, joined
settings and versions with build data that `benchmark.synth` makes, harmless strings the opt-in
`PasswordShapes` stage reports unless a `;` in them starts a documented connection-string parameter.
"""

import base64
import random
import re
import uuid
from collections.abc import Callable
from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import dataclass
from types import ModuleType

from benchmark import synth
from benchmark import vocab_en
from benchmark import vocab_ru
from secret_redactor import DEFAULT_PLACEHOLDER
from secret_redactor import Kind
from secret_redactor.stages import TokenShape
from secret_redactor.stages import builtin_token_shapes

DEFAULT_SEED = 20261208
DEFAULT_SIZE = 2000

LANGUAGES = ('ru', 'en', 'mixed')

POSITIVE_CATEGORIES = (
    'named-password',
    'unnamed-password',
    'login-password',
    'human-password',
    'provider-token',
    'query-token',
    'url-userinfo',
    'connection-string',
    'env-block',
    'authorization-header',
    'curl-user',
    'curl-header',
    'private-key',
    'long-message',
)
"""The categories whose cases hold at least one secret."""

PASSWORD_LOOK_ALIKE = 'password-look-alike'
"""The category of the Windows paths, joined settings and build versions, which no other category holds."""

NEGATIVE_CATEGORIES = ('chat', 'identifier', 'naming-word', 'documentation', 'must-stay', PASSWORD_LOOK_ALIKE)
"""The categories whose cases hold no secret: ordinary sentences and look-alikes of secrets."""

CATEGORIES = POSITIVE_CATEGORIES + NEGATIVE_CATEGORIES

TEMPLATE_GROUPS = CATEGORIES
"""The template groups each vocabulary module defines: one per category."""

TURNS = tuple(category for category in CATEGORIES if category != PASSWORD_LOOK_ALIKE)
"""One round of turns: every category but `password-look-alike`, which takes some turns of `identifier`."""

LONG_MESSAGE_LENGTH = 3700
"""The length of the ordinary chat a long message writes before its last sentence, which holds the secret."""

type Secret = tuple[int, int, str]
"""A labeled secret: its start and end offsets in the text and its kind."""

_VOCABULARIES: dict[str, ModuleType] = {'en': vocab_en, 'ru': vocab_ru}
_SHAPES = builtin_token_shapes()
_JWT = next(shape for shape in _SHAPES if shape.id == 'jwt')
_PREFIXES = tuple(prefix for shape in _SHAPES for prefix in shape.prefixes)
_FIELD = re.compile(r'\{([a-z_0-9]+)\}')

_HOSTS = ('db.example.com', 'api.example.net', 'ci.example.org', 'files.example.com', 'git.example.net')
_USERS = ('admin', 'deploy', 'app', 'reader', 'ci-bot', 'reports')
_DATABASES = ('orders', 'billing', 'analytics', 'inventory')
_QUERY_NAMES = ('token', 'access_token', 'api_key', 'key', 'auth')
_QUERY_TAILS = ('lang=en', 'page=2', 'format=json', 'limit=50', 'sort=desc')
_TOKEN_VARIABLES = ('API_TOKEN', 'ACCESS_TOKEN', 'SERVICE_KEY', 'AUTH_TOKEN', 'SECRET_KEY')
_GLUED_PASSWORD_NAMES = ('DBPASSWORD', 'MYSQLPASSWORD', 'REDISPASSWORD', 'SMTPPASSWORD', 'rootpassword')
"""Setting names glued from words with no separator that end in `password`, as vendors document and people choose."""
_SHELL_MARKS = ';&|<>()#$'
"""The characters a password written unquoted on a shell or `.env` line cannot hold as typed."""
_URL_PATHS = ('api/v1/items', 'api/v2/orders', 'internal/health', 'reports/latest', 'v1/jobs')
_PACKAGES = ('fastgrid', 'tinyparse', 'quickcache', 'textflow', 'logbook')
_TEAMS = ('platform', 'payments', 'search', 'data')
_HEADER_NAMES = ('X-Request-Id', 'X-Correlation-Id', 'Content-Type', 'X-Api-Version', 'Accept-Language')
_FLAGS = ('--dry-run', '--verbose', '--output-dir', '--max-retries', '--no-cache')
_IDENTIFIERS = ('parse_config', 'tokenize_input', 'buildWheel', 'load-settings', 'retry_policy', 'renderTemplate')
_SETTINGS = ('LONG_SETTING_NAME', 'MAX_UPLOAD_SIZE_MB', 'WORKER_POOL_SIZE', 'REQUEST_TIMEOUT_SECONDS')
_SPACED_SETTINGS = ('timeout', 'retries', 'workers', 'max_connections', 'cache_ttl')
_SPACED_HEX_NAMES = (('commit', 40), ('sha', 40), ('build_id', 32))
_SPACED_VALUES = (
    'auth_token = get_token()',
    'password = input("Password: ")',
    'api_key = load_api_key()',
    'secret_name = "prod/db/main"',
    'secret_name = "staging/billing/reader"',
)
"""Harmless settings and code lines under a secret-naming name that the rules read as assignments.

They leave the calls, the quoted prompt of the `input` line and the store paths under `secret_name`
as written.
"""
_PATH_PARTS = ('srv', 'app', 'releases', 'config', 'shared', 'logs', 'current', 'workers', 'archive')
_DRIVE_FOLDERS = ('keys', '.ssh', '.aws', 'AppData', 'Downloads', 'secrets')
_DRIVE_FILES = ('sa.json', 'service-account.json', 'credentials', 'id_rsa', 'db_password.txt', 'client.key')
_EMAIL_NAMES = ('alerts', 'oncall', 'build-team', 'ops', 'release')
_DOC_PAGES = ('install', 'configuration', 'reference/cli', 'guides/deploy')
_DOC_ANCHORS = ('options', 'environment-variables', 'troubleshooting', 'limits')
_DOC_LABELS = ('the docs', 'the reference', 'this guide', 'the release notes')
_ACCOUNTS = ('ordersdata', 'reportstore', 'backupvault', 'eventsbus')

URL_MARKS = '/?#@'
"""The marks a password pasted as typed into a URL holds at least one of."""

_SEMICOLON_FORMS = (
    'Server={host};Database={db};User Id={user};Password={secret}',
    'Host={host};Port=5432;Database={db};Username={user};Password={secret}',
    'Server={host};Port=3306;Database={db};Uid={user};Pwd={secret}',
    'Data Source={host};Initial Catalog={db};User ID={user};Password={secret}',
    'Driver={ODBC Driver 18 for SQL Server};Server=tcp:{host},1433;Database={db};Uid={user};Pwd={secret}',
    'Data Source={host};User ID={user};User Password={secret};Pooling=true',
)
"""The connection-string forms whose parameters a `;` separates; a final `;` is optional except in ODBC."""

_JDBC_PARAMETERS = 'jdbc:sqlserver://{host}:1433;databaseName={db};user={user};password={secret}{tail}'
_JDBC_QUERIES = (
    'jdbc:postgresql://{host}:5432/{db}?user={user}&password={secret}{tail}',
    'jdbc:mysql://{host}:3306/{db}?user={user}&password={secret}{tail}',
)
_OTHER_FORMS = (
    '{host}:6380,password={secret},ssl=True,abortConnect=False',
    'host={host} port=5432 dbname={db} user={user} password={secret}{tail}',
    'DefaultEndpointsProtocol=https;AccountName={account};AccountKey={secret};EndpointSuffix=core.example.net',
    'Endpoint=sb://{account}.servicebus.example.net/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey={secret}',
    _JDBC_PARAMETERS,
    *_JDBC_QUERIES,
)
"""The other vendor forms: comma-separated after a host and port, space-separated, a storage account
key, a key after a first parameter whose value is a URL, and JDBC URLs with the parameters after the
host or in the query."""

_TAILS = {
    _JDBC_PARAMETERS: ('', ';', ';encrypt=true'),
    _JDBC_QUERIES[0]: ('', '&ssl=true'),
    _JDBC_QUERIES[1]: ('', '&useSSL=true'),
}
"""What may follow the password of a JDBC form: nothing, a final `;` or a later parameter."""

_FORBIDDEN = {_JDBC_PARAMETERS: ';{}', **dict.fromkeys(_JDBC_QUERIES, '&#%+;')}
"""The characters a password of a JDBC form never holds, because the form cannot hold them unescaped."""


@dataclass(frozen=True, slots=True)
class Case:
    """One labeled text of the benchmark.

    Attributes:
        id: A name unique within the generated set.
        language: `ru`, `en` or `mixed`.
        category: One of `CATEGORIES`.
        text: The text.
        secrets: The secrets in the text, sorted by start, as start offset, end offset and kind; empty
            for a negative case.
    """

    id: str
    language: str
    category: str
    text: str
    secrets: list[Secret]


@dataclass(frozen=True, slots=True)
class Piece:
    """A run of text together with the secrets inside it.

    Attributes:
        text: The text.
        secrets: The secrets, with offsets into `text`.
    """

    text: str
    secrets: tuple[Secret, ...] = ()


type Value = str | Piece
type Maker = Callable[[random.Random], Value]


def fill(template: str, values: Mapping[str, Value]) -> Piece:
    """Fill a template's fields, recording where the secrets of the filled values land.

    Args:
        template: Text naming fields in braces, such as `password: {secret}`.
        values: The value of each field; a `Piece` brings its secrets along.

    Returns:
        The filled text and its secrets.

    Raises:
        KeyError: When the template names a field `values` does not hold.
    """
    parts: list[Piece] = []
    position = 0
    for match in _FIELD.finditer(template):
        parts.append(Piece(template[position : match.start()]))
        name = match.group(1)
        if name not in values:
            raise KeyError(f'the template names the unknown field {name}')
        value = values[name]
        parts.append(value if isinstance(value, Piece) else Piece(value))
        position = match.end()
    parts.append(Piece(template[position:]))
    return join(parts, '')


def join(pieces: Sequence[Piece], separator: str) -> Piece:
    """Join pieces with a separator, shifting each piece's secrets to their place in the result.

    Args:
        pieces: The pieces, in order.
        separator: The text between two pieces.

    Returns:
        The joined text and all secrets.
    """
    texts: list[str] = []
    secrets: list[Secret] = []
    position = 0
    for index, piece in enumerate(pieces):
        if index:
            texts.append(separator)
            position += len(separator)
        texts.append(piece.text)
        secrets.extend((start + position, end + position, kind) for start, end, kind in piece.secrets)
        position += len(piece.text)
    return Piece(''.join(texts), tuple(secrets))


def _secret(value: str, kind: str) -> Piece:
    return Piece(value, ((0, len(value), str(kind)),))


def _password(low: int, high: int) -> Callable[[random.Random], Piece]:
    def make(rng: random.Random) -> Piece:
        return _secret(synth.make_password(rng, rng.randint(low, high)), Kind.PASSWORD)

    return make


def _token(rng: random.Random) -> Piece:
    shape = rng.choice(_SHAPES)
    return _secret(synth.make_token(shape, rng), shape.kind)


def _token_of(shape: TokenShape) -> Maker:
    def make(rng: random.Random) -> Piece:
        return _secret(synth.make_token(shape, rng), shape.kind)

    return make


def _human_password(rng: random.Random) -> Piece:
    return _secret(synth.make_human_password(rng), Kind.PASSWORD)


def _private_key(rng: random.Random) -> Piece:
    return _secret(synth.make_pem_block(rng, rng.choice(synth.PEM_LABELS)), Kind.PRIVATE_KEY)


def _bearer_value(rng: random.Random) -> Piece:
    if rng.random() < 0.5:
        return _secret(synth.make_token(_JWT, rng), _JWT.kind)
    return _secret(synth.random_string(rng, synth.WORD_DASH, rng.randint(32, 64)), Kind.TOKEN)


def _query_url(rng: random.Random) -> Piece:
    if rng.random() < 0.5:
        value = _token(rng)
    else:
        value = _secret(synth.random_string(rng, synth.ALNUM, rng.randint(32, 48)), Kind.TOKEN)
    placed = synth.make_query_url(rng, rng.choice(_QUERY_NAMES), value.text)
    kind = value.secrets[0][2]
    return Piece(f'{placed.text}&{rng.choice(_QUERY_TAILS)}', ((placed.start, placed.end, kind),))


def _credential_url(rng: random.Random) -> Piece:
    password = synth.make_password(rng, rng.randint(8, 24))
    if rng.random() < 0.5:
        placed = synth.make_credential_url(rng, password)
    else:
        if not set(password) & set(URL_MARKS):
            at = rng.randrange(1, len(password))
            password = password[:at] + rng.choice(URL_MARKS) + password[at:]
        placed = synth.make_credential_url(rng, password, percent_encode=False)
    return Piece(placed.text, ((placed.start, placed.end, str(Kind.PASSWORD)),))


def _form_password(rng: random.Random, forbidden: str) -> Piece:
    while True:
        password = synth.make_password(rng, rng.randint(10, 24))
        if not set(password) & set(forbidden):
            return _secret(password, Kind.PASSWORD)


def _base64_key(rng: random.Random, size: int) -> Piece:
    return _secret(base64.b64encode(rng.randbytes(size)).decode('ascii'), Kind.API_KEY)


def _quoted(value: Value, opening: str, closing: str) -> Value:
    text = value.text if isinstance(value, Piece) else value
    if ';' not in text:
        return value
    return join((Piece(opening), value if isinstance(value, Piece) else Piece(value), Piece(closing)), '')


def _semicolon_form(rng: random.Random, form: str, value: Value, *, final: bool) -> Piece:
    odbc = form.startswith('Driver=')
    values: dict[str, Value] = {
        'host': rng.choice(_HOSTS),
        'db': rng.choice(_DATABASES),
        'user': rng.choice(_USERS),
        'secret': _quoted(value, '{', '}') if odbc else _quoted(value, '"', '"'),
    }
    return fill(form + (';' if final or odbc else ''), values)


def _other_form(rng: random.Random, form: str) -> Piece:
    values: dict[str, Value] = {
        'host': rng.choice(_HOSTS),
        'db': rng.choice(_DATABASES),
        'user': rng.choice(_USERS),
        'account': rng.choice(_ACCOUNTS),
        'tail': rng.choice(_TAILS.get(form, ('', ' sslmode=require', ' connect_timeout=10'))),
    }
    if 'AccountKey=' in form:
        values['secret'] = _base64_key(rng, 64)
    elif 'SharedAccessKey=' in form:
        values['secret'] = _base64_key(rng, 32)
    else:
        values['secret'] = _form_password(rng, _FORBIDDEN.get(form, ',' if form.startswith('{host}:') else ''))
    return fill(form, values)


def _connection_string(rng: random.Random) -> Piece:
    form = rng.choice(_SEMICOLON_FORMS + _OTHER_FORMS)
    if form in _OTHER_FORMS:
        return _other_form(rng, form)
    return _semicolon_form(rng, form, _form_password(rng, '{}'), final=rng.random() < 0.5)


def _template_connection_string(rng: random.Random) -> Piece:
    return _semicolon_form(rng, rng.choice(_SEMICOLON_FORMS), synth.make_template_value(rng), final=True)


def _env_block(rng: random.Random) -> Piece:
    values: dict[str, Value] = {
        'host': rng.choice(_HOSTS),
        'user': rng.choice(_USERS),
        'secret': _password(12, 28)(rng),
        'variable': rng.choice(_TOKEN_VARIABLES),
        'token': _token(rng),
    }
    form = rng.randrange(3)
    lines: tuple[str, ...]
    if form == 0:
        lines = ('DB_HOST={host}', 'DB_USER={user}', "DB_PASSWORD='{secret}'", '{variable}={token}', 'LOG_LEVEL=info')
    elif form == 1:
        values['secret'] = _form_password(rng, _SHELL_MARKS)
        values['db'] = rng.choice(_DATABASES)
        values['glued'] = rng.choice(_GLUED_PASSWORD_NAMES)
        if rng.random() < 0.5:
            lines = ('export {variable}={token}', 'PGPASSWORD={secret} psql -h {host} -U {user} {db}')
        else:
            lines = ('DB_HOST={host}', '{glued}={secret}', '{variable}={token}')
    else:
        values['variable'] = str(values['variable']).lower()
        lines = ('[database]', 'host = {host}', 'user = {user}', 'db_password = "{secret}"', '{variable} = {token}')
    return fill('\n'.join(lines), values)


def _header(rng: random.Random) -> Piece:
    form = rng.randrange(4)
    if form == 0:
        return fill('Authorization: Bearer {secret}', {'secret': _bearer_value(rng)})
    if form == 1:
        credentials = f'{rng.choice(_USERS)}:{synth.make_password(rng, rng.randint(10, 20))}'
        encoded = base64.b64encode(credentials.encode()).decode('ascii')
        return fill('Authorization: Basic {secret}', {'secret': _secret(encoded, Kind.PASSWORD)})
    if form == 2:
        key = synth.random_string(rng, synth.ALNUM, rng.randint(32, 40))
        return fill('X-Api-Key: {secret}', {'secret': _secret(key, Kind.API_KEY)})
    return fill('Authorization: token {secret}', {'secret': _token(rng)})


def _curl_user(rng: random.Random) -> Piece:
    values: dict[str, Value] = {
        'user': rng.choice(_USERS),
        'secret': _password(8, 24)(rng),
        'host': rng.choice(_HOSTS),
        'path': rng.choice(_URL_PATHS),
    }
    return fill("curl -u '{user}:{secret}' https://{host}/{path}", values)


def _curl_header(rng: random.Random) -> Piece:
    header = _header(rng)
    quote = '"' if rng.random() < 0.5 else "'"
    url = f' https://{rng.choice(_HOSTS)}/{rng.choice(_URL_PATHS)}'
    return join((Piece(f'curl -s -H {quote}'), header, Piece(f'{quote}{url}')), '')


def _version(rng: random.Random) -> str:
    return f'{rng.randint(0, 9)}.{rng.randint(0, 30)}.{rng.randint(0, 20)}'


def _link(rng: random.Random) -> str:
    page = rng.choice(_DOC_PAGES)
    return f'[{rng.choice(_DOC_LABELS)}](https://docs.example.org/{page}#{rng.choice(_DOC_ANCHORS)})'


def _address(rng: random.Random) -> str:
    network = rng.choice(('192.0.2', '198.51.100', '203.0.113'))
    return f'{network}.{rng.randint(1, 254)}:{rng.randint(1024, 65535)}'


def _email(rng: random.Random) -> str:
    name = rng.choice(_EMAIL_NAMES)
    digits = str(rng.randint(1, 99)) if rng.random() < 0.5 else ''
    return f'{name}{digits}@example.{rng.choice(("com", "net", "org"))}'


def _path(rng: random.Random) -> str:
    parts = rng.sample(_PATH_PARTS, rng.randint(4, 7))
    return '/' + '/'.join(parts) + f'/{rng.choice(_PACKAGES)}-{rng.randint(1, 30)}.log'


def _windows_log_path(rng: random.Random) -> str:
    """Make a long Windows path to a log file, the twin of `_path` on a drive, such as `D:\\srv\\app\\logs\\textflow-7.log`.

    Its folder and file names are lowercase, so the path does not mix the four character classes of
    a password.

    Returns:
        A path on drive `C:`, `D:` or `E:`, its parts joined by `\\`, whose file name holds a number.
    """
    parts = rng.sample(_PATH_PARTS, rng.randint(4, 7))
    return f'{rng.choice("CDE")}:\\' + '\\'.join(parts) + f'\\{rng.choice(_PACKAGES)}-{rng.randint(1, 30)}.log'


def _spaced_hex(rng: random.Random) -> str:
    name, length = rng.choice(_SPACED_HEX_NAMES)
    return f'{name} = {synth.make_hex(rng, length)}'


def _work_dir(rng: random.Random) -> str:
    form = rng.randrange(4)
    if form == 0:
        return f'~/projects/{rng.choice(_PACKAGES)}'
    if form == 1:
        return f'./{rng.choice(("build", "dist", "out"))}'
    return '/' + '/'.join(rng.sample(_PATH_PARTS, rng.randint(2, 5)))


def _drive_path(rng: random.Random) -> str:
    """Make a Windows drive path to a key or credentials file, such as `C:\\Users\\deploy\\keys\\sa.json`.

    The path holds no digit, so it does not mix the four character classes of a password.

    Returns:
        A path on drive `C:`, `D:` or `E:`, its parts joined by `\\` or by `/`.
    """
    separator = rng.choice('\\/')
    parts = (f'Users{separator}{rng.choice(_USERS)}', rng.choice(_DRIVE_FOLDERS), rng.choice(_DRIVE_FILES))
    return f'{rng.choice("CDE")}:{separator}{separator.join(parts)}'


def _uuid(rng: random.Random) -> str:
    return str(uuid.UUID(bytes=rng.randbytes(16), version=4))


def _placeholder(rng: random.Random) -> str:
    return DEFAULT_PLACEHOLDER.render(rng.choice(list(Kind)).value, rng.randint(1, 3))


_COMMON: dict[str, Maker] = {
    'version': _version,
    'number': lambda rng: str(rng.randint(2, 500)),
    'host': lambda rng: rng.choice(_HOSTS),
    'user': lambda rng: rng.choice(_USERS),
}

_IDENTIFIER_VALUES: dict[str, Maker] = {
    'commit': lambda rng: synth.make_hex(rng, 40),
    'short_sha': lambda rng: synth.make_hex(rng, 7),
    'digest': lambda rng: f'sha256:{synth.make_hex(rng, 64)}',
    'uuid': _uuid,
    'wheel': lambda rng: f'{rng.choice(_PACKAGES)}-{_version(rng)}-py3-none-any.whl',
    'link': _link,
    'header_name': lambda rng: rng.choice(_HEADER_NAMES),
    'semver': _version,
    'address': _address,
    'email': _email,
    'path': _path,
    'windows_log_path': _windows_log_path,
    'image': lambda rng: f'registry.example.com/{rng.choice(_TEAMS)}/{rng.choice(_PACKAGES)}:{_version(rng)}',
    'setting': lambda rng: f'{rng.choice(_SETTINGS)}={rng.randint(2, 500)}',
    'spaced_setting': lambda rng: f'{rng.choice(_SPACED_SETTINGS)} = {rng.randint(2, 500)}',
    'spaced_hex': _spaced_hex,
    'spaced_value': lambda rng: rng.choice(_SPACED_VALUES),
    'work_dir': _work_dir,
    'drive_path': _drive_path,
    'flag': lambda rng: rng.choice(_FLAGS),
    'identifier': lambda rng: rng.choice(_IDENTIFIERS),
    'doc_target': synth.make_document_target,
    'image_target': synth.make_image_target,
    'file_name': synth.make_versioned_file_name,
    'branch': synth.make_branch_name,
    'source_path': synth.make_source_path,
    'constant': synth.make_constant_name,
}

_PASSWORD_LOOK_ALIKE_VALUES: dict[str, Maker] = {
    'windows_path': synth.make_windows_path,
    'joined_settings': synth.make_joined_settings,
    'build_version': synth.make_build_version,
}
"""The makers of harmless strings that mix lowercase and uppercase letters, a digit and punctuation."""

_GROUP_VALUES: dict[str, dict[str, Maker]] = {
    'named-password': {'secret': _password(8, 32)},
    'unnamed-password': {'secret': _password(8, 24)},
    'login-password': {'secret': _password(8, 24)},
    'human-password': {'secret': _human_password},
    'provider-token': {},
    'query-token': {'url': _query_url},
    'url-userinfo': {'url': _credential_url},
    'connection-string': {'conn': _connection_string},
    'env-block': {'env_block': _env_block},
    'authorization-header': {'header': _header},
    'curl-user': {'command': _curl_user},
    'curl-header': {'command': _curl_header},
    'private-key': {'secret': _private_key},
    'long-message': {'secret': _password(8, 32)},
    'chat': {},
    'identifier': _IDENTIFIER_VALUES,
    'naming-word': {'tracker_key': synth.make_tracker_key, 'template_conn': _template_connection_string},
    'documentation': _IDENTIFIER_VALUES,
    'must-stay': {
        'package_url': synth.make_package_url,
        'signed_url': synth.make_signed_url,
        'prefix': lambda rng: rng.choice(_PREFIXES),
        'placeholder': _placeholder,
    },
    PASSWORD_LOOK_ALIKE: _PASSWORD_LOOK_ALIKE_VALUES,
}


def _makers(group: str, index: int) -> dict[str, Maker]:
    """Return the value makers of a template group for the case at an index.

    A provider-token case takes its token shape from the built-in shapes in turn, one per round of
    turns, so every shape gets cases.
    """
    makers = {**_COMMON, **_GROUP_VALUES[group]}
    if group == 'provider-token':
        makers['secret'] = _token_of(_SHAPES[index // len(TURNS) % len(_SHAPES)])
    return makers


def _category_and_language(index: int) -> tuple[str, str]:
    """Return the category and the language of the case at an index.

    The cases take the categories of `TURNS` in turn, and the language changes after each round. The
    rounds form blocks of one round per language, and in each block `password-look-alike` takes the
    `identifier` turn of one round, whose language moves on from block to block, so the category
    reaches every language and takes a third of the `identifier` turns.

    Args:
        index: The index of the case.

    Returns:
        The category and the language.
    """
    round_number, turn = divmod(index, len(TURNS))
    block, position = divmod(round_number, len(LANGUAGES))
    category = TURNS[turn]
    if category == 'identifier' and position == block % len(LANGUAGES):
        category = PASSWORD_LOOK_ALIKE
    return category, LANGUAGES[position]


VALUE_FIELDS: dict[str, frozenset[str]] = {group: frozenset(_makers(group, 0)) for group in TEMPLATE_GROUPS}
"""The fields `generate` fills in each template group, besides the word fields of the vocabulary."""


def _sentence(rng: random.Random, vocabulary: ModuleType, group: str, index: int) -> Piece:
    template: str = rng.choice(vocabulary.TEMPLATES[group])
    words: dict[str, tuple[str, ...]] = vocabulary.WORDS
    makers = _makers(group, index)
    values: dict[str, Value] = {}
    for name in dict.fromkeys(_FIELD.findall(template)):
        values[name] = rng.choice(words[name]) if name in words else makers[name](rng)
    return fill(template, values)


def _long_message(rng: random.Random, vocabularies: Sequence[ModuleType], index: int) -> Piece:
    sentences: list[Piece] = []
    length = 0
    while length < LONG_MESSAGE_LENGTH:
        sentence = _sentence(rng, rng.choice(vocabularies), 'chat', index)
        sentences.append(sentence)
        length += len(sentence.text) + 1
    sentences.append(_sentence(rng, vocabularies[0], 'long-message', index))
    return join(sentences, ' ')


def _case(seed: int, index: int) -> Case:
    rng = random.Random(f'{seed}:{index}')
    category, language = _category_and_language(index)
    if language == 'mixed':
        first = rng.choice(('en', 'ru'))
        vocabularies = [_VOCABULARIES[first], _VOCABULARIES['ru' if first == 'en' else 'en']]
    else:
        vocabularies = [_VOCABULARIES[language]]
    if category == 'long-message':
        piece = _long_message(rng, vocabularies, index)
    else:
        piece = _sentence(rng, vocabularies[0], category, index)
        if language == 'mixed':
            other = _sentence(rng, vocabularies[1], 'chat', index)
            piece = join((piece, other) if rng.random() < 0.5 else (other, piece), rng.choice((' ', '\n')))
    return Case(f'{category}-{language}-{index:05d}', language, category, piece.text, list(piece.secrets))


def generate(seed: int = DEFAULT_SEED, size: int = DEFAULT_SIZE) -> list[Case]:
    """Generate the benchmark's labeled cases.

    Args:
        seed: The seed every case derives its randomness from.
        size: The number of cases.

    Returns:
        The cases, in index order.
    """
    return [_case(seed, index) for index in range(size)]

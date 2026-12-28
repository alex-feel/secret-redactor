"""Seeded makers of secret-shaped and harmless strings, for the benchmark and the test suite.

Every maker draws its randomness only from the `random.Random` it is given, so one seed always gives
the same strings. Nothing here is a real secret, and the module holds no string shaped like a provider
token: a token is assembled at run time from a prefix that the token shape itself declares and a random
body built by the recipe of that shape.
"""

import base64
import random
import string
from collections.abc import Mapping
from dataclasses import dataclass
from typing import NamedTuple
from urllib.parse import quote

from secret_redactor.stages import TokenShape

DIGITS = string.digits
LETTERS = string.ascii_letters
UPPER = string.ascii_uppercase
LOWER_HEX = '0123456789abcdef'
ALNUM = LETTERS + DIGITS
LOWER_ALNUM = string.ascii_lowercase + DIGITS
WORD = ALNUM + '_'
WORD_DASH = WORD + '-'
BASE64 = ALNUM + '+/'
BASE32 = UPPER + '234567'
BECH32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'.upper()

PASSWORD_SYMBOLS = '!#$%&()*+,-./:;<=>?@[]^_{|}~'
"""The punctuation a generated password draws from: printable ASCII punctuation except quotes,
backticks and backslashes, which would end a token in text."""

COUNTED_SYMBOLS = ''.join(symbol for symbol in PASSWORD_SYMBOLS if symbol not in '.-_/:#@')
"""The punctuation a generated password always holds at least one of: the symbols other than those
that also occur in paths, flags, addresses and anchors."""

PASSWORD_ALPHABET = ALNUM + PASSWORD_SYMBOLS

PEM_LABELS = ('PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY', 'OPENSSH PRIVATE KEY', 'ENCRYPTED PRIVATE KEY')
"""Common armor labels of private key blocks."""

_PEM_BODY_BYTES = {
    'PRIVATE KEY': 1218,
    'RSA PRIVATE KEY': 1192,
    'EC PRIVATE KEY': 121,
    'OPENSSH PRIVATE KEY': 399,
    'ENCRYPTED PRIVATE KEY': 1298,
}

_HUMAN_WORDS = (
    'autumn',
    'blue',
    'castle',
    'dolphin',
    'garden',
    'harbor',
    'meadow',
    'orange',
    'pepper',
    'river',
    'rocket',
    'silver',
    'summer',
    'thunder',
    'violet',
    'winter',
)

_HOSTS = ('db.example.com', 'cache.example.net', 'queue.example.org', 'api.example.com', 'files.example.net')
_URL_SCHEMES = ('https', 'postgresql', 'mysql', 'redis', 'amqp', 'mongodb')
_USERS = ('admin', 'app', 'deploy', 'reader', 'service', 'worker')
_PATH_WORDS = ('api', 'v1', 'v2', 'items', 'orders', 'reports', 'exports', 'users', 'jobs')
_PACKAGE_NAMES = ('fastgrid', 'tinyparse', 'quickcache', 'textflow', 'logbook')
_DOCUMENTS = ('report.pdf', 'export.csv', 'backup.tar.gz', 'invoice.pdf', 'archive.zip')
_DOC_DIRECTORIES = ('docs', 'docs/operations', 'docs/guides', 'handbook', 'runbooks/storage')
_DOC_FILES = ('deploy.md', 'rollback.md', 'caching.md', 'on-call.md', 'release-process.md', 'monitoring.md')
_IMAGE_FILES = ('images/architecture.png', 'img/request-flow.svg', 'assets/dashboard-overview.png')
_ANCHOR_WORDS = (
    'rolling',
    'back',
    'a',
    'failed',
    'release',
    'on',
    'staging',
    'how',
    'retries',
    'are',
    'scheduled',
    'cache',
    'warmup',
    'after',
    'checking',
    'the',
    'queue',
    'depth',
    'before',
    'scaling',
    'workers',
    'dark',
    'mode',
)
_NAME_WORDS = ('retry', 'timeouts', 'invoice', 'export', 'cache', 'warmup', 'queue', 'metrics', 'billing', 'search')
_BRANCH_KINDS = ('feature', 'fix', 'bugfix', 'chore', 'release')
_SOURCE_ROOTS = ('src', 'services', 'internal', 'lib', 'app')
_SOURCE_SUFFIXES = ('.py', '.go', '.ts', '_test.go', '.spec.ts')
_ARCHIVE_FORMS = ('{name}-{version}-linux-x86_64.tar.gz', '{name}_{version}_amd64.deb', 'release-notes-{version}-rc{n}.md')
_CONSTANTS = (
    'MAX_RETRY_COUNT_V{n}',
    'HTTP{n}_MAX_CONCURRENT_STREAMS',
    'S3_UPLOAD_PART_SIZE_MB',
    'OAUTH{n}_REDIRECT_PATH',
    'SCHEMA_VERSION_{n}',
)
_TRACKER_PROJECTS = ('OPS', 'PLAT', 'INFRA', 'WEB', 'DATA')
_DRIVES = 'CDEFG'
_PATH_WORDS_CAPITALIZED = ('Builds', 'Release', 'Agent', 'Projects', 'Deploy', 'Staging', 'Files', 'Shared', 'Tools')
_PATH_WORDS_LOWER = ('out', 'bin', 'logs', 'artifacts', 'publish', 'cache')
_SETTING_PAIRS = (
    ('width', 'Height'),
    ('rows', 'Columns'),
    ('retries', 'Timeout'),
    ('min', 'Max'),
    ('top', 'Left'),
    ('page', 'PageSize'),
)
_SETTING_JOINS = ';,&+'
_VERSION_NAMES = ('Version', 'AppVersion', 'Release', 'FileVersion')
_BUILD_WORDS = ('Build', 'Rev', 'Commit', 'Ci')
_TEMPLATE_VALUES = (
    '<password>',
    '<your password>',
    '{password}',
    '{db_password}',
    '${DB_PASSWORD}',
    '{{ db_password }}',
    '%DB_PASSWORD%',
    'YOUR_PASSWORD',
    '***',
)


@dataclass(frozen=True, slots=True)
class Run:
    """A random run of characters in a token recipe.

    Attributes:
        alphabet: The characters to draw from.
        low: The shortest length.
        high: The longest length; equal to `low` when omitted.
    """

    alphabet: str
    low: int
    high: int | None = None


@dataclass(frozen=True, slots=True)
class Choice:
    """One of several literal pieces in a token recipe.

    Attributes:
        options: The pieces to choose from.
    """

    options: tuple[str, ...]


type Part = str | Run | Choice
type Recipe = tuple[Part, ...] | Mapping[str, tuple[Part, ...]]
"""The parts that follow a token's prefix: the same for every prefix, or one tuple per prefix."""


class Placed(NamedTuple):
    """A made text and where the secret inside it lies.

    Attributes:
        text: The text.
        start: The offset of the secret's first character.
        end: The offset just past the secret's last character.
    """

    text: str
    start: int
    end: int


_WORD_DASH_20 = (Run(WORD_DASH, 20),)
_SK_BODY = (Run(WORD_DASH, 93), 'AA')
_LOWER_UUID = (
    Run(LOWER_HEX, 8),
    '-',
    Run(LOWER_HEX, 4),
    '-',
    Run(LOWER_HEX, 4),
    '-',
    Run(LOWER_HEX, 4),
    '-',
    Run(LOWER_HEX, 12),
)
_LOWER_UUID_V4 = (
    Run(LOWER_HEX, 8),
    '-',
    Run(LOWER_HEX, 4),
    '-4',
    Run(LOWER_HEX, 3),
    '-',
    Run(LOWER_HEX, 4),
    '-',
    Run(LOWER_HEX, 12),
)

RECIPES: dict[str, Recipe] = {
    'aws-access-token': {
        'A3T': (Run(UPPER + DIGITS, 1), Run(BASE32, 16)),
        'AKIA': (Run(BASE32, 16),),
        'ASIA': (Run(BASE32, 16),),
        'ABIA': (Run(BASE32, 16),),
        'ACCA': (Run(BASE32, 16),),
    },
    'github-pat': (Run(ALNUM, 36),),
    'github-oauth': (Run(ALNUM, 36),),
    'github-app-token': (Run(ALNUM, 36),),
    'github-refresh-token': (Run(ALNUM, 36),),
    'github-fine-grained-pat': (Run(ALNUM, 22), '_', Run(ALNUM, 59)),
    'gitlab-pat': _WORD_DASH_20,
    'gitlab-pat-routable': (Run(WORD_DASH, 27, 40), '.', Run(LOWER_ALNUM, 9)),
    'gitlab-ptt': (Run(LOWER_HEX, 40),),
    'gitlab-rrt': _WORD_DASH_20,
    'gitlab-deploy-token': _WORD_DASH_20,
    'gitlab-cicd-job-token': (Run(ALNUM, 1, 5), '_', Run(WORD_DASH, 20)),
    'gitlab-runner-authentication-token': _WORD_DASH_20,
    'gitlab-runner-authentication-token-routable': (
        't',
        Run(DIGITS, 1),
        '_',
        Run(WORD_DASH, 27, 40),
        '.',
        Run(LOWER_ALNUM, 9),
    ),
    'gitlab-feed-token': _WORD_DASH_20,
    'gitlab-incoming-mail-token': (Run(WORD_DASH, 25),),
    'gitlab-scim-token': _WORD_DASH_20,
    'gitlab-kubernetes-agent-token': (Run(WORD_DASH, 50),),
    'slack-bot-token': (Run(DIGITS, 10, 13), '-', Run(DIGITS, 10, 13), '-', Run(ALNUM, 24)),
    'slack-user-token': (Run(DIGITS, 10, 13), '-', Run(DIGITS, 10, 13), '-', Run(DIGITS, 10, 13), '-', Run(LOWER_HEX, 32)),
    'slack-app-token': (Run(DIGITS, 1), '-', Run(UPPER + DIGITS, 11), '-', Run(DIGITS, 13), '-', Run(LOWER_HEX, 64)),
    'slack-webhook-url': (
        Choice(('services', 'workflows', 'triggers')),
        '/T',
        Run(UPPER + DIGITS, 10),
        '/B',
        Run(UPPER + DIGITS, 10),
        '/',
        Run(ALNUM, 24),
    ),
    'discord-webhook-url': (Choice(('webhooks/', 'v10/webhooks/')), Run(DIGITS, 17, 20), '/', Run(WORD_DASH, 68)),
    'stripe-access-token': (Choice(('test', 'live', 'prod')), '_', Run(ALNUM, 24, 99)),
    'openai-api-key': (Choice(('proj', 'svcacct', 'admin')), '-', Run(WORD_DASH, 58), 'T3BlbkFJ', Run(WORD_DASH, 58)),
    'anthropic-api-key': _SK_BODY,
    'anthropic-admin-api-key': _SK_BODY,
    'gcp-api-key': (Run(WORD_DASH, 35),),
    'npm-access-token': (Run(LOWER_ALNUM, 36),),
    'pypi-upload-token': (Run(WORD_DASH, 60, 180),),
    'sendgrid-api-token': (Run(WORD_DASH, 22), '.', Run(WORD_DASH, 43)),
    'twilio-api-key': (Run(LOWER_HEX, 32),),
    'huggingface-access-token': (Run(LETTERS, 34),),
    'huggingface-organization-api-token': (Run(LETTERS, 34),),
    'digitalocean-pat': (Run(LOWER_HEX, 64),),
    'digitalocean-access-token': (Run(LOWER_HEX, 64),),
    'databricks-api-token': (Run(LOWER_HEX, 32),),
    'notion-api-token': (Run(DIGITS, 11), Run(ALNUM, 35)),
    'linear-api-key': (Run(LOWER_ALNUM, 40),),
    'sentry-user-token': (Run(LOWER_HEX, 64),),
    'sentry-org-token': (
        Run(BASE64, 10, 40),
        Choice(('LCJyZWdpb25fdXJs', 'InJlZ2lvbl91cmwi', 'cmVnaW9uX3VybCI6')),
        Run(BASE64, 10, 60),
        Choice(('', '=', '==')),
        '_',
        Run(BASE64, 43),
    ),
    'shopify-access-token': (Run(LOWER_HEX, 32),),
    'shopify-shared-secret': (Run(LOWER_HEX, 32),),
    'square-access-token': (Run(WORD_DASH, 22, 60),),
    'heroku-api-key-v2': (Run(WORD_DASH, 58),),
    'azure-ad-client-secret': (Run(ALNUM + '_~.', 3), Run(DIGITS, 1), 'Q~', Run(ALNUM + '_~.-', 31, 34)),
    'vault-service-token': (Run(WORD_DASH, 90, 120),),
    'vault-batch-token': (Run(WORD_DASH, 138, 200),),
    'age-secret-key': (Run(BECH32, 58),),
    '1password-service-account-token': (Run(BASE64, 250, 300),),
    'jwt': (Run(ALNUM, 17, 40), '.ey', Run(ALNUM, 17, 60), '.', Run(WORD_DASH, 20, 50)),
    'doppler-cli-token': (Run(ALNUM, 40, 44),),
    'doppler-personal-token': (Run(ALNUM, 40, 44),),
    'doppler-service-token': (Choice(('', 'dev.', 'prd.', 'dev_personal.')), Run(ALNUM, 40, 44)),
    'doppler-service-account-token': (Run(ALNUM, 40, 44),),
    'doppler-service-account-identity-token': (Run(ALNUM, 40, 44),),
    'doppler-scim-token': (Run(ALNUM, 40, 44),),
    'doppler-audit-token': (Run(ALNUM, 40, 44),),
    'hashicorp-tf-api-token': (Run(ALNUM, 14), '.atlasv1.', Run(WORD_DASH + '=', 60, 70)),
    'telegram-bot-token': (Run(DIGITS, 8, 10), ':A', Run(WORD_DASH, 34)),
    'mailgun-private-api-token': (Run(LOWER_HEX, 32),),
    'launchdarkly-sdk-key': _LOWER_UUID,
    'launchdarkly-api-token': _LOWER_UUID_V4,
    'hubspot-private-app-token': _LOWER_UUID,
    'langfuse-secret-key': _LOWER_UUID,
    'axiom-token': _LOWER_UUID,
    'plaid-access-token': _LOWER_UUID,
    'plaid-processor-token': _LOWER_UUID,
    'checkout-secret-key': _LOWER_UUID,
    'robinhood-crypto-api-key': _LOWER_UUID,
}
"""One recipe per built-in token shape id: the parts that follow the prefix the shape declares."""


def random_string(rng: random.Random, alphabet: str, length: int) -> str:
    """Draw a string of characters from an alphabet.

    Args:
        rng: The source of randomness.
        alphabet: The characters to draw from.
        length: The length of the string.

    Returns:
        The string.
    """
    return ''.join(rng.choice(alphabet) for _ in range(length))


def _part(rng: random.Random, part: Part) -> str:
    if isinstance(part, str):
        return part
    if isinstance(part, Choice):
        return rng.choice(part.options)
    high = part.low if part.high is None else part.high
    return random_string(rng, part.alphabet, rng.randint(part.low, high))


def make_token(shape: TokenShape, rng: random.Random) -> str:
    """Make a token of a built-in shape.

    A shape that declares prefixes gets one of them, chosen at random, followed by the parts of its
    recipe; a structural shape gets its recipe's parts alone.

    Args:
        shape: A built-in token shape.
        rng: The source of randomness.

    Returns:
        A token that the shape's pattern matches in full.
    """
    prefix = rng.choice(shape.prefixes) if shape.prefixes else ''
    recipe = RECIPES[shape.id]
    parts = recipe[prefix] if isinstance(recipe, Mapping) else recipe
    return prefix + ''.join(_part(rng, part) for part in parts)


def make_password(rng: random.Random, length: int = 16, *, alphabet: str = PASSWORD_ALPHABET) -> str:
    """Make a random password that holds the four character classes.

    The password holds at least one lowercase letter, one uppercase letter, one digit and one symbol
    from `COUNTED_SYMBOLS`; its other characters come from `alphabet`. It never holds whitespace,
    quotes, backticks or backslashes unless `alphabet` does.

    Args:
        rng: The source of randomness.
        length: The length of the password, at least 4.
        alphabet: The characters the rest of the password is drawn from.

    Returns:
        The password.

    Raises:
        ValueError: When `length` is below 4.
    """
    if length < 4:
        raise ValueError('a password with four character classes needs at least 4 characters')
    characters = [
        rng.choice(string.ascii_lowercase),
        rng.choice(UPPER),
        rng.choice(DIGITS),
        rng.choice(COUNTED_SYMBOLS),
        *(rng.choice(alphabet) for _ in range(length - 4)),
    ]
    rng.shuffle(characters)
    return ''.join(characters)


def make_human_password(rng: random.Random) -> str:
    """Make a password of the form people choose: a capitalized word, a year and a symbol.

    Args:
        rng: The source of randomness.

    Returns:
        The password, such as a word followed by a four-digit year and one symbol.
    """
    word = rng.choice(_HUMAN_WORDS).capitalize()
    return f'{word}{rng.randint(1990, 2030)}{rng.choice("!?#$%&*@")}'


def make_hex(rng: random.Random, length: int) -> str:
    """Make a lowercase hexadecimal string, such as a commit id or a digest.

    Args:
        rng: The source of randomness.
        length: The number of hexadecimal digits: 40 for a commit id, 64 for a SHA-256 digest.

    Returns:
        The hexadecimal string.
    """
    return random_string(rng, LOWER_HEX, length)


def make_pem_block(
    rng: random.Random,
    label: str = 'PRIVATE KEY',
    *,
    size: int | None = None,
    terminated: bool = True,
    newline: str = '\n',
) -> str:
    """Make a private key block: armor lines around a random base64 body.

    The body is random bytes of key length, not a key. The armor lines are assembled at run time.

    Args:
        rng: The source of randomness.
        label: The armor label; one of `PEM_LABELS`, or any label ending in `PRIVATE KEY`.
        size: The number of random bytes in the body; the usual size for the label when omitted, else
            1218.
        terminated: Whether the block ends with its END line; without it the block stops after its
            last body line, as a key pasted without its last line does.
        newline: The line break between the lines.

    Returns:
        The block, with no line break after its last line.
    """
    count = _PEM_BODY_BYTES.get(label, 1218) if size is None else size
    body = _base64(rng.randbytes(count))
    width = 70 if label.startswith('OPENSSH') else 64
    dashes = '-' * 5
    lines = [f'{dashes}BEGIN {label}{dashes}', *(body[at : at + width] for at in range(0, len(body), width))]
    if terminated:
        lines.append(f'{dashes}END {label}{dashes}')
    return newline.join(lines)


def _base64(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')


def make_credential_url(rng: random.Random, password: str, *, percent_encode: bool = True) -> Placed:
    """Make a URL whose userinfo carries a password, such as a database connection URL.

    The password is percent-encoded as a URL requires, and the placed secret is its encoded form.
    With `percent_encode` off, the password is placed as typed, as people paste it, so it may hold
    `/`, `?`, `#` or `@`; the rest of the URL is the same for the same random state.

    Args:
        rng: The source of randomness.
        password: The password to embed.
        percent_encode: Whether to percent-encode the password.

    Returns:
        The URL and where its password lies.
    """
    head = f'{rng.choice(_URL_SCHEMES)}://{rng.choice(_USERS)}:'
    secret = quote(password, safe='') if percent_encode else password
    tail = f'@{rng.choice(_HOSTS)}:{rng.randint(1024, 65535)}/{rng.choice(_PATH_WORDS)}'
    return Placed(head + secret + tail, len(head), len(head) + len(secret))


def make_query_url(rng: random.Random, name: str, value: str) -> Placed:
    """Make a URL whose query carries a named value, such as an access token.

    Args:
        rng: The source of randomness.
        name: The query parameter name, such as `token`.
        value: The value; it is percent-encoded, and the placed secret is its encoded form.

    Returns:
        The URL and where its encoded value lies.
    """
    head = f'https://{rng.choice(_HOSTS)}/{rng.choice(_PATH_WORDS)}/{rng.choice(_PATH_WORDS)}?page={rng.randint(1, 9)}&{name}='
    secret = quote(value, safe='')
    return Placed(head + secret, len(head), len(head) + len(secret))


def make_package_url(rng: random.Random) -> str:
    """Make a package-index download URL with a `#sha256=` digest fragment; it holds no secret.

    Args:
        rng: The source of randomness.

    Returns:
        The URL.
    """
    name = rng.choice(_PACKAGE_NAMES)
    version = f'{rng.randint(0, 9)}.{rng.randint(0, 30)}.{rng.randint(0, 20)}'
    directories = f'{make_hex(rng, 2)}/{make_hex(rng, 2)}/{make_hex(rng, 60)}'
    return f'https://files.example.org/packages/{directories}/{name}-{version}-py3-none-any.whl#sha256={make_hex(rng, 64)}'


def make_signed_url(rng: random.Random) -> str:
    """Make a download link whose path holds a long random segment, as signed links do; it holds no secret.

    Args:
        rng: The source of randomness.

    Returns:
        The URL.
    """
    segment = random_string(rng, WORD_DASH, rng.randint(32, 48))
    return f'https://{rng.choice(_HOSTS)}/download/{segment}/{rng.choice(_DOCUMENTS)}'


def make_anchor(rng: random.Random) -> str:
    """Make a long heading anchor, such as `#rolling-back-a-failed-release`; it holds no secret.

    Args:
        rng: The source of randomness.

    Returns:
        The anchor with its `#`: four to eight lowercase words joined by `-`.
    """
    return '#' + '-'.join(rng.choice(_ANCHOR_WORDS) for _ in range(rng.randint(4, 8)))


def make_document_target(rng: random.Random) -> str:
    """Make the relative target of a Markdown link to a heading of another page; it holds no secret.

    Args:
        rng: The source of randomness.

    Returns:
        A relative path to a Markdown page followed by a long anchor.
    """
    return f'{rng.choice(_DOC_DIRECTORIES)}/{rng.choice(_DOC_FILES)}{make_anchor(rng)}'


def make_image_target(rng: random.Random) -> str:
    """Make the relative target of a Markdown image with a long anchor; it holds no secret.

    Args:
        rng: The source of randomness.

    Returns:
        A relative path to an image followed by a long anchor.
    """
    return f'{rng.choice(_IMAGE_FILES)}{make_anchor(rng)}'


def _version(rng: random.Random) -> str:
    return f'{rng.randint(0, 9)}.{rng.randint(0, 30)}.{rng.randint(0, 20)}'


def make_versioned_file_name(rng: random.Random) -> str:
    """Make a file name that carries a version, such as a release archive; it holds no secret.

    Args:
        rng: The source of randomness.

    Returns:
        The file name.
    """
    form = rng.choice(_ARCHIVE_FORMS)
    return form.format(name=rng.choice(_PACKAGE_NAMES), version=_version(rng), n=rng.randint(1, 4))


def make_branch_name(rng: random.Random) -> str:
    """Make a branch name of a kind and a few words, sometimes with a version; it holds no secret.

    Args:
        rng: The source of randomness.

    Returns:
        The branch name, such as a kind, a slash and words joined by `-`.
    """
    kind = rng.choice(_BRANCH_KINDS)
    if kind == 'release':
        return f'release/{rng.randint(1, 9)}.{rng.randint(0, 30)}'
    words = '-'.join(rng.sample(_NAME_WORDS, rng.randint(2, 4)))
    return f'{kind}/{words}' + (f'-v{rng.randint(2, 4)}' if rng.random() < 0.5 else '')


def make_source_path(rng: random.Random) -> str:
    """Make a path to a source file in a repository; it holds no secret.

    Args:
        rng: The source of randomness.

    Returns:
        A relative path of three to five parts whose file name joins words with `_`.
    """
    directories = '/'.join(rng.sample(_NAME_WORDS, rng.randint(1, 3)))
    stem = '_'.join(rng.sample(_NAME_WORDS, 2)) + (f'_v{rng.randint(2, 3)}' if rng.random() < 0.5 else '')
    return f'{rng.choice(_SOURCE_ROOTS)}/{directories}/{stem}{rng.choice(_SOURCE_SUFFIXES)}'


def make_constant_name(rng: random.Random) -> str:
    """Make a constant name that holds a digit, such as `HTTP2_MAX_CONCURRENT_STREAMS`; it holds no secret.

    Args:
        rng: The source of randomness.

    Returns:
        The constant name.
    """
    return rng.choice(_CONSTANTS).format(n=rng.randint(2, 3))


def make_tracker_key(rng: random.Random) -> str:
    """Make an issue tracker key, such as `OPS-1234`; it holds no secret.

    Args:
        rng: The source of randomness.

    Returns:
        A project key, a `-` and a number.
    """
    return f'{rng.choice(_TRACKER_PROJECTS)}-{rng.randint(10, 9999)}'


def make_windows_path(rng: random.Random) -> str:
    """Make a Windows path with a capitalized folder that ends in a digit; it holds no secret.

    The path mixes lowercase and uppercase letters, a digit and the backslash, so it has the four
    character classes a password-shaped string has.

    Args:
        rng: The source of randomness.

    Returns:
        A path on a drive, such as one under `D:`, or on a network share.
    """
    folders: list[str] = rng.sample(_PATH_WORDS_CAPITALIZED, rng.randint(1, 3))
    numbered = rng.randrange(len(folders))
    folders[numbered] += str(rng.randint(1, 12))
    parts = '\\'.join([*folders, rng.choice(_PATH_WORDS_LOWER)])
    if rng.random() < 0.5:
        return f'{rng.choice(_DRIVES)}:\\{parts}'
    return f'\\\\{rng.choice(_PATH_WORDS_CAPITALIZED)}\\{parts}'


def make_joined_settings(rng: random.Random) -> str:
    """Make two numeric settings written as one token, such as `width=100;Height=200`; it holds no secret.

    Args:
        rng: The source of randomness.

    Returns:
        A lowercase setting and a capitalized one with numeric values, joined by `;`, `,`, `&` or `+`.
    """
    first, second = rng.choice(_SETTING_PAIRS)
    join = rng.choice(_SETTING_JOINS)
    return f'{first}={rng.randint(1, 999)}{join}{second}={rng.randint(1, 999)}'


def make_build_version(rng: random.Random) -> str:
    """Make a version setting with build data, such as `Version=1.2.3+Build5`; it holds no secret.

    Args:
        rng: The source of randomness.

    Returns:
        A version name, `=`, a version and `+` followed by a build word and a number.
    """
    return f'{rng.choice(_VERSION_NAMES)}={_version(rng)}+{rng.choice(_BUILD_WORDS)}{rng.randint(1, 999)}'


def make_template_value(rng: random.Random) -> str:
    """Make a value that stands where a configuration template expects a password; it holds no secret.

    Args:
        rng: The source of randomness.

    Returns:
        A placeholder in a common template syntax, such as `<password>` or `${DB_PASSWORD}`.
    """
    return rng.choice(_TEMPLATE_VALUES)

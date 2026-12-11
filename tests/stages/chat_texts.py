"""A Hypothesis strategy for chat-like texts that mix prose, configuration, commands, secrets and placeholders."""

import random
import re
from collections.abc import Callable

from hypothesis import strategies as st

from benchmark import synth
from secret_redactor import DEFAULT_PLACEHOLDER
from secret_redactor import Stage
from secret_redactor.stages import builtin_token_shapes
from secret_redactor.stages._text import TextView
from tests.stages import russian

SHAPES = builtin_token_shapes()
GLUED_SHAPE = next(shape for shape in SHAPES if shape.id == 'github-pat')
"""A shape with no guard after it, so a token of it is found while glued to the text that follows."""

WORDS = (
    'the',
    'for',
    'staging',
    'database',
    'is',
    'to',
    'now',
    'set',
    'reset',
    'and',
    'please',
    'rotate',
    'it',
    'password',
    'passwords',
    'token',
    'api key',
    'secret',
    'key',
    'access token',
    'creds',
    'login',
    'equals',
    'admin',
    'deploy',
    'curl -u',
    'curl --user',
    '-H',
    'Authorization: Bearer',
    'Authorization: Basic',
    'X-Api-Key:',
    'export',
    'DB_PASSWORD=',
    'API_KEY=',
    'apiKey:',
    '"password":',
    'client_secret',
    'password=',
    ';pwd=',
    'Server=db.example.com;',
    'https://',
    '@',
    '/',
    '/bot',
    '?token=',
    '[link](',
    ')',
    'LONG_SETTING_NAME=10',
    'v1.2.3',
    '10:30',
    'Password=changeme;',
    'Server=db.example.com;User Id=app;Password=',
    'Quarterly_Report_Final_v2.1.pdf',
    'feature/add-login-flow-v2-final-build',
    'src/secret_redactor/stages/entropy_v2.py',
    'MAX_RETRY_COUNT_V2_FOR_THE_PUBLIC_SERVICE',
    '[the release notes](notes.md#version-2-stable-channel-build)',
    '![the diagram](images/architecture-v2-final-build-03.png)',
    '[the notes](notes.md#version-2-stable-channel "Release 2")',
    '(see [the notes](notes.md#version-2-stable-channel-build))',
    '[',
    '](notes.md#version-2-stable-channel-build)',
    '[token docs](guide.md?mode=preview-v2)',
    '(OPS-1234)',
    '[OPS-1234]',
    '**Token value.**',
    'token [optional',
    'changed,',
    russian.PASSWORD,
    russian.PASSWORD_INSTRUMENTAL,
    russian.TOKEN,
    russian.KEY,
    russian.ACCESS_KEY,
    russian.CONNECTIONS,
    russian.LOGIN,
    russian.THIS_IS,
    russian.ON,
    russian.ADMINISTRATOR,
)

SEPARATORS = (' ', ' ', ' ', '\n', ', ', ': ', '=', ' = ', '\t=\t', ' - ', ' — ', '`', '"', "'", '. ', ':', ' / ', '', '', '')
"""What stands between two fragments; the empty separator glues them, as pasted text sometimes has it, and an `=`
between blanks makes the spaced assignment of settings files."""

GLUED_ANCHORS = (
    'Authorization: Bearer ',
    '"Authorization": "Bearer ',
    'X-Api-Key: ',
    'curl -u admin:',
    'curl --user admin:',
    '-u admin:',
    ';Password=',
    'Password=',
    'DB_PASSWORD=',
    'password: ',
    'creds admin:',
    'postgres://app:',
)
"""Anchors a text may hold glued behind a provider token, so the token's placeholder borders them."""

PLACEHOLDER_KINDS = ('password', 'token', 'api key', 'secret', 'private key')
PLACEHOLDERS = st.builds(
    lambda kind, number: f'[redacted {kind} {number}]', st.sampled_from(PLACEHOLDER_KINDS), st.integers(1, 9)
)
SHORT_ALPHABET = synth.ALNUM + '._-:=/!?,;()<>'
"""The characters of the short random fragments of a chat text."""


def make_secret(seed: int) -> str:
    """Make one secret-shaped string or harmless look-alike from a seed.

    Args:
        seed: The seed of the generator.

    Returns:
        A generated password, token, credential URL (its password percent-encoded or pasted as
        typed), hex id or harmless URL.
    """
    rng = random.Random(seed)
    choice = rng.randrange(10)
    if choice == 0:
        return synth.make_password(rng, rng.randint(8, 40))
    if choice == 1:
        return synth.make_human_password(rng)
    if choice == 2:
        return synth.make_token(rng.choice(SHAPES), rng)
    if choice == 3:
        return synth.make_credential_url(rng, synth.make_password(rng, 12)).text
    if choice == 4:
        return synth.make_query_url(rng, rng.choice(['token', 'api_key', 'sig', 'page']), synth.make_password(rng, 20)).text
    if choice == 5:
        return synth.make_hex(rng, rng.choice([7, 32, 40, 64]))
    if choice == 6:
        return synth.make_package_url(rng)
    if choice == 7:
        return synth.make_signed_url(rng)
    if choice == 8:
        password = rng.choice(synth.LETTERS) + synth.make_password(rng, rng.randint(8, 24), alphabet=synth.ALNUM + '/?#@!$')
        return synth.make_credential_url(rng, password, percent_encode=False).text
    return synth.random_string(rng, synth.ALNUM, rng.randint(6, 48))


def make_glued(seed: int) -> str:
    """Make a provider token glued in front of an anchor and its value, as in `<token>Authorization: Bearer <value>`.

    The token's shape has no guard after it, so it is found while glued, and its placeholder then
    borders the anchor.

    Args:
        seed: The seed of the generator.

    Returns:
        The token, the anchor and a generated value.
    """
    rng = random.Random(seed)
    token = synth.make_token(GLUED_SHAPE, rng)
    value = synth.make_password(rng, 14, alphabet=synth.ALNUM + '!#$%*+-=^_~')
    suffix = '@db.example.com' if rng.random() < 0.3 else ''
    return f'{token}{rng.choice(GLUED_ANCHORS)}{value}{suffix}'


def make_link(seed: int) -> str:
    """Make a Markdown link whose label of several words opens with a generated value and whose target is long.

    A rule that replaces the value together with the `[` that opens the label must not make the
    target readable as a value on a second pass.

    Args:
        seed: The seed of the generator.

    Returns:
        The link, sometimes after a naming word.
    """
    rng = random.Random(seed)
    value = synth.make_password(rng, rng.choice([12, 31, 40]))
    page = synth.random_string(rng, synth.ALNUM, 12)
    anchor = synth.random_string(rng, synth.ALNUM, 24)
    target = f'notes/{page}.md#version-{rng.randint(2, 9)}-{anchor}'
    opener = rng.choice(['', 'password: ', 'the password ', '!', '('])
    return f'{opener}[{value} release notes]({target})'


CONNECTION_STRINGS = (
    'Host=db.example.com;Port=5432;Database=orders;Username=app;Password={secret}',
    'Server=db.example.com;Database=orders;User Id=app;Password={secret};',
    'Driver={{ODBC Driver 18 for SQL Server}};Server=db.example.com;Database=orders;Uid=app;Pwd={secret};',
    'Data Source=db.example.com,1433;Initial Catalog=orders;User ID=app;Password={secret};TrustServerCertificate=True',
    'data source=db.example.com,1433;initial catalog=orders;user id=app;password={secret};application name=EntityFramework',
    'Password={secret};Server=db.example.com',
    'Password={secret}',
    'cache.example.net:6380,password={secret},ssl=True,abortConnect=False',
    'host=db.example.com port=5432 dbname=orders user=app password={secret}',
    'jdbc:sqlserver://db.example.com:1433;databaseName=orders;user=app;password={secret};',
    'DefaultEndpointsProtocol=https;AccountName=acct;AccountKey={key};EndpointSuffix=core.example.net',
    'Endpoint=sb://ns.example.net/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey={key}',
)
"""Connection strings in the forms vendors document, with a slot for the password or the key."""


def make_connection_string(seed: int) -> tuple[str, str, str]:
    """Make a connection string with a generated password or base64 key.

    A password opens with a letter and a digit, so it never reads as an inert value such as `$VAR`.
    It never ends in `;`: at the end of a connection string that character closes the string and is
    no part of the value, so a `;` drawn last stands right after the opening letter and digit.

    Args:
        seed: The seed of the generator.

    Returns:
        The connection string, its template, and the secret in it.
    """
    rng = random.Random(seed)
    template = rng.choice(CONNECTION_STRINGS)
    if '{key}' in template:
        secret = synth.random_string(rng, synth.BASE64, rng.choice([43, 86])) + '='
        return template.format(key=secret), template.replace('{key}', '{secret}'), secret
    password = synth.make_password(rng, rng.randint(6, 38), alphabet=synth.ALNUM + '!#$%*+@^~')
    secret = 'Q7' + (f';{password[:-1]}' if password.endswith(';') else password)
    return template.format(secret=secret), template, secret


def make_provider_token(seed: int) -> str:
    """Make a token of a built-in shape, so two glued fragments are often two glued provider tokens.

    Args:
        seed: The seed of the generator.

    Returns:
        The token.
    """
    rng = random.Random(seed)
    return synth.make_token(rng.choice(SHAPES), rng)


def make_key_block(seed: int) -> str:
    """Make a private key block, with or without its END line.

    Args:
        seed: The seed of the generator.

    Returns:
        The block.
    """
    rng = random.Random(seed)
    return synth.make_pem_block(rng, rng.choice(synth.PEM_LABELS), size=rng.choice([48, 96]), terminated=rng.random() < 0.7)


SEEDED_FRAGMENTS = (
    make_secret,
    make_provider_token,
    make_glued,
    make_link,
    lambda seed: make_connection_string(seed)[0],
)
"""The fragments of a chat text that are made from a seed."""
FRAGMENTS = st.one_of(
    st.sampled_from(WORDS),
    *(st.integers(0, 2**32).map(make) for make in SEEDED_FRAGMENTS),
    PLACEHOLDERS,
    st.text(SHORT_ALPHABET, min_size=1, max_size=10),
)


CAPITALIZED_SHAPES = tuple(shape for shape in SHAPES if shape.prefixes and all(p[0].isupper() for p in shape.prefixes))
"""The shapes whose tokens open with a capital letter, as a later word of a spaced parameter name does."""
LOWERCASE_SHAPES = tuple(shape for shape in SHAPES if shape.prefixes and all(p[0].islower() for p in shape.prefixes))

NAMED_VALUE_NAMES = ('Pass', 'Password', 'pwd', 'DB_PASSWORD', 'api_key', 'token', 'secret', 'Server')
NAME_WORDS = ('h', 'x', 'user', 'my', 'initial', 'persist', 'security', 'App', 'Initial', 'Data', 'Source', 'Security', 'ID')
"""Words of a parameter name of several words: lowercase, capitalized, and the words of documented names."""
NAME_LEADS = ('', 'see ', 'Server=db.example.com;', 'Server=db.example.com; ', 'config: ')
NAME_TAILS = ('=', '=x', '=1;', '', ' =', '= value', ' and more')
NAME_WRAPS = ('{}', '{}', '"{}"', '`{}`')
NAME_SEPARATORS = ('=', '=', ' = ')
"""The separators between a named value's name and its value: glued, and between blanks as settings files write it."""


def make_name_secret(rng: random.Random) -> str:
    """Make a secret that may stand as a word of a parameter name: a token or a key with `=` padding.

    Args:
        rng: The source of randomness.

    Returns:
        A capitalized or lowercase provider token, or a capitalized or lowercase key that ends in `=`.
    """
    choice = rng.randrange(4)
    if choice == 0:
        return synth.make_token(rng.choice(CAPITALIZED_SHAPES), rng)
    if choice == 1:
        return synth.make_token(rng.choice(LOWERCASE_SHAPES), rng)
    first = rng.choice(synth.UPPER if choice == 2 else 'abcdefghijklmnopqrstuvwxyz')
    return first + synth.random_string(rng, rng.choice([synth.ALNUM, synth.BASE64]), 42) + '='


def make_value_before_a_spaced_name(seed: int) -> str:
    """Make a named value, a `;`, and a parameter name of one to three words with a secret at one word position.

    The `;` starts a parameter when the words and the secret read as a name of several words and an
    `=` follows, so the first pass ends the value there, while a second pass reads the placeholder of
    the secret in place of that word.

    Args:
        seed: The seed of the generator.

    Returns:
        The text, sometimes quoted.
    """
    rng = random.Random(seed)
    value = synth.random_string(rng, synth.ALNUM, rng.randint(3, 14))
    words = [rng.choice(NAME_WORDS) for _ in range(rng.randint(1, 3))]
    words.insert(rng.randint(0, len(words)), make_name_secret(rng))
    named = f'{rng.choice(NAME_LEADS)}{rng.choice(NAMED_VALUE_NAMES)}{rng.choice(NAME_SEPARATORS)}{value}'
    text = f'{named};{" ".join(words)}{rng.choice(NAME_TAILS)}'
    return rng.choice(NAME_WRAPS).format(text)


LATER_NAME_WORDS = ('Info', 'Access', 'Security', 'Data', 'Initial')
LAST_NAME_WORDS = ('Source', 'Id', 'Catalog', 'Name', 'Key', 'Password')
CONTINUED_TAILS = ('', '', ';', ';Timeout=30', '&b=', ' and more', ';Port=5432;Pwd=x')


def make_word_secret(rng: random.Random) -> str:
    """Make a secret that may stand as a word of a parameter name, a capitalized hexadecimal string among them.

    Args:
        rng: The source of randomness.

    Returns:
        A secret of `make_name_secret`, or a capital letter and 39 hexadecimal digits.
    """
    if rng.randrange(5) == 0:
        return rng.choice(synth.UPPER) + synth.make_hex(rng, 39)
    return make_name_secret(rng)


SHAPED_ALPHABETS = (synth.ALNUM + '!$%*+^~', synth.ALNUM + '!$%*+^~=:', synth.PASSWORD_ALPHABET)
"""The alphabets of a value with the password shape: plain marks, the same with `=` and `:`, and every password symbol."""


def make_alnum_value(rng: random.Random, low: int, high: int) -> str:
    """Make a value of random letters and digits.

    Args:
        rng: The source of randomness.
        low: The shortest length.
        high: The longest length.

    Returns:
        The value.
    """
    return synth.random_string(rng, synth.ALNUM, rng.randint(low, high))


def make_shaped_value(rng: random.Random, low: int, high: int) -> str:
    """Make a value with the password shape: a lowercase letter, an uppercase letter, a digit and a counted symbol.

    Args:
        rng: The source of randomness.
        low: The shortest length, raised to eight, the shortest password `PasswordShapes` reports.
        high: The longest length, raised to eight.

    Returns:
        The value, which may hold `=`, `:` or `;`.
    """
    return synth.make_password(rng, rng.randint(max(low, 8), max(high, 8)), alphabet=rng.choice(SHAPED_ALPHABETS))


def make_value_after_a_name_through_a_secret(
    seed: int, *, make_value: Callable[[random.Random, int, int], str] = make_alnum_value
) -> str:
    """Make a parameter name of several words that runs through one or two secrets to a capitalized word and `=`.

    A named value and a `;` come first, then zero to two words with the secrets at word positions,
    zero or one capitalized word, and a capitalized name with `=` and a value of 8 to 40 characters,
    random letters and digits unless `make_value` says otherwise. When the secrets read as words of the
    name, the first pass reads the last name as a parameter of the connection string and scores its
    value alone, while a second pass meets the placeholders of the secrets in place of those words.
    Among the secrets are capitalized provider tokens whose kind word holds a space (`api key`,
    `private key`), so a placeholder form that writes the kind word bare puts a space inside such a
    placeholder.

    Args:
        seed: The seed of the generator.
        make_value: The maker of the two values, given the shortest and the longest length.

    Returns:
        The text, sometimes after a lead and sometimes quoted.
    """
    rng = random.Random(seed)
    value = make_value(rng, 3, 14)
    words = [rng.choice(NAME_WORDS) for _ in range(rng.randint(0, 2))]
    for _ in range(rng.randint(1, 2)):
        words.insert(rng.randint(0, len(words)), make_word_secret(rng))
    words += [rng.choice(LATER_NAME_WORDS) for _ in range(rng.randint(0, 1))]
    last = f'{rng.choice(LAST_NAME_WORDS)}={make_value(rng, 8, 40)}'
    text = (
        f'{rng.choice(NAME_LEADS)}{rng.choice(NAMED_VALUE_NAMES)}{rng.choice(NAME_SEPARATORS)}{value};'
        f'{" ".join([*words, last])}'
        f'{rng.choice(CONTINUED_TAILS)}'
    )
    return rng.choice(NAME_WRAPS).format(text)


VALUE_LEADS = {
    'header value': ('X-Api-Key: {}', 'Authorization: Bearer {}', '"X-Auth-Token": "{}'),
    'naming word': ('password {}', 'the token is {}', 'secret: {}', 'my api key = {}'),
    'named value': ('token={}&x=1', 'secret={}&b=2', 'api_key={}&page=3', 'DB_PASSWORD={}&x=1'),
    'url value': ('https://example.com/cb?token={}', 'https://example.com/cb#access_token={}', 'https://example.org/bot5:{}'),
}
"""Leads whose value runs to the end of its token: a header value, a value after a naming word, a named value
whose first parameter boundary is a `&`, and a credential value of a URL."""
SPACED_NAMES = (
    *('user id', 'initial catalog', 'persist security info', 'data source', 'ssl password'),
    *('User Id', 'INITIAL CATALOG', 'Data Source', 'Persist Security Info', 'SSL Key'),
    *('App Name Info', 'Cache Size', 'Access Token', 'Api Secret', 'User Password', 'Shared Access Key'),
)
"""Parameter names of several words: documented in lowercase and in other cases, and capitalized words the data
does not list, some of them with a last word that names a secret."""
SPACED_NAME_TAILS = ('', '', ';', ' and more', '&x=1', ';Port=5432', '&b=2;Port=1')


def make_value_ending_at_a_spaced_name(
    seed: int, *, make_value: Callable[[random.Random, int, int], str] = make_alnum_value
) -> str:
    """Make a value that runs to the end of its token, a `;`, a parameter name of several words, `=` and a value.

    The `;` starts a parameter name that the candidate scan carries on to the token holding its `=`,
    so every reader ends the value of the lead before the `;`: a finding that took the `;` and the
    first word of the name in would leave a second pass reading no name there.

    Args:
        seed: The seed of the generator.
        make_value: The maker of the value after the name, given the shortest and the longest length;
            the value of the lead is random letters and digits.

    Returns:
        The text, sometimes quoted or inside a sentence.
    """
    rng = random.Random(seed)
    lead = rng.choice(VALUE_LEADS[rng.choice(list(VALUE_LEADS))]).format(make_alnum_value(rng, 5, 14))
    text = f'{lead};{rng.choice(SPACED_NAMES)}={make_value(rng, 6, 40)}{rng.choice(SPACED_NAME_TAILS)}'
    return rng.choice(('{}', '{}', '"{}"', '`{}`', 'see {} here')).format(text)


NAMING_PHRASES = (
    *('access token', 'api key', 'access key', 'client secret', 'bearer token', 'secret key', 'auth token'),
    *('Access token', 'API key', 'Client Secret', 'Bearer Token', russian.ACCESS_KEY),
)
"""Naming phrases of several words, in lower and mixed case, some of them naming words and some only ending in one."""
PHRASE_SEPARATORS = ('=', '=', ': ', ':=', ' := ', ' = ')
PHRASE_TAILS = (';', ';', '', ' and more', '; and more', ';Port=5432')


def make_naming_phrase_after_a_semicolon(
    seed: int, *, make_value: Callable[[random.Random, int, int], str] = make_alnum_value
) -> str:
    """Make a value that runs to the end of its token, a `;`, a naming phrase of several words, a separator and a value.

    The phrase's last word is the one glued to the separator, and the character before it is a space,
    so the rules read the assignment the same way on the first pass and on a second pass, where a
    finding of the lead may have taken in the `;` and the first words of the phrase.

    Args:
        seed: The seed of the generator.
        make_value: The maker of the value after the phrase, given the shortest and the longest length;
            the value of the lead is random letters and digits.

    Returns:
        The text, sometimes ending in a `;` that closes it.
    """
    rng = random.Random(seed)
    lead = rng.choice(VALUE_LEADS[rng.choice(list(VALUE_LEADS))]).format(make_alnum_value(rng, 5, 14))
    phrase = f'{rng.choice(NAMING_PHRASES)}{rng.choice(PHRASE_SEPARATORS)}{make_value(rng, 5, 40)}'
    return f'{lead};{phrase}{rng.choice(PHRASE_TAILS)}'


def make_chat_text(rng: random.Random) -> str:
    """Make a chat-like text from the fragments and separators that `chat_texts` draws from.

    Args:
        rng: The source of randomness.

    Returns:
        The text.
    """
    parts = []
    for index in range(rng.randint(1, 14)):
        if index:
            parts.append(rng.choice(SEPARATORS))
        choice = rng.randrange(len(SEEDED_FRAGMENTS) + 3)
        if choice < len(SEEDED_FRAGMENTS):
            parts.append(SEEDED_FRAGMENTS[choice](rng.randrange(2**32)))
        elif choice == len(SEEDED_FRAGMENTS):
            parts.append(rng.choice(WORDS))
        elif choice == len(SEEDED_FRAGMENTS) + 1:
            parts.append(f'[redacted {rng.choice(PLACEHOLDER_KINDS)} {rng.randint(1, 9)}]')
        else:
            parts.append(synth.random_string(rng, SHORT_ALPHABET, rng.randint(1, 10)))
    return ''.join(parts)


SUBSTITUTIONS = ('replace', 'replace', 'before', 'behind', 'cut', 'beside before', 'beside behind')
"""How a secret takes a word's place: it replaces the word, is glued in front of it, behind it or behind its
beginning, or stands beside it as a word of its own."""


def make_substituted_text(seed: int) -> str:
    """Make a chat text, sometimes with a connection string, in which one word gives way to a generated secret.

    Args:
        seed: The seed of the generator.

    Returns:
        The text.
    """
    rng = random.Random(seed)
    text = make_chat_text(rng)
    if rng.random() < 0.35:
        line = make_connection_string(rng.randrange(2**32))[0]
        text = f'{text}\n{line}' if rng.random() < 0.5 else f'conn: {line} {text}'
    word = rng.choice(list(re.finditer(r'\S+', text)))
    secret = make_word_secret(rng) if rng.random() < 0.8 else synth.make_password(rng, rng.choice((12, 24, 40)))
    found = word.group()
    new = {
        'replace': secret,
        'before': secret + found,
        'behind': found + secret,
        'cut': found[: rng.randint(0, len(found))] + secret,
        'beside before': f'{secret} {found}',
        'beside behind': f'{found} {secret}',
    }[rng.choice(SUBSTITUTIONS)]
    return text[: word.start()] + new + text[word.end() :]


KEY_FRAGMENTS = FRAGMENTS | st.integers(0, 2**32).map(make_key_block)
"""The fragments with private key blocks among them."""

_TOKEN_STOPS = frozenset(' \t\r\n\f\v`"\'')


def closed_characters(text: str) -> set[int]:
    """Return the offsets of the placeholders of a text and of the token characters glued to them.

    The token characters glued to a placeholder are the run of characters other than whitespace,
    backticks, quotes and placeholders that reaches it from either side.

    Args:
        text: The text.

    Returns:
        The offsets.
    """
    placeholders = [(start, end) for start, end, _, _ in DEFAULT_PLACEHOLDER.finditer(text)]
    inside = {offset for start, end in placeholders for offset in range(start, end)}
    closed = set(inside)

    def glued(offset: int) -> bool:
        if not 0 <= offset < len(text) or offset in inside:
            return False
        return not text[offset].isspace() and text[offset] not in _TOKEN_STOPS

    for start, end in placeholders:
        before = start - 1
        while glued(before):
            closed.add(before)
            before -= 1
        after = end
        while glued(after):
            closed.add(after)
            after += 1
    return closed


def assert_nothing_reported_beside_a_placeholder(stage: Stage, text: str) -> None:
    """Assert that a rule stage reports nothing that touches a placeholder or lies in a token one borders.

    Args:
        stage: The stage.
        text: The text.
    """
    placeholders = [(start, end) for start, end, _, _ in DEFAULT_PLACEHOLDER.finditer(text)]
    closed = closed_characters(text)
    for span in stage.detect(text):
        assert all(span.end < start or span.start > end for start, end in placeholders), (span, text)
        assert not closed.intersection(range(span.start, span.end)), (span, text)


def spaced_name_starts(text: str) -> list[int]:
    """Return the offsets of the `;` of a text at which the text view starts a parameter name of several words.

    Args:
        text: The text.

    Returns:
        The offsets, sorted.
    """
    view = TextView(text)
    starts: list[int] = []
    start = view.spaced_name_start(0, len(text))
    while start is not None:
        starts.append(start)
        start = view.spaced_name_start(start + 1, len(text))
    return starts


def assert_no_span_holds_a_spaced_name_without_its_equals_sign(stage: Stage, text: str) -> None:
    """Assert that no span a stage reports holds the `;` of a parameter name of several words without the name's `=`.

    The name runs from its `;` to the first `=` after it. A span may hold both, as a quoted value
    does, and then nothing of the name is left for a second pass to read differently.

    Args:
        stage: The stage.
        text: The text.
    """
    starts = spaced_name_starts(text)
    for span in stage.detect(text):
        for start in starts:
            assert not span.start <= start < span.end or text.index('=', start) < span.end, (span, text)


@st.composite
def chat_texts(draw: st.DrawFn, *, key_blocks: bool = False) -> str:
    """Draw a chat-like text: fragments joined by spaces, line breaks, separators and quotes, or glued.

    Args:
        draw: The Hypothesis draw function.
        key_blocks: Whether private key blocks are among the fragments.

    Returns:
        The text.
    """
    fragments = draw(st.lists(KEY_FRAGMENTS if key_blocks else FRAGMENTS, min_size=1, max_size=14))
    parts = [fragments[0]]
    for fragment in fragments[1:]:
        parts.extend((draw(st.sampled_from(SEPARATORS)), fragment))
    return ''.join(parts)

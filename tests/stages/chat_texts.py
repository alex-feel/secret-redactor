"""A Hypothesis strategy for chat-like texts that mix prose, configuration, commands, secrets and placeholders."""

import random

from hypothesis import strategies as st

from benchmark import synth
from secret_redactor import DEFAULT_PLACEHOLDER
from secret_redactor import Stage
from secret_redactor.stages import builtin_token_shapes
from tests.stages import russian

SHAPES = builtin_token_shapes()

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

SEPARATORS = (' ', ' ', ' ', '\n', ', ', ': ', '=', ' - ', ' — ', '`', '"', "'", '. ', ':', ' / ')

PLACEHOLDERS = st.builds(
    lambda kind, number: f'[redacted {kind} {number}]',
    st.sampled_from(['password', 'token', 'api key', 'secret', 'private key']),
    st.integers(1, 9),
)


def make_secret(seed: int) -> str:
    """Make one secret-shaped string or harmless look-alike from a seed.

    Args:
        seed: The seed of the generator.

    Returns:
        A generated password, token, credential URL, hex id or harmless URL.
    """
    rng = random.Random(seed)
    choice = rng.randrange(9)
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
    return synth.random_string(rng, synth.ALNUM, rng.randint(6, 48))


FRAGMENTS = st.one_of(
    st.sampled_from(WORDS),
    st.integers(0, 2**32).map(make_secret),
    PLACEHOLDERS,
    st.text(synth.ALNUM + '._-:=/!?,;()<>', min_size=1, max_size=10),
)


def assert_no_span_touches_a_placeholder(stage: Stage, text: str) -> None:
    """Assert that a rule stage reports nothing that overlaps or borders a placeholder in a text.

    Args:
        stage: The stage.
        text: The text.
    """
    placeholders = [(start, end) for start, end, _, _ in DEFAULT_PLACEHOLDER.finditer(text)]
    for span in stage.detect(text):
        assert all(span.end < start or span.start > end for start, end in placeholders), (span, text)


@st.composite
def chat_texts(draw: st.DrawFn) -> str:
    """Draw a chat-like text: fragments joined by spaces, line breaks, separators and quotes.

    Returns:
        The text.
    """
    fragments = draw(st.lists(FRAGMENTS, min_size=1, max_size=14))
    parts = [fragments[0]]
    for fragment in fragments[1:]:
        parts.extend((draw(st.sampled_from(SEPARATORS)), fragment))
    return ''.join(parts)

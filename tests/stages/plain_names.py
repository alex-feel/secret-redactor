"""Naming words and made-up values for the tests of names that end in a plain ending."""

import random

from benchmark import synth
from secret_redactor.stages import NamingWords
from secret_redactor.stages import builtin_token_shapes

BUILTIN = NamingWords.builtin()
WITHOUT_PLAIN_ENDINGS = NamingWords(
    kinds={kind: [form for form, named in BUILTIN.kinds.items() if named == kind] for kind in set(BUILTIN.kinds.values())},
    pairs=BUILTIN.pairs,
    connectors=BUILTIN.connectors,
    identifiers={
        kind: [word for word, named in BUILTIN.identifiers.items() if named == kind]
        for kind in set(BUILTIN.identifiers.values())
    },
    records=BUILTIN.records,
    labels=BUILTIN.labels,
)
"""The built-in naming words without their plain endings, which read a name that ends in one by its identifier words alone."""

_GLUED_SHAPES = [
    shape for shape in builtin_token_shapes() if shape.id in {'aws-access-token', 'github-pat', 'slack-bot-token'}
]


def cursor(seed: int, length: int = 24, alphabet: str = synth.ALNUM) -> str:
    return synth.random_string(random.Random(seed), alphabet, length)


def base64_cursor(seed: int) -> str:
    """Return a cursor of 62 base64 characters ending in `==`, as a list call of a command-line tool prints one."""
    return cursor(seed, 60, synth.ALNUM + '+/') + '=='


def hex_digits(seed: int, length: int = 16) -> str:
    return synth.make_hex(random.Random(seed), length)


PLAIN_NAMES = (
    'PublicKeyToken',
    'nextPageToken',
    'start_page_token',
    'NextToken',
    'previous_token',
    'PAGINATION_TOKEN',
    'startingToken',
    'continuationToken',
    'PublicKey',
    'public_key',
)
PLAIN_LEADS = (
    'Authorization: Bearer ',
    'Authorization: Basic ',
    'curl -u admin:',
    'key=',
    'the token is ',
    'api key rotated\n',
    'password: ',
    'see ',
    'Value: ',
    'response.',
    '',
)
PLAIN_SEPARATORS = ('=', ' = ', ': ', ' := ', '": "')
PLAIN_TAILS = ('', '.', ')', ' and more', ']].Invoke()', '"', '&limit=20')


def plain_name_line(seed: int) -> str:
    """Make a line that assigns a value to a name ending in a plain ending, with a lead and a tail of its own.

    The lead is a credential position, a naming word, plain text, or a value glued before the name with
    `;`, `.`, `-` or nothing: a random value of 40 characters, a key id shape, a provider shape or a
    password shape. The value is a cursor, sixteen hex digits, `null` or a base64 cursor.

    Returns:
        The line.
    """
    rng = random.Random(seed)
    if rng.randrange(2):
        lead = rng.choice(PLAIN_LEADS)
    else:
        glued = rng.choice(
            [
                synth.random_string(rng, synth.ALNUM, 40),
                synth.make_token(rng.choice(_GLUED_SHAPES), rng),
                synth.make_password(rng, 20),
            ]
        )
        lead = glued + rng.choice([';', '.', '-', ''])
    name = rng.choice(PLAIN_NAMES)
    separator = rng.choice(PLAIN_SEPARATORS)
    value = rng.choice(
        [
            synth.random_string(rng, synth.ALNUM, rng.choice([12, 24, 38])),
            synth.make_hex(rng, 16),
            'null',
            base64_cursor(rng.randrange(2**32)),
        ]
    )
    opening = '"' if separator == '": "' else ''
    return f'{lead}{opening}{name}{separator}{value}{rng.choice(PLAIN_TAILS)}'

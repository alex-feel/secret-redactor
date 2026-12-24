"""Made-up mail addresses the address tests share: account no-reply addresses, plain addresses and keys.

Every random part is built at run time from a seeded generator, and every host is under `example.com`,
`example.org` or `example.net`.
"""

import random

from benchmark import synth

ACCOUNT_ID = '48211937'
NOREPLY_HOST = 'users.noreply.example.com'
ADDRESS = f'{ACCOUNT_ID}+jdoe-dev@{NOREPLY_HOST}'
"""An account no-reply address with an ordinary login, which the plain test accepts too."""
DASHED = f'{ACCOUNT_ID}-jane.doe_dev@users.noreply.example.org'
DIGIT_LOGIN = f'{ACCOUNT_ID}+j0hn-d0e@{NOREPLY_HOST}'
"""An account no-reply address whose login holds digits between letters, so it is no plain address."""
OLDER_FORM = f'jdoe-dev@{NOREPLY_HOST}'
OLDER_FORM_WITH_DIGIT = f'<jdoe2-dev@{NOREPLY_HOST}>'
PLAIN = 'support+billing-issue-4821@help.example.com'
"""A help-desk address with an id, a mail address of plain parts."""
CAPITAL_PLAIN = 'Alice.Doe+Inbox7@example.com'
"""A plain address with a capital, a small letter, a digit and a `+`, the password shape's marks."""
EMAIL = 'anna.lee@example.com'
"""The account a lone value stands beside."""
WORD_LOGIN_40 = 'release-build-helper-account-nightly-ops'
"""A login of 40 characters made of words joined by `-`."""


def mixed_login(seed: int, length: int) -> str:
    """Make a random login of lowercase letters and digits that holds a digit between two letters.

    Returns:
        The login, which is no plain part.
    """
    rng = random.Random(seed)
    login = synth.random_string(rng, synth.LOWER_ALNUM, length)
    return rng.choice('abcdefgh') + rng.choice('123456789') + rng.choice('abcdefgh') + login[3:]


def mixed_key(seed: int, length: int) -> str:
    """Make a random key of letters in both cases and digits that mixes letters and digits.

    Returns:
        The key, which is no plain part.
    """
    rng = random.Random(seed)
    return 'k9Q' + synth.random_string(rng, synth.ALNUM, length - 3)


def hex_key(seed: int, length: int = 32) -> str:
    """Make a lowercase hex key that opens with a digit, a letter and a digit, so it is no plain part.

    Returns:
        The key.
    """
    return '7f3' + synth.make_hex(random.Random(seed), length - 3).lower()


def digits(seed: int, length: int) -> str:
    """Make a run of decimal digits that opens with no zero.

    Returns:
        The digits.
    """
    rng = random.Random(seed)
    return rng.choice('123456789') + ''.join(rng.choice(synth.DIGITS) for _ in range(length - 1))


def noreply(login: str, host: str = NOREPLY_HOST) -> str:
    return f'{ACCOUNT_ID}+{login}@{host}'


GLUED = ('', '', '', 'x', '7', '.', '_', '-', '+', '*', '=', '~', ':', '/', '%', '@', '(', ')', '!', ',', ';', '"', '`')
"""Characters glued before or after an address, the empty string most often."""
LEAD = 'Here are the credentials for the staging site:'


def drawn_address(rng: random.Random) -> str:
    choices = (
        ADDRESS,
        DIGIT_LOGIN,
        OLDER_FORM,
        PLAIN,
        CAPITAL_PLAIN,
        'alice@example.com',
        f'alice+{digits(rng.randrange(1000), 8)}@example.com',
        noreply(mixed_login(rng.randrange(1000), rng.randint(5, 39))),
    )
    return rng.choice(choices)


def address_line(rng: random.Random) -> str:
    """Draw one line, or a few, that hold a mail address where a rule may or may not read it.

    Returns:
        The text.
    """
    address = drawn_address(rng)
    glued = f'{rng.choice(GLUED)}{address}{rng.choice(GLUED)}'
    shaped = f'{rng.choice(GLUED)}{CAPITAL_PLAIN}{rng.choice(GLUED)}'
    forms = (
        f'Write to {address} today.',
        f'NOTIFY_EMAIL={address}',
        f'author_email = "{address}"',
        f'Body: author_email={address}',
        f'SMTP_PASSWORD={address}',
        f'{{"password": "{address}"}}',
        f'password: {address}',
        f'git clone https://{address}/team/app.git',
        f'GET /users/profile/{address} failed',
        f'Co-authored-by: Jane Doe <{address}>',
        f'<<{address}>>',
        f'see {glued} now',
        glued,
        f'{EMAIL}\n{shaped}',
        f'Account:\n{shaped}',
        f'{LEAD}\n`{EMAIL}`\n`{shaped}`',
    )
    return rng.choice(forms)


def address_lines(seed: int) -> str:
    rng = random.Random(seed)
    return '\n'.join(address_line(rng) for _ in range(rng.randint(1, 3)))


def reply_keys() -> list[str]:
    """Return the reply addresses a service gives out for answering by mail, each in a line as it is written.

    Returns:
        The lines, each holding one reply key.
    """
    return [
        f'Reply-To: reply+{mixed_key(1, 44)}@reply.example.com',
        f'<reply+{mixed_key(2, 46)}@reply.example.com>',
        f'replies+{hex_key(3)}@example.net',
        f'Return-Path: <incoming+{hex_key(4)}@incoming.example.org>',
        f'incoming+glimt-{mixed_key(5, 25)}@incoming.example.com',
    ]

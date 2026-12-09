"""A second pass decides as the first wherever a rule looks past whitespace or carries a state across tokens or lines.

Each text puts a secret on the path of one such reading: a parameter name of several words after a
`;`, a documented name of several words, a quoted value that spans words, a naming word and the value
after it, a pair word and the user before its password, an assignment whose separator holds spaces, a
header scheme and its credential, a command flag and the command it belongs to, the space-separated
parameter form, and a link label of several words. Further texts do the same for the readings that
carry a state from one token to the next or across a line: a parameter name carried on to the next
token, the open labels of a Markdown link, the line a shell command starts on, and a quoted value
that spans tokens. The first pass is pinned exactly, and a second pass over it changes nothing.
"""

import random

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import builtin_token_shapes
from secret_redactor.stages import default_rules

SEED = 20261208


def values() -> dict[str, str]:
    rng = random.Random(SEED)
    shapes = {shape.id: shape for shape in builtin_token_shapes()}
    return {
        'token': synth.make_token(shapes['gitlab-rrt'], rng),
        'pat': synth.make_token(shapes['github-fine-grained-pat'], rng),
        'pw': synth.make_password(rng, 14, alphabet=synth.ALNUM),
        'link': synth.make_password(rng, 31),
        'value': synth.random_string(rng, synth.ALNUM, 28),
        'path': synth.random_string(rng, synth.ALNUM, 40),
        'block': synth.make_pem_block(rng, 'RSA PRIVATE KEY', size=96),
    }


READINGS = {
    'a parameter name of several words after a semicolon': [
        (
            'Server=db.example.com;Pwd={pw};Initial {token} Catalog=orders',
            'Server=db.example.com;Pwd=[redacted password 1];Initial [redacted token 1] Catalog=orders',
        ),
        (
            'Server=db.example.com;Pwd=abc;Initial {token} Catalog=orders',
            'Server=db.example.com;Pwd=[redacted password 1];Initial [redacted token 1] Catalog=orders',
        ),
    ],
    'a documented name of several words': [
        (
            'data source=db.example.com;initial catalog=orders;password={pw};user id={token}',
            'data source=db.example.com;initial catalog=orders;password=[redacted password 1];user id=[redacted token 1]',
        ),
        (
            'data source=db.example.com;initial catalog={token};user id=app;password={pw}',
            'data source=db.example.com;initial catalog=[redacted token 1];user id=app;password=[redacted password 1]',
        ),
    ],
    'a quoted value that spans words': [
        ('the password is "https://example.com/a {token}"', 'the password is "https://example.com/a [redacted token 1]"'),
        ('api key: "{token} rotated"', 'api key: "[redacted token 1]"'),
    ],
    'a naming word and the value after it': [
        ('the password for {token} is {pw}', 'the password for [redacted token 1] is {pw}'),
        (
            'password for the staging database {pat} deploy: `{pw}`',
            'password for the staging database [redacted token 1] deploy: `{pw}`',
        ),
    ],
    'a pair word and the user before its password': [
        ('creds {token} / {pw}', 'creds [redacted token 1] / [redacted password 1]!'),
        ('login: admin / {pw}', 'login: admin / [redacted password 1]!'),
    ],
    'an assignment whose separator holds spaces': [
        ('DB_PASSWORD: {pw}', 'DB_PASSWORD: [redacted password 1]'),
        ('API_KEY := {token}', 'API_KEY := [redacted token 1]'),
        ('"password": "{pw}"', '"password": "[redacted password 1]"'),
    ],
    'a header scheme and its credential': [
        ('Authorization: Bearer {token}', 'Authorization: Bearer [redacted token 1]'),
        ('-H "Authorization: Basic {pw}"', '-H "Authorization: Basic [redacted password 1]"'),
        ('"X-Api-Key": "{token}"', '"X-Api-Key": "[redacted token 1]"'),
    ],
    'a command flag and the command it belongs to': [
        (
            'curl -H "X-Api-Key: {token}" https://api.example.com -u admin:{pw}',
            'curl -H "X-Api-Key: [redacted token 1]" https://api.example.com -u admin:[redacted password 1]',
        ),
        (
            'curl https://api.example.com/{token} \\\n  -u admin:{pw}',
            'curl https://api.example.com/[redacted token 1] \\\n  -u admin:[redacted password 1]',
        ),
    ],
    'the space-separated parameter form': [
        (
            'host=db.example.com port=5432 password={pw} dbname=orders',
            'host=db.example.com port=5432 password=[redacted password 1] dbname=orders',
        ),
        ('password={pw};x dbname=orders', 'password=[redacted password 1] dbname=orders'),
        ('password=abc;x {token}=orders', 'password=[redacted password 1];x [redacted token 1]=orders'),
    ],
    'a link label of several words': [
        (
            'password: [{link} release notes](notes/{pw}.md#version-2)',
            'password: [redacted password 1] release notes](notes/{pw}.md#version-2)',
        ),
        (
            '{token} [{link} release notes](notes/{pw}.md#version-2)',
            '[redacted token 1] [redacted secret 1] release notes](notes/{pw}.md#version-2)',
        ),
    ],
}


CARRIED_READINGS = {
    'a parameter name carried on to the next token': [
        ('Pass=abc;h {token} Source={value}', 'Pass=abc;h [redacted token 1] Source={value}'),
        ('Pass=abc;{token} Info Source={value}', 'Pass=abc;[redacted token 1] Info Source={value}'),
        ('Data Source=db.example.com;User ID=app;Options={value}', 'Data Source=db.example.com;User ID=app;Options={value}'),
    ],
    'the open labels of a Markdown link': [
        ('[{token} release notes](notes/{path}.md)', '[[redacted token 1] release notes](notes/{path}.md)'),
        (
            'see [the {token} notes](notes/{path}.md) and {value}x9Q4',
            'see [the [redacted token 1] notes](notes/{path}.md) and [redacted secret 1]',
        ),
    ],
    'the line a shell command starts on': [
        (
            'curl https://api.example.com {block} -u admin:{pw}',
            'curl https://api.example.com [redacted private key 1] -u admin:[redacted password 1]',
        ),
        (
            'curl https://api.example.com {block}\n-u admin:{pw}',
            'curl https://api.example.com [redacted private key 1]\n-u admin:{pw}',
        ),
    ],
    'a quoted value that spans tokens': [
        ('export DB_PASSWORD="{pw} {token}"', 'export DB_PASSWORD="[redacted token 1]"'),
        ('token: \'{token}\' and "{pw}"', 'token: \'[redacted token 1]\' and "{pw}"'),
    ],
}
"""The readings that carry a state from one token to the next or across a line, and why each decides the same on redacted text.

A parameter name of several words carries the connection string on to the tokens up to its `=`.
Where an earlier word of the name was replaced, the redacted text cannot tell whether the name went
on, so the token that would hold the `=` of a name running through a placeholder gives `Entropy` no
candidate; with no placeholder in the name the reading is unchanged. The open labels of a Markdown
link are counted on their line, and a placeholder counts as any number of opening `[` and closes
every `(` still open before it, so a label that lost its bracket to a first-pass finding still makes
its target a link target. The line a shell command starts on counts a private key block as one
line on every pass, so text after a replaced block belongs to the same command as before. A quoted
value pairs its quotes on its line, and no finding takes in a quote, so the quotes pair the same way
on redacted text.
"""


@pytest.mark.parametrize(
    ('template', 'redacted'),
    [
        pytest.param(*case, id=f'{reading} {index}')
        for reading, cases in CARRIED_READINGS.items()
        for index, case in enumerate(cases)
    ],
)
def test_a_second_pass_over_a_reading_that_carries_a_state_across_tokens_or_lines_changes_nothing(
    template: str, redacted: str
) -> None:
    filled = values()
    redactor = Redactor(default_rules())

    once = redactor.redact(template.format(**filled))

    assert once == redacted.format(**filled)
    assert redactor.redact(once) == once


@pytest.mark.parametrize(
    ('template', 'redacted'),
    [pytest.param(*case, id=f'{reading} {index}') for reading, cases in READINGS.items() for index, case in enumerate(cases)],
)
def test_a_second_pass_over_a_reading_that_looks_past_whitespace_changes_nothing(template: str, redacted: str) -> None:
    filled = values()
    redactor = Redactor(default_rules())

    once = redactor.redact(template.format(**filled))

    assert once == redacted.format(**filled)
    assert redactor.redact(once) == once

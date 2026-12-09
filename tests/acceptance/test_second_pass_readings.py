"""A second pass decides as the first wherever a rule looks past whitespace to tell where a value starts or ends.

Each text puts a secret on the path of one such reading: a parameter name of several words after a
`;`, a documented name of several words, a quoted value that spans words, a naming word and the value
after it, a pair word and the user before its password, an assignment whose separator holds spaces, a
header scheme and its credential, a command flag and the command it belongs to, the space-separated
parameter form, and a link label of several words. The first pass is pinned exactly, and a second
pass over it changes nothing.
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

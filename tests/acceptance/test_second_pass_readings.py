"""A second pass decides as the first wherever a rule looks past whitespace or carries a state across tokens or lines.

Each text puts a secret on the path of one such reading: a parameter name of several words after a
`;`, a documented name of several words, a quoted value that spans words, a naming word and the value
after it, a pair word and the user before its password, an assignment whose separator holds spaces, a
naming phrase of several words before its separator, a header scheme and its credential, a command
flag and the command it belongs to, the space-separated parameter form, and a link label of several
words. Further texts do the same for the readings that
carry a state from one token to the next or across a line: a parameter name carried on to the next
token, the open labels of a Markdown link, the line a shell command starts on, and a quoted value
that spans tokens. The first pass is pinned exactly, and a second pass over it changes nothing.
"""

import random
import string
from collections.abc import Callable

import pytest

from benchmark import synth
from secret_redactor import DEFAULT_PLACEHOLDER
from secret_redactor import PlaceholderFormat
from secret_redactor import Redactor
from secret_redactor import Stage
from secret_redactor.stages import AuthHeaders
from secret_redactor.stages import Entropy
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import PasswordShapes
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
        'short': synth.random_string(rng, synth.ALNUM, 7),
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
            'password for the staging database [redacted token 1] deploy: `[redacted password 1]`',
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
    'a naming phrase of several words before its separator': [
        ('password {pw};access token={short};', 'password [redacted password 1] token=[redacted token 1]'),
        (
            'the secret is {pw};api key={short}; and more',
            'the secret is [redacted secret 1] key=[redacted api key 1] and more',
        ),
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
    'a parameter name carried on from the semicolon that ends a value': [
        ('X-Api-Key: {pw};data source={value}', 'X-Api-Key: [redacted api key 1];data source={value}'),
        ('the token is {pw};Initial Catalog={value}', 'the token is [redacted token 1];Initial Catalog={value}'),
        ('secret={pw}&b=2;persist security info={value}', 'secret=[redacted secret 1];persist security info={value}'),
        (
            'https://example.com/cb?sig={pw};App Name={value}',
            'https://example.com/cb?sig=[redacted secret 1];App Name={value}',
        ),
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
candidate; with no placeholder in the name the reading is unchanged. The `;` at which such a name
starts ends every value that runs to the end of its token, a header value, a value after a naming
word, a named value and a URL value alike, so no finding takes it in, and the redacted text keeps the
`;` and the name the next token was read under. The open labels of a Markdown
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


WORD_LIKE_PLACEHOLDER = PlaceholderFormat('Redacted{kind}No{n}x')
"""A placeholder form that reads like a capitalized word."""

SPACED_NAME_ENDS: list[tuple[str, int, list[Callable[..., Stage]], str, str]] = [
    ('X-Api-Key: {value};data source={long}', 28, [AuthHeaders, Entropy], '{value}', 'api key'),
    ('password {value};user id={long}', 30, [Keywords, Entropy], '{value}', 'password'),
    ('token={value}&x=1;Initial Catalog={long}', 28, [KeyValues, Entropy], '{value}&x=1', 'token'),
    ('secret={value}&b=2;persist security info={long}', 28, [KeyValues, Entropy], '{value}&b=2', 'secret'),
]
"""A lead whose value runs to the end of its token, a `;`, a parameter name of several words and a long value.

The long value alone is shorter than the `min_length` of `Entropy`, and the last word of the name
with its `=` and the value is not: a finding that took in the `;` and the first word of the name
would leave a second pass scoring that token whole. Each case names a pairing of two stages that
reads it, the value of the lead the first finding is (a named value whose first parameter boundary is a `&`
keeps the `&` and what follows it up to the `;`) and its kind.
"""


def spaced_name_pipelines(stages: list[Callable[..., Stage]], form: PlaceholderFormat) -> list[Redactor]:
    return [
        Redactor(default_rules(placeholder=form), placeholder=form),
        Redactor([make(placeholder=form) for make in stages], placeholder=form),
        Redactor([*default_rules(placeholder=form), PasswordShapes(placeholder=form)], placeholder=form),
    ]


@pytest.mark.parametrize('form', [DEFAULT_PLACEHOLDER, WORD_LIKE_PLACEHOLDER], ids=['default form', 'word-like form'])
@pytest.mark.parametrize(
    ('template', 'length', 'stages', 'first', 'kind'), SPACED_NAME_ENDS, ids=[case[0] for case in SPACED_NAME_ENDS]
)
def test_a_value_ends_before_the_semicolon_of_a_parameter_name_of_several_words_and_a_second_pass_changes_nothing(
    form: PlaceholderFormat, template: str, length: int, stages: list[Callable[..., Stage]], first: str, kind: str
) -> None:
    rng = random.Random(SEED)
    # Lowercase letters and a digit: no pipeline here reads the value as a password by its shape alone.
    value = synth.random_string(rng, string.ascii_lowercase, 11) + '7'
    long = synth.random_string(rng, synth.ALNUM, length)
    text = template.format(value=value, long=long)
    lead = first.format(value=value)
    redacted = text.replace(lead, form.render(kind, 1), 1)

    for redactor in spaced_name_pipelines(stages, form):
        redaction = redactor.redact_with_findings(text)

        assert [text[finding.start : finding.end] for finding in redaction.findings] == [lead]
        assert redaction.text == redacted
        assert redactor.redact(redaction.text) == redaction.text


NAMING_PHRASES_AFTER_A_SEMICOLON = [
    ('password {value};access token={short};', 'password {password} token={token}'),
    ('the secret is {value};api key={short}; and more', 'the secret is {secret} key={api_key} and more'),
    ('password {value};Access Token={short};', 'password {password};Access Token={token}'),
]
"""A value that runs to the end of its token, a `;`, a naming phrase of several words, `=` and a short value.

The name of the assignment is the last word of the phrase, the one glued to the `=`, and a space
stands before it, so the short value takes the shared value end with the closing `;` and is long
enough to report. Reading the `;` before the phrase instead would end the value before the closing
`;`, too short to report, while a second pass, after the value of the lead took in the `;` and the
first word, would read the last word alone and report it. Before a capitalized phrase, which starts a
parameter name of several words, the value of the lead ends before the `;` and the text keeps it.
"""
PHRASE_PLACEHOLDERS = {'password': 'password', 'token': 'token', 'secret': 'secret', 'api_key': 'api key'}


def naming_phrase_pipelines(form: PlaceholderFormat) -> dict[str, Redactor]:
    return {
        'keywords': Redactor([Keywords(placeholder=form)], placeholder=form),
        'default rules': Redactor(default_rules(placeholder=form), placeholder=form),
        'key values and keywords': Redactor([KeyValues(placeholder=form), Keywords(placeholder=form)], placeholder=form),
    }


@pytest.mark.parametrize('form', [DEFAULT_PLACEHOLDER, WORD_LIKE_PLACEHOLDER], ids=['default form', 'word-like form'])
@pytest.mark.parametrize('pipeline', ['keywords', 'default rules', 'key values and keywords'])
@pytest.mark.parametrize(
    ('template', 'redacted'), NAMING_PHRASES_AFTER_A_SEMICOLON, ids=[case[0] for case in NAMING_PHRASES_AFTER_A_SEMICOLON]
)
def test_the_name_after_a_naming_phrase_is_the_word_glued_to_the_separator_and_a_second_pass_changes_nothing(
    form: PlaceholderFormat, pipeline: str, template: str, redacted: str
) -> None:
    rng = random.Random(SEED)
    # Lowercase letters and a digit: no pipeline here reads the value as a password by its shape alone.
    value = synth.random_string(rng, string.ascii_lowercase, 11) + '7'
    short = synth.random_string(rng, synth.ALNUM, 7)
    redactor = naming_phrase_pipelines(form)[pipeline]
    placeholders = {name: form.render(kind, 1) for name, kind in PHRASE_PLACEHOLDERS.items()}

    once = redactor.redact(template.format(value=value, short=short))

    assert once == redacted.format(**placeholders)
    assert redactor.redact(once) == once


@pytest.mark.parametrize(
    ('template', 'redacted'),
    [
        ('X-Api-Key: {value};Name={long}', 'X-Api-Key: [redacted api key 1]'),
        ('password={value};x dbname=orders', 'password=[redacted password 1] dbname=orders'),
        ('password "{value};Data Source=x"', 'password "[redacted password 1]"'),
        ('the token is `{value};User ID=x`', 'the token is `[redacted token 1]`'),
    ],
)
def test_a_value_keeps_a_semicolon_before_a_name_of_one_word_before_words_that_make_no_name_or_inside_quotes(
    template: str, redacted: str
) -> None:
    rng = random.Random(SEED)
    filled = {'value': synth.random_string(rng, synth.ALNUM, 12), 'long': synth.random_string(rng, synth.ALNUM, 28)}
    redactor = Redactor(default_rules())

    once = redactor.redact(template.format(**filled))

    assert once == redacted.format(**filled)
    assert redactor.redact(once) == once

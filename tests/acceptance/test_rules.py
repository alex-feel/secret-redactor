"""Acceptance tests of the built-in rule stages, driven through the public API."""

import asyncio
import importlib
import inspect
import math
import random
import re
import threading
from collections import Counter
from collections.abc import Callable
from types import ModuleType

import pytest

import secret_redactor
from benchmark import synth
from secret_redactor import DEFAULT_PLACEHOLDER
from secret_redactor import Kind
from secret_redactor import PlaceholderFormat
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import Stage
from secret_redactor import stages
from secret_redactor.stages import Entropy
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import builtin_token_shapes
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.helpers import check_redaction
from tests.stages import russian

SEED = 20261208
"""The fixed seed of every generated secret in these tests."""

DRAWS = 1000
MARKS = ('.', ',', ';', '!', '?', ')')
MIN_BITS_PER_CHAR = 4.0
"""The default entropy threshold of the `Entropy` stage, which the documented definition uses."""

_NAME_LIKE_START = re.compile(r'[A-Za-z_][A-Za-z0-9_.-]*(?::=|[=:])|--?[A-Za-z_][A-Za-z0-9_.-]*=')


def bits_per_char(value: str) -> float:
    counts = Counter(value)
    return -sum(count / len(value) * math.log2(count / len(value)) for count in counts.values())


def reads_as_assignment(secret: str) -> bool:
    """Tell whether a generated secret reads as an assignment by the documented definition.

    Returns:
        Whether it opens with a name-like start and `=`, `:` or `:=`, or with one or two dashes, a
        name-like start and `=`, as a command-line option does, and its text after them is too short
        or too regular to be random.
    """
    start = _NAME_LIKE_START.match(secret)
    return start is not None and bits_per_char(secret[start.end() :]) < MIN_BITS_PER_CHAR


def covered(redactor: Redactor, text: str) -> set[int]:
    return {offset for finding in redactor.find(text) for offset in range(finding.start, finding.end)}


def judge_draw(redactor: Redactor, secret: str, mark: str) -> bool:
    """Assert what the documented definition promises for a secret followed by a punctuation mark.

    A secret that reads as an assignment is left unflagged, and every other secret is covered in full.

    Returns:
        Whether the secret reads as an assignment.
    """
    text = f'the new value is {secret}{mark} keep it safe'
    start = len('the new value is ')
    offsets = set(range(start, start + len(secret)))
    found = covered(redactor, text)
    if reads_as_assignment(secret):
        assert not offsets & found, secret
        return True
    assert offsets <= found, secret
    return False


def test_32_char_secret_followed_by_punctuation_is_caught() -> None:
    rng = random.Random(SEED)
    redactor = Redactor(default_rules())
    assignments = sum(judge_draw(redactor, synth.make_password(rng, 32), MARKS[index % len(MARKS)]) for index in range(DRAWS))

    assert assignments <= DRAWS // 100, assignments


@pytest.mark.parametrize('dashes', ['-', '--'])
def test_a_32_char_secret_that_opens_like_an_option_is_judged_as_an_assignment(dashes: str) -> None:
    rng = random.Random(SEED)
    redactor = Redactor(default_rules())
    name = f'{dashes}k='
    regular = name + synth.random_string(rng, 'ab', 32 - len(name))
    random_tail = name + synth.random_string(rng, synth.ALNUM + '!#%*+^~', 32 - len(name))

    assert judge_draw(redactor, regular, '.')
    assert not judge_draw(redactor, random_tail, '.')


def unquoted_value(password: str) -> str:
    """Return what the documented definition takes of a password written unquoted before a space.

    One trailing sentence mark, or a closer without its opener, is not part of an unquoted value.

    Returns:
        The password, without such a final character.
    """
    last = password[-1]
    closers = {')': '(', ']': '[', '}': '{', '>': '<'}
    if last in '.,;:!?' or (last in closers and password.count(closers[last]) < password.count(last)):
        return password[:-1]
    return password


def test_named_password_caught_in_russian_and_english() -> None:
    rng = random.Random(SEED)
    redactor = Redactor([Keywords()])
    passwords = [synth.make_password(rng, rng.randint(10, 18)) for _ in range(20)]
    passwords += [synth.make_human_password(rng) for _ in range(10)]
    for password in passwords:
        forms = [
            (f'Password for the staging database: `{password}`', password),
            (f'set the admin password to {password}, then restart the service', password),
            (f'the password: {password}', password),
            (f'api key {password} and the rest stays', unquoted_value(password)),
            (f'{russian.NEW} {russian.PASSWORD} {russian.TO} {russian.SERVER} `{password}`', password),
            (f'{russian.SET} {russian.PASSWORD} {password}, ok', password),
            (f'{russian.PASSWORD}: {password}', password),
        ]
        for text, value in forms:
            redaction = redactor.redact_with_findings(text)

            assert [text[f.start : f.end] for f in redaction.findings] == [value], text
            assert value not in redaction.text, text


def test_a_secret_assigned_with_blanks_around_the_equals_sign_is_replaced_in_russian_and_english() -> None:
    rng = random.Random(SEED)
    redactor = Redactor(default_rules())
    for _ in range(20):
        password = synth.make_password(rng, rng.randint(8, 24))
        access_key = rng.choice(synth.LETTERS) + synth.random_string(rng, synth.ALNUM + '/+', 39)
        forms = [
            (f'DB_PASSWORD = "{password}"', password, Kind.PASSWORD),
            (f'[database]\nhost = db.example.com\ndb_password = {password}\n', password, Kind.PASSWORD),
            (f"client_secret = '{password}'", password, Kind.SECRET),
            (f'[default]\naws_secret_access_key = {access_key}', access_key, Kind.API_KEY),
            (f'I put db_password = {password} into settings.toml, see the ticket', password, Kind.PASSWORD),
            (f'{russian.SET} в settings.toml db_password = {password} и перезапусти', password, Kind.PASSWORD),
        ]
        for text, value, kind in forms:
            redaction = redactor.redact_with_findings(text)

            assert [(text[f.start : f.end], f.kind) for f in redaction.findings] == [(value, kind)], text
            assert value not in redaction.text, text
            assert redactor.redact(redaction.text) == redaction.text, text


@pytest.mark.parametrize('text', ['timeout = 30', 'retries = 5\nlog_level = info', 'auth_backend = ldap'])
def test_an_ordinary_setting_with_blanks_around_the_equals_sign_stays(text: str) -> None:
    assert Redactor(default_rules()).redact(text) == text


@pytest.mark.parametrize(('text', 'redacted'), [('secret_name = "prod/db/main"', 'secret_name = "[redacted secret 1]"')])
def test_a_plain_value_under_a_secret_name_with_blanks_around_the_equals_sign_is_replaced(text: str, redacted: str) -> None:
    """The rules page states this cost of the spaced assignment."""
    assert Redactor(default_rules()).redact(text) == redacted


@pytest.mark.parametrize(
    ('text', 'redacted'),
    [
        ('auth_token = get_token()', 'auth_token = get_token()'),
        ('password = input("Password: ")', 'password = input("[redacted password 1]")'),
    ],
)
def test_a_call_under_a_secret_name_with_blanks_around_the_equals_sign_keeps_the_call(text: str, redacted: str) -> None:
    """The rules page states that a call stays and that `Keywords` still reports the quoted prompt."""
    assert Redactor(default_rules()).redact(text) == redacted


ENV_DUMP = (
    'HOME=/home/runner\nOLDPWD=/tmp\nPWD=/srv/app/releases/current\nSHELL=/bin/bash\nUSER=runner\n'
    'the deploy ran in /srv/app/releases/current'
)


@pytest.mark.parametrize(
    'text',
    [
        ENV_DUMP,
        'PWD=/home/runner/work/app',
        'PWD=~/projects/site',
        'PWD=./build',
        'export PWD=/opt/tool',
        'pwd=/etc/app/conf.d',
        'declare -x PWD="/var/lib/app"',
    ],
)
def test_the_working_directory_of_an_environment_dump_stays_as_written(text: str) -> None:
    assert Redactor(default_rules()).redact(text) == text


def test_a_password_parameter_that_is_no_path_or_follows_a_separator_is_still_replaced() -> None:
    rng = random.Random(SEED)
    redactor = Redactor(default_rules())
    for _ in range(20):
        password = synth.make_password(rng, rng.randint(10, 20), alphabet=synth.ALNUM + '!#$%*+^~')
        while set(password) & set(';&,='):
            password = synth.make_password(rng, rng.randint(10, 20), alphabet=synth.ALNUM + '!#$%*+^~')
        forms = [
            f'password={password}',
            f'pwd={password}',
            f'PWD={password}',
            f'host=db.example.com user=app password={password}',
            f'Server=db.example.com;Uid=app;Pwd={password};',
            'Server=db.example.com;Pwd=/x1/y2',
        ]
        for text in forms:
            value = '/x1/y2' if text.endswith('/x1/y2') else password
            redaction = redactor.redact_with_findings(text)

            assert [(text[f.start : f.end], f.kind) for f in redaction.findings] == [(value, Kind.PASSWORD)], text


def test_a_long_random_password_that_starts_with_a_slash_is_still_found() -> None:
    rng = random.Random(SEED)
    for _ in range(20):
        value = '/' + synth.random_string(rng, synth.ALNUM, 36)
        text = f'PWD={value}'

        redaction = Redactor(default_rules()).redact_with_findings(text)

        assert [(text[f.start : f.end], f.kind, f.stages) for f in redaction.findings] == [
            (value, Kind.SECRET, ('entropy',))
        ], text


def generated_texts(rng: random.Random, count: int) -> list[str]:
    shapes = builtin_token_shapes()
    pieces: list[Callable[[], str]] = [
        lambda: f'the password is {synth.make_password(rng, 14)}',
        lambda: f'password: `{synth.make_human_password(rng)}`',
        lambda: f'export DB_PASSWORD={synth.make_password(rng, 12)}',
        lambda: f'db_password = {synth.make_password(rng, 12)}',
        lambda: f'client_secret = "{synth.make_password(rng, 16)}"',
        lambda: f'curl -u admin:{synth.make_password(rng, 10)} https://api.example.com/v1/items',
        lambda: synth.make_credential_url(rng, synth.make_password(rng, 12)).text,
        lambda: f'token {synth.make_token(rng.choice(shapes), rng)} works',
        lambda: f'Authorization: Bearer {synth.random_string(rng, synth.ALNUM, 30)}',
        lambda: f'value {synth.make_password(rng, 36)}.',
        lambda: f'commit {synth.make_hex(rng, 40)} and {synth.make_package_url(rng)}',
        lambda: f'{russian.PASSWORD} {synth.make_password(rng, 12)}, ok',
        lambda: f'creds: admin / {synth.make_password(rng, 12)}',
        lambda: 'nothing secret here, just words and v1.2.3',
    ]
    texts = []
    for _ in range(count):
        chosen = [rng.choice(pieces)() for _ in range(rng.randint(1, 5))]
        texts.append(rng.choice(['\n', ' ', '; ']).join(chosen))
    return texts


def linked_texts(rng: random.Random) -> list[str]:
    """Make Markdown links whose label of several words opens with a generated value and whose target is long.

    Returns:
        The links, alone, after a naming word and inside parentheses.
    """
    texts = []
    for length in (31, 40):
        value = synth.make_password(rng, length)
        target = f'notes/{synth.random_string(rng, synth.ALNUM, 12)}.md#version-2-{synth.random_string(rng, synth.ALNUM, 24)}'
        link = f'[{value} release notes]({target})'
        texts += [link, f'password: {link}', f'(see {link})', f'!{link}']
    first, second = synth.make_password(rng, 20), synth.make_password(rng, 20)
    texts.append(f'[{first}[{second} release notes]({target}) ([]label release notes]({target[::-1]})')
    return texts


def glued_texts(rng: random.Random, token: str) -> list[str]:
    """Make texts in which a provider token is glued in front of an anchor, as pasted text sometimes has it.

    Returns:
        The texts.
    """
    value = synth.make_password(rng, 14, alphabet=synth.ALNUM + '!#$%*+-=^_~')
    anchors = ['Authorization: Bearer ', '"Authorization": "Bearer ', 'X-Api-Key: ', 'curl -u admin:', ';Password=']
    return [f'{token}{anchor}{value}' for anchor in anchors]


def test_second_pass_changes_nothing() -> None:
    rng = random.Random(SEED)
    redactor = Redactor(default_rules())
    shape = next(shape for shape in builtin_token_shapes() if shape.id == 'github-fine-grained-pat')
    long_token = synth.make_token(shape, rng)
    texts = [
        f'the password is {synth.make_password(rng, 14)} {synth.random_string(rng, synth.ALNUM, 12)} done',
        f'password {long_token} `{synth.make_password(rng, 12)}`',
        f'password for {long_token}: `{synth.make_password(rng, 12)}`',
        *linked_texts(rng),
        *glued_texts(rng, long_token),
        *generated_texts(rng, 300),
    ]
    for text in texts:
        once = redactor.redact(text)

        assert redactor.redact(once) == once, text
    assert redactor.redact(texts[1]).startswith('password [redacted token 1] `')


def token_of(shape_id: str, rng: random.Random) -> str:
    return synth.make_token(next(shape for shape in builtin_token_shapes() if shape.id == shape_id), rng)


def test_second_pass_changes_nothing_for_glued_provider_tokens() -> None:
    shapes = builtin_token_shapes()
    redactors = [Redactor(default_rules()), Redactor([TokenShapes()])]
    for first in shapes:
        for second in shapes:
            rng = random.Random(f'{SEED}-{first.id}-{second.id}')
            text = synth.make_token(first, rng) + synth.make_token(second, rng)
            for redactor in redactors:
                once = redactor.redact(text)

                assert redactor.redact(once) == once, (first.id, second.id)


def test_first_pass_over_glued_provider_tokens_is_pinned() -> None:
    rng = random.Random(SEED)
    access_key, bot_token = token_of('aws-access-token', rng), token_of('telegram-bot-token', rng)
    first_pat, second_pat = token_of('github-pat', rng), token_of('github-pat', rng)
    jwt, gitlab = token_of('jwt', rng), token_of('gitlab-pat', rng)
    api_key, webhook = token_of('openai-api-key', rng), token_of('slack-webhook-url', rng)
    redactor = Redactor(default_rules())
    expected = {
        f'{access_key}{bot_token}': f'{access_key}[redacted token 1]',
        f'{api_key}{webhook}': f'{api_key}[redacted token 1]',
        f'{first_pat}{second_pat}': '[redacted token 1]',
        f'{jwt}{gitlab}': '[redacted token 1]',
        f'key {access_key} then {bot_token}.': 'key [redacted token 1] then [redacted token 2].',
        f'Authorization: Bearer {jwt}{gitlab}': 'Authorization: Bearer [redacted token 1]',
    }

    for text, redacted in expected.items():
        assert redactor.redact(text) == redacted, text
        assert redactor.redact(redacted) == redacted, text


def test_a_secret_glued_to_a_placeholder_is_left_to_other_stages() -> None:
    rng = random.Random(SEED)
    token = token_of('github-pat', rng)
    redactor = Redactor(default_rules())

    assert redactor.redact(f'see [redacted token 1]{token}') == f'see [redacted token 1]{token}'
    assert redactor.redact(f'see [redacted token 1] {token}') == 'see [redacted token 1] [redacted token 2]'


NAME_PIPELINES: dict[str, Callable[[], list[Stage]]] = {
    'default rules': default_rules,
    'token shapes and keywords': lambda: [TokenShapes(), Keywords()],
    'token shapes and key values': lambda: [TokenShapes(), KeyValues()],
}


@pytest.mark.parametrize('pipeline', sorted(NAME_PIPELINES))
@pytest.mark.parametrize(
    'template',
    [
        'Pass=chae;h {token}=',
        'Pass=chae;h {token}=x',
        'Pass=chae;h Source {token}=',
        'secret=chae;App {token}= value',
        '"Server=db.example.com;Pass=chae;h {token}=x"',
        '`Server=db.example.com;Pass=chae;h {token}=x`',
    ],
)
def test_a_value_before_a_parameter_name_that_holds_a_secret_keeps_its_first_pass(pipeline: str, template: str) -> None:
    token = token_of('gitlab-rrt', random.Random(SEED))
    redactor = Redactor(NAME_PIPELINES[pipeline]())

    once = redactor.redact(template.format(token=token))

    assert once == template.format(token='[redacted token 1]')
    assert redactor.redact(once) == once


def test_a_value_before_a_semicolon_whose_name_reaches_its_equals_sign_before_a_placeholder_is_found() -> None:
    redactor = Redactor(default_rules())
    text = 'Server=db.example.com;Password=Xy7pw9Kq2;User ID=[redacted password 1]'

    once = redactor.redact(text)

    assert once == 'Server=db.example.com;Password=[redacted password 2];User ID=[redacted password 1]'
    assert redactor.redact(once) == once


def test_a_value_before_a_semicolon_whose_name_runs_into_a_placeholder_is_left_to_other_stages() -> None:
    redactor = Redactor(default_rules())
    text = 'Server=db.example.com;Password=Xy7pw9Kq2;h [redacted token 1]=x'

    assert redactor.redact(text) == text
    assert redactor.redact(text.replace(';h ', ';h So')) == text.replace(';h ', ';h So')


def test_a_value_before_a_semicolon_whose_words_cannot_begin_a_name_before_a_placeholder_is_found() -> None:
    redactor = Redactor(default_rules())
    text = 'Server=db.example.com;Password=Xy7pw9Kq2;h lo[redacted token 1]=x'

    once = redactor.redact(text)

    assert once == 'Server=db.example.com;Password=[redacted password 1] lo[redacted token 1]=x'
    assert redactor.redact(once) == once


@pytest.mark.parametrize('pipeline', sorted(NAME_PIPELINES))
@pytest.mark.parametrize('glued', ['lo', 'So'])
def test_a_secret_glued_behind_part_of_a_word_of_a_parameter_name_keeps_its_first_pass(pipeline: str, glued: str) -> None:
    token = token_of('gitlab-rrt', random.Random(SEED))
    redactor = Redactor(NAME_PIPELINES[pipeline]())

    once = redactor.redact(f'Pass=Xy7pw9Kq2;h {glued}{token}=x')

    assert token not in once
    assert redactor.redact(once) == once


@pytest.mark.parametrize('template', ['Pass=chae;h {key}=', 'Pass=chae;h Source {key}=x', 'secret=chae;App {key}= value'])
def test_a_placeholder_of_any_form_ends_the_parameter_name_that_runs_into_it(template: str) -> None:
    form = PlaceholderFormat('Redacted{kind}No{n}x')
    key = token_of('twilio-api-key', random.Random(SEED))
    redactor = Redactor(default_rules(placeholder=form), placeholder=form)

    once = redactor.redact(template.format(key=key))

    assert once == template.format(key='Redactedapi keyNo1x')
    assert redactor.redact(once) == once


THROUGH_TEMPLATES = (
    'Pass=abc;h {secret} Source={value}',
    'Pass=abc;{secret} Source={value}',
    'Pass=abc;h {secret} Info Source={value}',
    'Pass=abc;h {secret} {other} Source={value}',
)
"""A parameter name whose earlier words hold a secret, and a value that alone is shorter than `Entropy`'s `min_length`."""
WORD_LIKE_PLACEHOLDER = PlaceholderFormat('Redacted{kind}No{n}x')


def through_values(*, kind: str) -> dict[str, str]:
    """Make the secrets of a name and a value of 28 random letters and digits.

    Returns:
        Capitalized provider tokens for kind `token`, or capitalized random strings that `Entropy`
        reports for kind `secret`, and the value.
    """
    rng = random.Random(SEED)
    if kind == 'token':
        secrets = [token_of('gitlab-rrt', rng), token_of('gitlab-rrt', rng)]
    else:
        secrets = ['Q' + synth.random_string(rng, synth.ALNUM, 39) for _ in range(2)]
    return {'secret': secrets[0], 'other': secrets[1], 'value': synth.random_string(rng, synth.ALNUM, 28)}


THROUGH_PIPELINES: dict[str, tuple[str, Callable[[PlaceholderFormat], list[Stage]]]] = {
    'default rules': ('token', lambda form: default_rules(placeholder=form)),
    'token shapes and entropy': ('token', lambda form: [TokenShapes(placeholder=form), Entropy(placeholder=form)]),
    'entropy alone': ('secret', lambda form: [Entropy(placeholder=form)]),
}


@pytest.mark.parametrize('form', [DEFAULT_PLACEHOLDER, WORD_LIKE_PLACEHOLDER], ids=['default form', 'word-like form'])
@pytest.mark.parametrize('pipeline', sorted(THROUGH_PIPELINES))
@pytest.mark.parametrize('template', THROUGH_TEMPLATES)
def test_a_parameter_name_that_runs_through_a_replaced_secret_reads_the_same_on_a_second_pass(
    template: str, pipeline: str, form: PlaceholderFormat
) -> None:
    kind, make = THROUGH_PIPELINES[pipeline]
    filled = through_values(kind=kind)
    redactor = Redactor(make(form), placeholder=form)

    once = redactor.redact(template.format(**filled))

    assert once == template.format(secret=form.render(kind, 1), other=form.render(kind, 2), value=filled['value'])
    assert redactor.redact(once) == once


SPACED_KIND_SHAPES = {'api key': ('gcp-api-key', 'heroku-api-key-v2'), 'private key': ('age-secret-key', 'age-secret-key')}
"""Capitalized provider tokens whose kind word holds a space, so a form that writes the kind word bare holds one too."""


@pytest.mark.parametrize(
    ('template', 'kind'), [*((template, 'api key') for template in THROUGH_TEMPLATES), (THROUGH_TEMPLATES[0], 'private key')]
)
@pytest.mark.parametrize('pipeline', ['default rules', 'token shapes and entropy'])
def test_a_parameter_name_that_runs_through_a_placeholder_whose_own_text_holds_a_space_reads_the_same_on_a_second_pass(
    template: str, kind: str, pipeline: str
) -> None:
    rng = random.Random(SEED)
    secret, other = (token_of(shape, rng) for shape in SPACED_KIND_SHAPES[kind])
    value = synth.random_string(rng, synth.ALNUM, 28)
    form = WORD_LIKE_PLACEHOLDER
    redactor = Redactor(THROUGH_PIPELINES[pipeline][1](form), placeholder=form)

    once = redactor.redact(template.format(secret=secret, other=other, value=value))

    written = [once[start:end] for start, end, _, _ in form.finditer(once)]
    assert written
    assert all(' ' in placeholder for placeholder in written)
    assert once == template.format(secret=form.render(kind, 1), other=form.render(kind, 2), value=value)
    assert redactor.redact(once) == once


@pytest.mark.parametrize('pipeline', [lambda: [KeyValues()], default_rules], ids=['key values', 'default rules'])
def test_a_named_value_behind_a_placeholder_in_a_parameter_name_is_still_found(pipeline: Callable[[], list[Stage]]) -> None:
    password = synth.make_password(random.Random(SEED), 14, alphabet=synth.ALNUM)
    redactor = Redactor(pipeline())

    once = redactor.redact(f'Server=db.example.com;User [redacted token 1] Password={password}')

    assert once == 'Server=db.example.com;User [redacted token 1] Password=[redacted password 1]'
    assert redactor.redact(once) == once


@pytest.mark.parametrize(
    ('template', 'redacted'),
    [
        ('Pass=abc;h [redacted token 1] info Source={value}', 'Pass=abc;h [redacted token 1] info [redacted secret 1]'),
        (
            'Pass=abc;h Data [redacted token 1] Info Source={value}',
            'Pass=abc;h Data [redacted token 1] Info [redacted secret 1]',
        ),
        ('Pass=abc;User ID=[redacted token 1] Source={value}', 'Pass=abc;User ID=[redacted token 1] [redacted secret 1]'),
        (
            'Server=db.example.com;User ID=app;Password={value}',
            'Server=db.example.com;User ID=app;Password=[redacted password 1]',
        ),
        ('Data Source=db.example.com;User ID=app;Options={value}', 'Data Source=db.example.com;User ID=app;Options={value}'),
    ],
)
def test_a_name_that_cannot_run_through_a_placeholder_reads_as_before(template: str, redacted: str) -> None:
    value = through_values(kind='token')['value']
    redactor = Redactor(default_rules())

    once = redactor.redact(template.format(value=value))

    assert once == redacted.format(value=value)
    assert redactor.redact(once) == once


def block_and_password() -> tuple[str, str]:
    rng = random.Random(SEED)
    return synth.make_pem_block(rng, 'RSA PRIVATE KEY', size=96), synth.make_password(rng, 14, alphabet=synth.ALNUM)


@pytest.mark.parametrize('form', ['{block}', '--key "{block}"'])
def test_a_private_key_block_counts_as_one_line_where_a_curl_command_starts(form: str) -> None:
    block, password = block_and_password()
    text = f'curl https://api.example.com {form.format(block=block)} -u admin:{password}'
    redactor = Redactor(default_rules())

    redaction = redactor.redact_with_findings(text)

    found = [(text[finding.start : finding.end], finding.kind) for finding in redaction.findings]
    assert found == [(block, Kind.PRIVATE_KEY), (password, Kind.PASSWORD)]
    placeholder = form.format(block='[redacted private key 1]')
    assert redaction.text == f'curl https://api.example.com {placeholder} -u admin:[redacted password 1]'
    assert redactor.redact(redaction.text) == redaction.text


@pytest.mark.parametrize(
    ('template', 'redacted'),
    [
        (
            'curl https://api.example.com\n{block} -u admin:{password}',
            'curl https://api.example.com\n[redacted private key 1] -u admin:[redacted secret 1]',
        ),
        ('SSH_KEY="{block}"\npassword {password}', 'SSH_KEY="[redacted private key 1]"\npassword [redacted password 1]'),
        (
            'export SSH_KEY="{block}" and the password {password}',
            'export SSH_KEY="[redacted private key 1]" and the password [redacted password 1]',
        ),
        (
            'here is the key:\n{block}\nthanks, the password is {password}',
            'here is the key:\n[redacted private key 1]\nthanks, the password is [redacted password 1]',
        ),
        (
            '[the key](https://example.com/{block}) password: {password}',
            '[the key](https://example.com/[redacted private key 1]) password: [redacted password 1]',
        ),
        ('curl https://api.example.com\n-u admin:{password}', 'curl https://api.example.com\n-u admin:{password}'),
    ],
)
def test_every_other_reading_around_a_private_key_block_keeps_its_lines(template: str, redacted: str) -> None:
    block, password = block_and_password()
    redactor = Redactor(default_rules())

    once = redactor.redact(template.format(block=block, password=password))

    assert once == redacted.format(password=password)
    assert redactor.redact(once) == once


def test_no_built_in_time_bound() -> None:
    rng = random.Random(SEED)
    paragraphs = generated_texts(rng, 60)
    text = '\n'.join(paragraphs)
    while len(text) < 1_000_000:
        text = f'{text}\n{text}'
    password = synth.make_password(rng, 14)
    assert password not in text
    text = f'{text}\nthe password is {password}\n{paragraphs[0]}'
    redactor = Redactor(default_rules())

    redaction = redactor.redact_with_findings(text)

    assert len(text) >= 1_000_000
    check_redaction(text, redaction)
    [last] = [finding for finding in redaction.findings if text[finding.start : finding.end] == password]
    assert last.start > len(text) - 10_000
    assert last.kind == Kind.PASSWORD
    assert last.stages
    callables = public_callables(secret_redactor, stages)
    reached = {'Redactor.default', 'Redactor.redact_with_findings', 'Redactor.aredact', 'default_rules', 'Entropy.__init__'}
    assert reached <= set(callables)
    assert_no_limit_parameter(callables)


@pytest.mark.parametrize(
    ('module', 'reached'),
    [
        pytest.param(
            'secret_redactor.stages.onnx',
            {'OnnxTokenClassifier.__init__', 'OnnxTokenClassifier.newmean', 'OnnxTokenClassifier.detect'},
            marks=pytest.mark.onnx,
            id='onnx',
        ),
        pytest.param(
            'secret_redactor.stages.transformers',
            {'TransformersTokenClassifier.__init__', 'TransformersTokenClassifier.detect'},
            marks=pytest.mark.transformers,
            id='transformers',
        ),
    ],
)
def test_no_limit_parameter_on_an_extra_stage(module: str, reached: set[str]) -> None:
    callables = public_callables(importlib.import_module(module))

    assert reached <= set(callables)
    assert_no_limit_parameter(callables)


APPROVED_LIMIT = 'fetch_model'
"""The one public callable whose signature carries a limit: the download timeout of fetching the model files."""


def assert_no_limit_parameter(callables: dict[str, Callable[..., object]]) -> None:
    """Assert that no callable takes a parameter that caps the text, the findings or the time a call may take.

    Args:
        callables: The callables to inspect, by their dotted names.
    """
    for name, callable_ in callables.items():
        parameters = inspect.signature(callable_).parameters
        assert not [p for p in parameters if re.search('limit|timeout|max_len|max_size|max_chars|trunc', p)], name


def public_callables(*modules: ModuleType) -> dict[str, Callable[..., object]]:
    """Collect every public function and every public method of a public class that the modules offer.

    A module offers the names in its `__all__`, or without one every public name it holds that is no
    module, as far as the package defines them. A class contributes its `__init__` and its public
    methods, class methods included, as far as the package defines them.

    Args:
        modules: The modules whose public names to read.

    Returns:
        Each callable by its dotted name, `fetch_model` left out.
    """
    exported = [
        (name, value)
        for module in modules
        for name, value in vars(module).items()
        if name in getattr(module, '__all__', [name])
        and not name.startswith('_')
        and not inspect.ismodule(value)
        and getattr(value, '__module__', '').startswith('secret_redactor')
    ]
    found: dict[str, Callable[..., object]] = {}
    for name, value in exported:
        if name == APPROVED_LIMIT:
            continue
        if not inspect.isclass(value):
            if callable(value):
                found[name] = value
            continue
        for klass in value.__mro__:
            if not klass.__module__.startswith('secret_redactor'):
                continue
            for attribute in vars(klass):
                member = getattr(value, attribute)
                if (attribute == '__init__' or not attribute.startswith('_')) and callable(member):
                    found.setdefault(f'{name}.{attribute}', member)
    return found


class _Blocking:
    """A stage that waits until the test releases it, so a caller's timeout fires while it runs."""

    name = 'blocking'

    def __init__(self) -> None:
        self.started = threading.Event()
        self.release = threading.Event()

    def detect(self, _text: str, /) -> list[Span]:
        self.started.set()
        self.release.wait(30)
        return []


async def test_a_callers_timeout_cancels_aredact() -> None:
    blocking = _Blocking()
    redactor = Redactor([*default_rules(), blocking, FakeStage('idle')])
    try:
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.2):
                await redactor.aredact('export DB_PASSWORD=Xy7-pw-1234')
        assert blocking.started.is_set()
    finally:
        blocking.release.set()


async def test_a_task_cancelled_from_outside_a_callers_timeout_raises_cancelled_error() -> None:
    blocking = _Blocking()
    redactor = Redactor([*default_rules(), blocking])

    async def bounded() -> str:
        async with asyncio.timeout(30):
            return await redactor.aredact('export DB_PASSWORD=Xy7-pw-1234')

    task = asyncio.create_task(bounded())
    try:
        assert await asyncio.to_thread(blocking.started.wait, 10)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert task.cancelled()
    finally:
        blocking.release.set()

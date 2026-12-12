"""Acceptance tests of command lines that pass a secret as an option written `--name=value`, `-name=value` or `-Dname=value`.

An option at the start of a token is the assignment of the name after its dashes, so the default rules
read `--password=VALUE` as they read `password=VALUE`: the value is replaced and the option name stays.
An option named `password` or `pwd` is a credential position, as the bare `password=` at the start of a
token is, so its value is replaced whatever its length. Every value is drawn at run time from a seeded
maker or is a short made-up string.
"""

import random
import uuid

import pytest

from benchmark import synth
from secret_redactor import DEFAULT_PLACEHOLDER
from secret_redactor import Kind
from secret_redactor import PlaceholderFormat
from secret_redactor import Redactor
from secret_redactor.stages import Entropy
from secret_redactor.stages import default_rules
from secret_redactor.stages._positions import assignments
from secret_redactor.stages._text import TextView

SEED = 20261212
"""The fixed seed of every generated value in these tests."""

WORD_LIKE_PLACEHOLDER = PlaceholderFormat('Redacted{kind}No{n}x')
"""A placeholder form that reads like a capitalized word."""


def mixed(rng: random.Random, length: int) -> str:
    """Draw letters and digits until the value holds a lowercase letter, an uppercase letter and a digit.

    Returns:
        The value.
    """
    while True:
        made = synth.random_string(rng, synth.ALNUM, length)
        if any(c.islower() for c in made) and any(c.isupper() for c in made) and any(c.isdigit() for c in made):
            return made


def values() -> dict[str, str]:
    rng = random.Random(SEED)
    return {
        'six': mixed(rng, 6),
        'seven': mixed(rng, 7),
        'docker': mixed(rng, 16),
        'redis': mixed(rng, 14),
        'java': mixed(rng, 12),
        'dotted': mixed(rng, 18),
        'curl': mixed(rng, 24),
        'tick': mixed(rng, 10),
        'quote': mixed(rng, 11),
        'left': mixed(rng, 8),
        'right': mixed(rng, 9),
        'old': mixed(rng, 15),
        'new': mixed(rng, 17),
        'literal': mixed(rng, 12),
        'commit': synth.make_hex(rng, 40),
        'id': str(uuid.UUID(int=rng.getrandbits(128))),
        'digest': synth.make_hex(rng, 64),
        'hash': synth.make_hex(rng, 64),
        'dtoken': mixed(rng, 20),
        'long': mixed(rng, 40),
    }


SECRET_LINES: list[tuple[str, str, list[tuple[str, str]]]] = [
    (
        'mysqldump --user=app --password={six} orders',
        'mysqldump --user=app --password=[redacted password 1] orders',
        [('six', Kind.PASSWORD)],
    ),
    (
        'mysqldump --user=app --password={seven} orders',
        'mysqldump --user=app --password=[redacted password 1] orders',
        [('seven', Kind.PASSWORD)],
    ),
    (
        'docker login --username=ci --password={docker} registry.example.com',
        'docker login --username=ci --password=[redacted password 1] registry.example.com',
        [('docker', Kind.PASSWORD)],
    ),
    ('redis-cli --pass={redis} ping', 'redis-cli --pass=[redacted password 1] ping', [('redis', Kind.PASSWORD)]),
    (
        'java -Dpassword={java} -jar app.jar',
        'java -Dpassword=[redacted password 1] -jar app.jar',
        [('java', Kind.PASSWORD)],
    ),
    (
        'java -Ddb.password={dotted} -jar app.jar',
        'java -Ddb.password=[redacted password 1] -jar app.jar',
        [('dotted', Kind.PASSWORD)],
    ),
    (
        'curl --token={curl} https://api.example.com/v1/items',
        'curl --token=[redacted token 1] https://api.example.com/v1/items',
        [('curl', Kind.TOKEN)],
    ),
    (
        'run `mysql --password={tick} orders` first',
        'run `mysql --password=[redacted password 1] orders` first',
        [('tick', Kind.PASSWORD)],
    ),
    (
        'ssh db "mysql --password={quote} orders"',
        'ssh db "mysql --password=[redacted password 1] orders"',
        [('quote', Kind.PASSWORD)],
    ),
    (
        'mysql --password="{left} {right}" orders',
        'mysql --password="[redacted password 1]" orders',
        [('left right', Kind.PASSWORD)],
    ),
    (
        '-DB_PASSWORD={old}\n+DB_PASSWORD={new}',
        '-DB_PASSWORD=[redacted password 1]\n+DB_PASSWORD=[redacted password 2]',
        [('old', Kind.PASSWORD), ('new', Kind.PASSWORD)],
    ),
    (
        'tool --from-literal=password={literal}',
        'tool --from-literal=password=[redacted password 1]',
        [('literal', Kind.PASSWORD)],
    ),
]
"""A command line, what the default rules make of it, and each replaced value with its kind.

A value named `left right` is the two values joined by a space, as a quoted value holds them.
"""


def secret_text(key: str, filled: dict[str, str]) -> str:
    return ' '.join(filled[part] for part in key.split(' '))


@pytest.mark.parametrize(('template', 'redacted', 'secrets'), SECRET_LINES, ids=[line[0] for line in SECRET_LINES])
def test_the_value_of_an_option_is_replaced_and_the_option_name_stays(
    template: str, redacted: str, secrets: list[tuple[str, str]]
) -> None:
    filled = values()
    text = template.format(**filled)

    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert redaction.text == redacted
    assert [(text[f.start : f.end], f.kind) for f in redaction.findings] == [
        (secret_text(key, filled), kind) for key, kind in secrets
    ]


def test_a_long_random_value_on_an_added_diff_line_takes_the_marker_and_the_name_with_it() -> None:
    rng = random.Random(SEED + 2)
    old, new = mixed(rng, 40), mixed(rng, 40)
    text = f'-API_TOKEN={old}\n+API_TOKEN={new}'
    redactor = Redactor(default_rules())

    redaction = redactor.redact_with_findings(text)

    assert redaction.text == '-API_TOKEN=[redacted token 1]\n[redacted token 2]'
    assert [(text[f.start : f.end], f.kind) for f in redaction.findings] == [
        (old, Kind.TOKEN),
        (f'+API_TOKEN={new}', Kind.TOKEN),
    ]
    assert redactor.redact(redaction.text) == redaction.text


HARMLESS_LINES = [
    'mysql -h db.example.com --password orders',
    'mysql --password= orders',
    'mysql --password=$DB_PASSWORD orders',
    'mysql --password=<password> orders',
    'gh auth login --token=${{GITHUB_TOKEN}}',
    'mysql --password=changeme orders',
    'docker run --password-file=/run/secrets/db app',
    'deploy --commit={commit} --env=prod',
    'tool --id={id} --verbose',
    'docker pull --image=registry.example.com/app@sha256:{digest}',
    'pip install fastgrid==1.4.2 --hash=sha256:{hash}',
    'java -Dtoken={dtoken} -jar app.jar',
    'gcc -O2 -std=c11 -DNDEBUG=1 main.c',
    'sort --key=2 data.txt',
]
"""Command lines whose options hold no secret.

They hold a flag without a value, an empty, inert or path value, ids and digests, and options that
name no secret.
"""


@pytest.mark.parametrize('template', HARMLESS_LINES)
def test_an_option_that_holds_no_secret_stays_as_written(template: str) -> None:
    text = template.format(**values())

    assert Redactor(default_rules()).redact(text) == text


@pytest.mark.parametrize('name', ['password-hash', '--password-hash'])
def test_an_option_whose_name_holds_a_naming_word_loses_its_value_as_the_setting_does(name: str) -> None:
    assert Redactor(default_rules()).redact(f'tool {name}=sha256 run') == f'tool {name}=[redacted password 1] run'


@pytest.mark.parametrize('form', [DEFAULT_PLACEHOLDER, WORD_LIKE_PLACEHOLDER], ids=['default form', 'word-like form'])
@pytest.mark.parametrize('template', [line[0] for line in SECRET_LINES] + HARMLESS_LINES)
def test_a_second_pass_over_a_command_line_changes_nothing(form: PlaceholderFormat, template: str) -> None:
    redactor = Redactor(default_rules(placeholder=form), placeholder=form)

    once = redactor.redact(template.format(**values()))

    assert redactor.redact(once) == once


PASSWORD_OPTION_LINES = [
    ('mysql -u admin --password=root app', 'mysql -u admin --password=[redacted password 1] app'),
    ('mysql --password=secret app', 'mysql --password=[redacted password 1] app'),
    ('mysql --password={five} app', 'mysql --password=[redacted password 1] app'),
    ('tool -password=abc run', 'tool -password=[redacted password 1] run'),
    ('tool --pwd=abc run', 'tool --pwd=[redacted password 1] run'),
    ('tool --PASSWORD=Root1 run', 'tool --PASSWORD=[redacted password 1] run'),
    ('mysql --password="ab cd" app', 'mysql --password="[redacted password 1]" app'),
    ('mysql --password={four}; echo done', 'mysql --password=[redacted password 1] echo done'),
    ('mysql --password=a&n=b app', 'mysql --password=[redacted password 1] app'),
]
"""A command line with an option named `password` or `pwd`, and what the default rules make of it.

Each value is shorter than `KeyValues` reads or has no shape of a secret, so only its position finds it.
"""


def short_values() -> dict[str, str]:
    rng = random.Random(SEED + 1)
    return {'five': mixed(rng, 5), 'four': mixed(rng, 4)}


@pytest.mark.parametrize(('template', 'redacted'), PASSWORD_OPTION_LINES, ids=[line[0] for line in PASSWORD_OPTION_LINES])
def test_the_value_of_an_option_named_password_or_pwd_is_replaced_whatever_its_length(template: str, redacted: str) -> None:
    assert Redactor(default_rules()).redact(template.format(**short_values())) == redacted


def test_a_password_found_after_an_option_is_replaced_wherever_it_repeats() -> None:
    text = 'mysql -u root --password=root'

    assert Redactor(default_rules()).redact(text) == 'mysql -u [redacted password 1] --password=[redacted password 1]'


UNCHANGED_OPTION_LINES = [
    'mysql --password= app',
    'mysql --password=$DB_PASSWORD app',
    'mysql --password=<password> app',
    'mysql --password=changeme app',
    'mysql --password=xxxxxxxx app',
    'mysql --password=true app',
    'mysql --password=/run/secrets/db app',
    'tool --pwd=/srv/app run',
    'tool --password-file=key.txt run',
    'tool --pass=root run',
    'tool --db-password=root run',
    'java -Dpassword=root -jar app.jar',
    'tool ---password=root run',
    'tool (--password=root) run',
    'tool --password: root run',
]
"""Command lines whose option named `password` or `pwd` holds no password, and options of other names with a short value.

The values are empty, inert or paths; the other names stay named settings that `KeyValues` reads with
its minimum length, and a dashed name in another form or place is no option.
"""


@pytest.mark.parametrize('text', UNCHANGED_OPTION_LINES)
def test_an_option_without_a_password_and_an_option_of_another_name_stay_as_written(text: str) -> None:
    assert Redactor(default_rules()).redact(text) == text


@pytest.mark.parametrize('form', [DEFAULT_PLACEHOLDER, WORD_LIKE_PLACEHOLDER], ids=['default form', 'word-like form'])
@pytest.mark.parametrize(
    'template', [line[0] for line in PASSWORD_OPTION_LINES] + UNCHANGED_OPTION_LINES + ['mysql -u root --password=root']
)
def test_a_second_pass_over_a_password_option_changes_nothing(form: PlaceholderFormat, template: str) -> None:
    redactor = Redactor(default_rules(placeholder=form), placeholder=form)

    once = redactor.redact(template.format(**short_values()))

    assert redactor.redact(once) == once


@pytest.mark.parametrize(
    'template',
    [
        '--password: {six}',
        '--password := {six}',
        '--password = {six}',
        '---password={six}',
        '(--password={six})',
        'foo--password={six}',
    ],
)
def test_a_dashed_name_in_any_other_form_or_place_is_no_option(template: str) -> None:
    filled = values()
    text = template.format(**filled)

    read = [(text[slice(*item.name)], text[slice(*item.value)]) for item in assignments(TextView(text))]

    assert ('password', filled['six']) not in read


def test_a_value_that_opens_with_a_name_and_an_equals_sign_is_read_as_an_assignment_of_its_own() -> None:
    filled = values()
    outer = f'password={filled["long"]}'
    option = f'tool --from-literal={outer} run'
    plain = f'a={outer} run'

    assert [option[s.start : s.end] for s in Entropy().detect(option)] == [outer]
    assert [plain[s.start : s.end] for s in Entropy().detect(plain)] == [outer]
    assert Redactor(default_rules()).redact(option) == 'tool --from-literal=[redacted password 1] run'


def test_a_longer_random_password_in_a_value_that_opens_with_a_name_takes_the_option_with_it() -> None:
    password = mixed(random.Random(SEED + 2), 20)

    redacted = Redactor(default_rules()).redact(f'tool --from-literal=password={password} run')

    assert redacted == 'tool [redacted password 1] run'

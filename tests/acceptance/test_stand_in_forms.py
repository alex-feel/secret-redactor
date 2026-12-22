"""A masking mark in square brackets, a Windows reference and make's reference forms stay as written.

A masking tool prints one word in square brackets in place of a value, as `[REDACTED]` or
`[MASKED]`; a Windows batch file writes `%DB_PASSWORD%`; make doubles the dollar of a shell
reference in a recipe or a `:=` assignment, as in `$$DB_PASSWORD` and `$$(cat token.txt)`, refers
to a directory and a path under it, as in `$(CONFIG_DIR)/keys/app.pem`, and calls a function on
references, as in `$(abspath $(BUILD_DIR)/release.key)`. The default rules leave each of these as
written in every credential position, while a bracketed value with a digit, a blank or another
mark, a reference with a default or a second reference in its path, and a generated secret that
holds `$`, `%` or a bracket stay replaced. The costs: a password of letters alone written in square
brackets, one written as a name between percent signs or after `$$`, one that opens with `$` and a
name and goes on with a path, and a secret written as a segment of such a path are not reported by
the rules, unless the secret has the shape of a provider token.
"""

import random

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import PlaceholderFormat
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import builtin_token_shapes
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.stages import russian

SEED = 20261222


def generated_value(length: int = 18) -> str:
    rng = random.Random(SEED)
    return synth.random_string(rng, synth.ALNUM, length) + 'Q7'


def redacted(text: str) -> str:
    redactor = Redactor(default_rules())
    first = redactor.redact(text)
    assert redactor.redact(first) == first
    return first


@pytest.mark.parametrize(
    'text',
    [
        'DB_PASSWORD=[REDACTED]',
        'postgresql://app:[MASKED]@db.example.com/app',
        'Authorization: Bearer [FILTERED]',
        'set PGPASSWORD=%PGPASSWORD%',
        'Server=db.example.com;Database=app;User Id=app;Password=%DB_PASSWORD%;',
        'GITHUB_TOKEN := $$GITHUB_TOKEN',
        'DB_PASSWORD := $${DB_PASSWORD:-changeme}',
        '\texport API_TOKEN=$$(cat /run/secrets/token); ./deploy',
        'SECRET_KEY := $(CONFIG_DIR)/keys/secret.pem',
        'SIGNING_KEY := $(abspath $(BUILD_DIR)/signing/release.key)',
        'API_KEY := $$(cat $(KEY_FILE))',
        f'{russian.NEW} {russian.PASSWORD}: [{russian.PASSWORD}]',
    ],
)
def test_a_stand_in_form_comes_back_as_written(text: str) -> None:
    assert redacted(text) == text


def test_the_inside_of_a_substitution_with_a_doubled_dollar_is_read_as_text() -> None:
    text = 'API_TOKEN := $$(vault read -field=token secret/app)'

    assert redacted(text) == 'API_TOKEN := $$(vault read -field=token [redacted token 1])'


def generated_with(*marks: str) -> str:
    """Make a generated secret with each mark placed inside it.

    Returns:
        The secret.
    """
    value = synth.random_string(random.Random(SEED), synth.ALNUM, 9)
    for position, mark in zip((3, 6), marks, strict=False):
        value = value[:position] + mark + value[position:]
    return value


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('password: [Passw0rd]', 'password: [redacted password 1]'),
        ('password: [hunter2]', 'password: [redacted password 1]'),
        (f'password: [{generated_with("$", "!")}]', 'password: [redacted password 1]'),
        ('password: [MASKED]xxxx', 'password: [redacted password 1]'),
        ('password: [REDACTED FOR PRIVACY]', 'password: [redacted password 1] FOR PRIVACY]'),
        ('set PWD=%DB_PASS:~0,8%', 'set PWD=[redacted password 1]'),
        ('password: !DB_PASS!', 'password: [redacted password 1]'),
        ('password: %APPDATA%\\app\\secret.key', 'password: [redacted password 1]'),
        ('SECRET_KEY=%APPDATA%\\app\\secret.key', 'SECRET_KEY=[redacted secret 1]'),
        ('API_KEY := $$((1+2))', 'API_KEY := [redacted api key 1]'),
        ('API_KEY := $(echo $(cat f))', 'API_KEY := [redacted api key 1] $(cat f))'),
        ('API_KEY := $$(echo $(cat f))', 'API_KEY := [redacted api key 1] $(cat f))'),
        ('TLS_KEY := ${CERT_DIR:-/etc/ssl}/tls.key', 'TLS_KEY := [redacted secret 1]'),
        ('SSL_KEY := $(CONFIG_DIR)/keys/$(ENV).pem', 'SSL_KEY := [redacted secret 1]'),
        ('SSH_KEY := $$HOME/.ssh/id_ed25519', 'SSH_KEY := [redacted secret 1]'),
        ('TLS_KEY := $${CERT_DIR}/tls.key', 'TLS_KEY := [redacted secret 1]'),
        ('SECRET_KEY := $$(CONFIG_DIR)/keys/app.pem', 'SECRET_KEY := [redacted secret 1]'),
        ('password: Pa$$word', 'password: [redacted password 1]'),
        (f'password: {generated_with("$$")}', 'password: [redacted password 1]'),
        (f'password: $(VAR){generated_with()}', 'password: [redacted password 1]'),
        ('password: 100%secure', 'password: [redacted password 1]'),
        (f'password: {generated_with("%", "%")}', 'password: [redacted password 1]'),
        ('password: $$$DB_PASSWORD', 'password: [redacted password 1]'),
        (f'password: $HOME/x${generated_with()}', 'password: [redacted password 1]'),
    ],
)
def test_the_neighbors_of_the_stand_in_forms_stay_replaced(text: str, expected: str) -> None:
    assert redacted(text) == expected


def test_a_reference_with_a_path_is_judged_as_cut_at_a_blank() -> None:
    assert redacted('password: $HOME/a b') == 'password: $HOME/a b'


@pytest.mark.parametrize(
    'text',
    [
        'password: [letmein]',
        'password=[qwertyuiop]',
        'https://admin:[hunter]@example.com/x',
        'password: %Summer2024%',
        'password: $$hunter2',
        'password: $Summer/2024',
    ],
)
def test_the_cost_a_word_like_password_written_in_a_stand_in_form_is_not_reported(text: str) -> None:
    assert redacted(text) == text


def test_the_cost_a_random_segment_of_a_path_under_a_reference_is_not_reported() -> None:
    name = 'K' + synth.random_string(random.Random(SEED), synth.ALNUM, 31)
    text = f'curl $BASE_URL/hooks/{name}'

    assert redacted(text) == text


def test_a_provider_token_in_a_path_under_a_reference_is_still_found_by_its_shape() -> None:
    shape = next(shape for shape in builtin_token_shapes() if shape.id == 'github-pat')
    token = synth.make_token(shape, random.Random(SEED))

    assert redacted(f'SSH_KEY=$(CONFIG_DIR)/keys/{token}') == 'SSH_KEY=$(CONFIG_DIR)/keys/[redacted token 1]'


def with_model(found: str, text: str) -> str:
    model = FakeStage('model', values={found: Kind.SECRET})
    redactor = Redactor([veto(widen(model), by=Allowlist()), *default_rules()])
    first = redactor.redact(text)
    assert redactor.redact(first) == first
    return first


@pytest.mark.parametrize(
    ('found', 'text', 'expected'),
    [
        ('[REDACTED]', 'password: [REDACTED]', 'password: [redacted secret 1]'),
        (
            '[REDACTED]',
            'postgresql://app:[REDACTED]@db.example.com/app',
            'postgresql://app:[redacted secret 1]@db.example.com/app',
        ),
        ('%PGPASSWORD%', 'set PGPASSWORD=%PGPASSWORD%', 'set PGPASSWORD=[redacted secret 1]'),
        ('$$GITHUB_TOKEN', 'GITHUB_TOKEN := $$GITHUB_TOKEN', 'GITHUB_TOKEN := [redacted secret 1]'),
        ('KEY_FILE', 'API_KEY := $$(cat $(KEY_FILE))', 'API_KEY := $$(cat [redacted secret 1])'),
    ],
)
def test_a_model_finding_on_a_stand_in_form_stands(found: str, text: str, expected: str) -> None:
    assert with_model(found, text) == expected


def test_a_model_finding_inside_a_substitution_with_a_doubled_dollar_stops_before_its_closing_parenthesis() -> None:
    value = generated_value()
    expected = 'export DB_PASSWORD=$$(echo [redacted secret 1])'

    assert with_model(value, f'export DB_PASSWORD=$$(echo {value})') == expected


def test_a_caller_template_of_percent_signs_replaces_only_the_generated_value() -> None:
    value = generated_value()
    form = PlaceholderFormat('%{kind}_{n}%')
    redactor = Redactor(default_rules(placeholder=form), placeholder=form)
    tail = ' and password: [REDACTED] and set P=%DB_PASS% and K := $$X and KEY=$(DIR)/keys/app.pem'
    first = redactor.redact(f'DB_PASSWORD={value}{tail}')

    assert first == f'DB_PASSWORD=%password_1%{tail}'
    assert redactor.redact(first) == first

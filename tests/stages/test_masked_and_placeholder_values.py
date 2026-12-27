"""Tests of the partly masked values, the placeholder names and make's `$$` before a path.

A value masked in part, as `abcd****wxyz` or `ab12XXXXXXXXXXXX`, a name built on a placeholder word,
as `YOUR_PASSWORD` or `your_api_key_123`, and a reference with make's `$$` in front and a path after it,
as `$$HOME/.ssh/id_ed25519`, are inert values, so no rule stage reports them in any position it
reads, `TokenShapes` included after a declared prefix, while four runs of `x` stay a value in a
credential position.
"""

import random

import pytest

from benchmark import synth
from secret_redactor.stages import Allowlist
from secret_redactor.stages import AuthHeaders
from secret_redactor.stages import Entropy
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages import builtin_token_shapes
from tests.stages.webhook_urls import discord_url

FORMS = (
    'abcd****wxyz',
    '****1234',
    'ab12XXXXXXXXXXXX',
    '7f3a...xxxx',
    'xxxx-xxxx-1234',
    'your_api_key_123',
    'example123',
    'YOUR_TOKEN_2',
    '$$HOME/.ssh/id_ed25519',
    '$${CERT_DIR}/tls.key',
    '$$(CONFIG_DIR)/keys/app.pem',
)
"""One value of each masked form, placeholder name and doubled-dollar path."""

ASSIGNMENT = 'DB_PASSWORD={v}'
SETTING = 'password: {v}'
PROSE = 'the password is {v} here'
URL = 'postgresql://app:{v}@db.example.com/app'
CONNECTION = 'Server=db.example.com;Uid=app;Pwd={v};'
CURL = 'curl -u admin:{v} https://example.com'
BEARER = 'Authorization: Bearer {v}'
BASIC = 'Authorization: Basic {v}'
GLUED = 'password={v}'
MAKE = 'SSH_KEY := {v}'
SENTENCE = 'token: {v}.'
QUERY = 'https://example.com/api?api_key={v}'

POSITIONS = (ASSIGNMENT, SETTING, PROSE, URL, CONNECTION, CURL, BEARER, BASIC, GLUED, MAKE, SENTENCE, QUERY)
"""Every position a rule stage reads a value from, with `{v}` where the value goes."""

SHAPES = {shape.id: shape for shape in builtin_token_shapes()}
SEED = 20261222


def generated(length: int) -> str:
    return synth.random_string(random.Random(SEED), synth.ALNUM, length)


def detected(stage: KeyValues | Keywords | AuthHeaders | UrlCredentials | Entropy | TokenShapes, text: str) -> list[str]:
    return [text[span.start : span.end] for span in stage.detect(text)]


@pytest.mark.parametrize('form', FORMS)
@pytest.mark.parametrize('template', [ASSIGNMENT, SETTING, CONNECTION, GLUED])
def test_key_values_reports_no_masked_or_placeholder_value(template: str, form: str) -> None:
    assert detected(KeyValues(), template.format(v=form)) == []


@pytest.mark.parametrize('form', FORMS)
@pytest.mark.parametrize('template', [SETTING, PROSE, CONNECTION])
def test_keywords_reports_no_masked_or_placeholder_value(template: str, form: str) -> None:
    assert detected(Keywords(), template.format(v=form)) == []


@pytest.mark.parametrize('form', FORMS)
@pytest.mark.parametrize('template', [URL, CONNECTION, CURL, GLUED, QUERY])
def test_url_credentials_reports_no_masked_or_placeholder_value(template: str, form: str) -> None:
    assert detected(UrlCredentials(), template.format(v=form)) == []


@pytest.mark.parametrize('form', FORMS)
@pytest.mark.parametrize('template', [BEARER, BASIC])
def test_auth_headers_reports_no_masked_or_placeholder_value(template: str, form: str) -> None:
    assert detected(AuthHeaders(), template.format(v=form)) == []


@pytest.mark.parametrize(
    'token',
    [
        SHAPES['github-pat'].prefixes[0] + '1234' + 'x' * 32,
        SHAPES['github-fine-grained-pat'].prefixes[0] + '1234' + 'x' * 78,
        SHAPES['github-pat'].prefixes[0] + 'example1' + generated(28),
    ],
)
def test_token_shapes_reports_no_prefix_followed_by_a_masked_tail_or_a_placeholder_name(token: str) -> None:
    assert detected(TokenShapes(), f'see {token} now') == []


def test_token_shapes_still_reports_a_prefix_followed_by_a_random_body() -> None:
    token = synth.make_token(SHAPES['github-pat'], random.Random(f'{SEED}-masked'))

    assert detected(TokenShapes(), f'see {token} now') == [token]


def test_a_masked_value_after_a_naming_word_that_matches_no_token_shape_is_no_value() -> None:
    text = 'key ' + 'AK' + 'IA' + '1234' + 'X' * 8 + ' here'

    assert detected(Keywords(), text) == []
    assert detected(TokenShapes(), text) == []


def test_entropy_still_reports_a_random_value_with_asterisks_glued_after_it() -> None:
    value = generated(32)

    assert detected(Entropy(), f'see {value}*** now') == [f'{value}***']


@pytest.mark.parametrize('template', [URL, CONNECTION])
def test_url_credentials_still_reports_four_runs_of_x(template: str) -> None:
    value = 'xxxx-xxxx-xxxx-xxxx'

    assert detected(UrlCredentials(), template.format(v=value)) == [value]


@pytest.mark.parametrize('template', [BEARER, BASIC])
def test_auth_headers_still_reports_four_runs_of_x(template: str) -> None:
    value = 'xxxx-xxxx-xxxx-xxxx'

    assert detected(AuthHeaders(), template.format(v=value)) == [value]


@pytest.mark.parametrize('value', ['YOUR_PASSWORD', 'my-sample-token'])
@pytest.mark.parametrize(
    'template',
    [URL, CONNECTION, CURL, GLUED, QUERY, 'https://example.com/cb#access_token={v}'],
)
def test_url_credentials_leaves_a_placeholder_name_without_a_digit(template: str, value: str) -> None:
    assert detected(UrlCredentials(), template.format(v=value)) == []


@pytest.mark.parametrize('value', ['YOUR_PASSWORD', 'my-sample-token'])
@pytest.mark.parametrize('template', [BEARER, BASIC, 'X-Api-Key: {v}'])
def test_auth_headers_leaves_a_placeholder_name_without_a_digit(template: str, value: str) -> None:
    assert detected(AuthHeaders(), template.format(v=value)) == []


def test_a_placeholder_name_without_a_digit_under_a_name_is_no_value() -> None:
    assert detected(KeyValues(), 'SECRET_FILE=.env.example') == []
    assert detected(Keywords(), 'password: example.') == []


def test_token_shapes_leaves_a_prefix_followed_by_a_placeholder_name_without_a_digit() -> None:
    prefix = SHAPES['github-fine-grained-pat'].prefixes[0]
    placeholder = prefix + 'your_token_' + 'abc' * 23 + 'ab'
    own = prefix + 'my_own_token_' + 'abc' * 23

    assert detected(TokenShapes(), f'see {placeholder} now') == []
    assert detected(TokenShapes(), f'see {own} now') == [own]


def test_token_shapes_leaves_a_webhook_url_whose_body_is_a_placeholder_name_without_a_digit() -> None:
    placeholder = discord_url('your-webhook-token-' + 'abc' * 16 + 'a')
    own = discord_url('my_own_webhook_token_' + 'abc' * 15 + 'ab')

    assert detected(TokenShapes(), f'post to {placeholder} please') == []
    assert detected(TokenShapes(), f'post to {own} please') == [own]


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('token: abcd*wxyz,', 'abcd*wxyz,'),
        ('password: abcd*wxyz,', 'abcd*wxyz,'),
        ('password: abcd*wxyz)', 'abcd*wxyz)'),
        ('password: yourself_key_123,', 'yourself_key_123,'),
        ('password: yourself2024,', 'yourself2024,'),
        ('TOKEN=Samples-123;', 'Samples-123;'),
    ],
)
@pytest.mark.parametrize('stage', [KeyValues(), Keywords()], ids=['key-values', 'keywords'])
def test_a_neighbor_of_the_masked_and_placeholder_forms_with_a_glued_mark_is_reported_with_it(
    stage: KeyValues | Keywords, text: str, value: str
) -> None:
    assert detected(stage, text) == [value]


@pytest.mark.parametrize(('template', 'form'), [(template, form) for template in POSITIONS for form in FORMS])
def test_the_allowlist_marks_no_character_of_a_masked_or_placeholder_value(template: str, form: str) -> None:
    text = template.format(v=form)
    start = template.index('{v}')
    marked = {offset for span in Allowlist().detect(text) for offset in range(span.start, span.end)}

    assert not marked.intersection(range(start, start + len(form)))

"""A partly masked value, a placeholder name and make's `$$` before a path stay as written.

People paste a token they have cut, as `abcd****wxyz` or `ab12XXXXXXXXXXXX`, tutorials and templates
write a placeholder name where the value goes, as `your_api_key_123` or `example123`, and make
doubles the dollar of a reference with a path in a recipe or a `:=` assignment, as in
`$$HOME/.ssh/id_ed25519`. The default rules leave each of these as written in every credential
position, while a run of `x` inside a word or between digits alone, a value with another mark or
with more than 8 characters beside the run, and a placeholder word that runs on into letters or
holds another character stay replaced. The costs: a password holding three asterisks in a row or
such a run of `x`, one built on a placeholder word, with or without a digit, and a word-like one
after `$$` with a path are not reported by the rules.
"""

import random

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import builtin_token_shapes
from secret_redactor.stages import default_rules
from tests.stages.webhook_urls import discord_url

SEED = 20261222
GITHUB_PREFIX = next(shape.prefixes[0] for shape in builtin_token_shapes() if shape.id == 'github-pat')
FINE_GRAINED_PREFIX = next(shape.prefixes[0] for shape in builtin_token_shapes() if shape.id == 'github-fine-grained-pat')


def generated(alphabet: str, length: int) -> str:
    return synth.random_string(random.Random(SEED), alphabet, length)


def redacted(text: str) -> str:
    redactor = Redactor(default_rules())
    first = redactor.redact(text)
    assert redactor.redact(first) == first
    return first


@pytest.mark.parametrize(
    'text',
    [
        'api_key: ****' + generated(synth.DIGITS, 4),
        'api_key: ' + generated(synth.LETTERS, 4) + '****',
        'api_key: abcd****wxyz',
        'token: ' + GITHUB_PREFIX + '1234' + 'x' * 32,
        'password: 7f3a...xxxx',
        'Server=db.example.com;Database=app;User Id=app;Pwd=xxxx-xxxx-1234;',
        'API_KEY=your_api_key_123',
        'postgresql://app:example123@db.example.com/app',
        'Authorization: Bearer YOUR_TOKEN_2',
        'SSH_KEY := $$HOME/.ssh/id_ed25519',
        'TLS_KEY := $${CERT_DIR}/tls.key',
        'SECRET_KEY := $$(CONFIG_DIR)/keys/app.pem',
    ],
)
def test_a_masked_value_a_placeholder_name_and_a_doubled_dollar_path_come_back_as_written(text: str) -> None:
    assert redacted(text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('password: P@ss***', 'password: [redacted password 1]'),
        ('password: xxxx1234', 'password: [redacted password 1]'),
        ('password: Maxxxx2024', 'password: [redacted password 1]'),
        ('password: yourself2024', 'password: [redacted password 1]'),
        ('password: yourtoken1', 'password: [redacted password 1]'),
        ('password: Example2023!', 'password: [redacted password 1]'),
        ('password: test1234', 'password: [redacted password 1]'),
        ('password: abcd*wxyz,', 'password: [redacted password 1]'),
        ('password: yourself2024,', 'password: [redacted password 1]'),
        ('password: ***' + generated(synth.ALNUM, 10), 'password: [redacted password 1]'),
        ('password: (YOUR_PASSWORD)', 'password: [redacted password 1]'),
        ('password: YOUR_PASSWORD!', 'password: [redacted password 1]'),
        ('postgresql://app:yourself@db.example.com/app', 'postgresql://app:[redacted password 1]@db.example.com/app'),
        ('curl -u admin:API_KEY_HERE https://example.com', 'curl -u admin:[redacted password 1] https://example.com'),
    ],
)
def test_the_neighbors_of_the_masked_and_placeholder_forms_stay_replaced(text: str, expected: str) -> None:
    assert redacted(text) == expected


CREDENTIAL_LINES = (
    'postgresql://app:{v}@db.example.com/app',
    'Server=db.example.com;Uid=app;Pwd={v};',
    'Server=db.example.com;Database=app;User Id=app;Password={v};',
    'curl -u admin:{v} https://example.com',
    'Authorization: Bearer {v}',
    'Authorization: Basic {v}',
    'Authorization: Token {v}',
    'X-Auth-Token: {v}',
    'Private-Token: {v}',
    'curl -H "X-Api-Key: {v}" https://example.com',
    'curl --user admin:{v} https://example.com',
    'redis://:{v}@cache.example.com:6379/0',
    'password={v}',
    'pwd={v}',
    'mysql -u admin --password={v} app',
    'https://example.com/api?api_key={v}',
    'https://example.com/cb#access_token={v}',
    'X-Api-Key: {v}',
    'token: {v}.',
    'DB_PASSWORD={v}.',
)
"""Every credential position a placeholder name without a digit is left in, with `{v}` where it goes."""


@pytest.mark.parametrize(
    'text',
    [
        *(line.format(v=name) for name in ('YOUR_PASSWORD', 'my-sample-token') for line in CREDENTIAL_LINES),
        'post to ' + discord_url('your-webhook-token-' + 'abc' * 16 + 'a') + ' please',
        'token: ' + FINE_GRAINED_PREFIX + 'your_token_' + 'abc' * 23 + 'ab',
    ],
)
def test_a_placeholder_name_without_a_digit_comes_back_as_written_in_every_credential_position(text: str) -> None:
    assert redacted(text) == text


def test_a_placeholder_name_without_a_digit_under_a_secret_name_comes_back_as_written() -> None:
    assert redacted('SECRET_FILE=.env.example') == 'SECRET_FILE=.env.example'


def test_a_bare_placeholder_word_with_a_sentence_period_comes_back_as_written() -> None:
    assert redacted('password: example.') == 'password: example.'


def test_a_later_copy_of_a_placeholder_name_stays_and_a_value_after_it_is_replaced() -> None:
    value = generated(synth.ALNUM, 16)
    copied = 'curl -u admin:your-password https://example.com\nyour-password ' + value + ' here'
    named = 'curl -u admin:YOUR_PASSWORD https://example.com\nreplace YOUR_PASSWORD with yours'

    assert redacted(copied) == 'curl -u admin:your-password https://example.com\nyour-password [redacted password 1] here'
    assert redacted(named) == named


@pytest.mark.parametrize(
    'text',
    [
        'postgresql://app:fake-love@db.example.com/app',
        'password=sample_data',
        'curl -u admin:your.domain https://example.com',
        'Authorization: Basic dummy.text',
        'Server=db.example.com;Uid=app;Pwd=your-mom;',
    ],
)
def test_the_cost_a_password_of_a_placeholder_name_shape_is_not_reported(text: str) -> None:
    assert redacted(text) == text


@pytest.mark.parametrize(
    'text', ['DB_PASSWORD=example123.', 'DB_PASSWORD=abcd****wxyz.', 'DB_PASSWORD=$$HOME/.ssh/id_ed25519.']
)
def test_a_period_glued_after_the_form_is_part_of_it(text: str) -> None:
    assert redacted(text) == text


def test_a_period_glued_after_a_bracketed_value_that_is_no_mark_keeps_it_replaced() -> None:
    assert redacted('DB_PASSWORD=[REDACTED1].') == 'DB_PASSWORD=[redacted password 1]'


@pytest.mark.parametrize(
    'text',
    [
        'password: abc***123',
        'password: Kq7***vT9pLm2',
        'password: 2024xxxxxxxx',
        'password: qwerty1_xxxx',
        'password: example2024',
        'password: dummy1',
        'password: ' + generated(synth.ALNUM, 16) + '_example1',
        'password: $$Summer/2024',
    ],
)
def test_the_cost_a_password_of_a_masked_or_placeholder_shape_is_not_reported(text: str) -> None:
    assert redacted(text) == text

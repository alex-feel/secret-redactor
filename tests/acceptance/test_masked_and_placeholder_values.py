"""A partly masked value, a placeholder name with a digit and make's `$$` before a path stay as written.

People paste a token they have cut, as `abcd****wxyz` or `ab12XXXXXXXXXXXX`, tutorials and templates
write a placeholder name where the value goes, as `your_api_key_123` or `example123`, and make
doubles the dollar of a reference with a path in a recipe or a `:=` assignment, as in
`$$HOME/.ssh/id_ed25519`. The default rules leave each of these as written in every credential
position, while a run of `x` inside a word or between digits alone, a value with another mark or
with more than 8 characters beside the run, and a placeholder word without a digit or one that runs
on into letters stay replaced. The costs: a password holding three asterisks in a row or such a run
of `x`, one built on a placeholder word with a digit, and a word-like one after `$$` with a path are
not reported by the rules.
"""

import random

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import builtin_token_shapes
from secret_redactor.stages import default_rules

SEED = 20261222
GITHUB_PREFIX = next(shape.prefixes[0] for shape in builtin_token_shapes() if shape.id == 'github-pat')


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
        ('password: abcd****wxyz,', 'password: [redacted password 1]'),
        ('password: example2024,', 'password: [redacted password 1]'),
        ('password: ***' + generated(synth.ALNUM, 10), 'password: [redacted password 1]'),
        ('postgresql://app:YOUR_PASSWORD@db.example.com/app', 'postgresql://app:[redacted password 1]@db.example.com/app'),
    ],
)
def test_the_neighbors_of_the_masked_and_placeholder_forms_stay_replaced(text: str, expected: str) -> None:
    assert redacted(text) == expected


@pytest.mark.parametrize(
    'text', ['DB_PASSWORD=example123.', 'DB_PASSWORD=abcd****wxyz.', 'DB_PASSWORD=$$HOME/.ssh/id_ed25519.']
)
def test_a_period_glued_after_the_form_is_part_of_it(text: str) -> None:
    assert redacted(text) == text


def test_a_period_glued_after_a_bracketed_mark_still_keeps_it_replaced() -> None:
    assert redacted('DB_PASSWORD=[REDACTED].') == 'DB_PASSWORD=[redacted password 1]'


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

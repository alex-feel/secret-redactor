"""A Terraform Cloud API token is replaced as a token in every position, and a stand-in token stays as written.

A Terraform Cloud API token is 14 letters and digits, `.atlasv1.` and 60 to 70 letters, digits, `-`, `_` and `=`.
Every token here is built at run time from a seeded generator, and the middle is joined from two parts.
"""

import random
import re
import string
from pathlib import Path

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import default_rules

RNG = random.Random(20261225)
MIDDLE = '.' + 'atlas' + 'v1' + '.'
"""The literal between the head and the tail."""
ALNUM = string.ascii_letters + string.digits
LOWER_ALNUM = string.ascii_lowercase + string.digits


def run(alphabet: str, length: int, required: tuple[str, ...]) -> str:
    """Draw a random run that holds a character of every required set.

    Returns:
        A run of the given length over the alphabet.
    """
    while True:
        value = ''.join(RNG.choice(alphabet) for _ in range(length))
        if all(any(c in chars for c in value) for chars in required):
            return value


def head() -> str:
    return run(ALNUM, 14, (string.ascii_uppercase, string.ascii_lowercase, string.digits))


def tok(marks: str = '-_=') -> str:
    """Draw a token whose tail holds a capital, a lowercase letter, a digit and each of the given marks.

    Returns:
        A token with a head of 14 and a tail of 64 characters.
    """
    required = (string.ascii_uppercase, string.ascii_lowercase, string.digits, *marks)
    return head() + MIDDLE + run(ALNUM + marks, 64, required)


def narrow_head() -> str:
    return RNG.choice(string.ascii_lowercase) + ''.join(RNG.choice(LOWER_ALNUM) for _ in range(13))


def findings(text: str) -> list[tuple[str, str, tuple[str, ...]]]:
    return [(text[found.start : found.end], found.kind, found.stages) for found in Redactor(default_rules()).find(text)]


def redacted(text: str) -> str:
    return Redactor(default_rules()).redact(text)


@pytest.mark.parametrize(
    'line',
    [
        '{t}',
        'use {t} now',
        'Set it to `{t}` in the pipeline.',
        'https://{t}@example.com/api',
    ],
)
def test_a_token_is_replaced_whole_as_a_token(line: str) -> None:
    text = line.format(t=tok())
    first = redacted(text)

    assert first == line.format(t='[redacted token 1]')
    assert redacted(first) == first


@pytest.mark.parametrize(
    ('line', 'marks'),
    [
        ('The token is {t} for the workspace.', '-_='),
        ('Log in with the token {t}.', '-_'),
        ('TFE_TOKEN={t}', '-_='),
        ('export TF_TOKEN_app_terraform_io={t}', '-_='),
        ('{{"credentials": {{"app.terraform.io": {{"token": "{t}"}}}}}}', '-_='),
        ('credentials "app.terraform.io" {{ token = "{t}" }}', '-_='),
        ('Authorization: Bearer {t}', '-_='),
        ('curl "https://api.example.com/v2/account?token={t}"', '-_='),
    ],
)
def test_a_token_in_a_credential_position_is_replaced_as_before(line: str, marks: str) -> None:
    text = line.format(t=tok(marks))
    first = redacted(text)

    assert first == line.format(t='[redacted token 1]')
    assert redacted(first) == first


def test_a_token_whose_tail_reads_as_a_class_name_is_replaced() -> None:
    value = narrow_head() + MIDDLE + RNG.choice(string.ascii_uppercase)
    value += ''.join(RNG.choice(string.ascii_lowercase) for _ in range(63))
    first = redacted(f'use {value} now')

    assert first == 'use [redacted token 1] now'
    assert redacted(first) == first


def test_tokens_of_lowercase_heads_and_plain_tails_are_replaced_whole_as_tokens() -> None:
    for _ in range(50):
        value = narrow_head() + MIDDLE + ''.join(RNG.choice(ALNUM) for _ in range(RNG.randint(60, 70)))
        text = f'use {value} now'

        assert [(found, kind) for found, kind, _ in findings(text)] == [(value, Kind.TOKEN)]
        assert redacted(text) == 'use [redacted token 1] now'


@pytest.mark.parametrize('filler', ['x', '0'])
def test_a_bare_token_with_a_stand_in_tail_comes_back_as_written(filler: str) -> None:
    text = f'use {head()}{MIDDLE}{filler * 64} now'

    assert redacted(text) == text
    assert redacted(redacted(text)) == text


@pytest.mark.parametrize(
    'value',
    ['xxxxxx' + MIDDLE + 'z' * 13, 'x' * 14 + MIDDLE + 'x' * 64],
)
def test_a_placeholder_under_a_secret_name_keeps_its_one_replacement(value: str) -> None:
    text = f'token = "{value}"'
    found = findings(text)

    assert [(span, kind) for span, kind, _ in found] == [(value, Kind.TOKEN)]
    assert 'key-values' in found[0][2]
    assert 'token-shapes' not in found[0][2]
    assert redacted(text) == 'token = "[redacted token 1]"'


@pytest.mark.model
def test_the_default_pipeline_replaces_a_token_as_a_token_and_leaves_a_placeholder(model_dir: Path) -> None:
    value = head() + MIDDLE + ''.join(RNG.choice(ALNUM) for _ in range(67))
    line = f'Set it to `{value}` in the pipeline.'
    placeholder = f'A token looks like {"X" * 14}{MIDDLE}{"X" * 67} in the settings page.'
    with Redactor.default(model_dir) as redactor:
        line_first = redactor.redact(line)
        line_second = redactor.redact(line_first)
        placeholder_first = redactor.redact(placeholder)
        placeholder_second = redactor.redact(placeholder_first)

    assert all(value[index : index + 5] not in line_first for index in range(len(value) - 4))
    assert '[redacted token 1]' in line_first
    assert re.findall(r'\[redacted ([a-z ]+) \d+\]', line_first) == ['token']
    assert line_second == line_first
    assert placeholder_first == placeholder
    assert placeholder_second == placeholder

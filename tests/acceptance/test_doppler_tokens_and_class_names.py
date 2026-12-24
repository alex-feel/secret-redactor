"""A Doppler token in each documented format is replaced, and a qualified class name stays as written.

A Doppler token is `dp.`, a type code and `.`, then 40 to 44 letters and digits, a service token with an optional
environment part before them. Its type code reads as a package name, so a token whose letters and digits read as a
class name looks like a qualified class name, which the entropy rule leaves; the token shapes keep it replaced. Every
token here is built at run time from a seeded generator, and every class name is made up.
"""

import random
import re
import string
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import default_rules

RNG = random.Random(20261224)
CODES = ('ct', 'pt', 'st', 'sa', 'said', 'scim', 'audit')
N = 'io.northwind.codec.Http2FrameCodecFactory'
"""A made-up qualified class name."""
LOG = '\n'.join(
    [
        'ERROR The handler is io.northwind.codec.Http2FrameCodecFactory.',
        'at `io.north_wind9.codec.Http2FrameCodecFactory`',
        'caused by io.northwind.codec.Cartv1beta2ItemAddRequest',
    ]
)
"""A made-up log excerpt naming three classes."""


def body(length: int) -> str:
    """Draw a random run of ASCII letters and digits.

    Returns:
        A run of the given length holding at least one capital, one lowercase letter and one digit.
    """
    while True:
        value = synth.random_string(RNG, synth.ALNUM, length)
        if any(c.isupper() for c in value) and any(c.islower() for c in value) and any(c.isdigit() for c in value):
            return value


def class_tail(length: int) -> str:
    """Draw a body that reads as a class name.

    Returns:
        A capital, then runs of four to six lowercase letters each closed by a digit and a capital, cut to the given
        length so that it ends in a lowercase letter.
    """
    value = RNG.choice(string.ascii_uppercase)
    while len(value) < length:
        run = synth.random_string(RNG, string.ascii_lowercase, RNG.randint(4, 6))
        value += run + RNG.choice(string.digits) + RNG.choice(string.ascii_uppercase)
    value = value[:length]
    if value[-1].isdigit():
        value = value[:-1] + RNG.choice(string.ascii_lowercase)
    elif value[-1].isupper():
        value = value[:-2] + synth.random_string(RNG, string.ascii_lowercase, 2)
    return value


def findings(text: str) -> list[tuple[str, str, tuple[str, ...]]]:
    return [(text[found.start : found.end], found.kind, found.stages) for found in Redactor(default_rules()).find(text)]


def redacted(text: str) -> str:
    return Redactor(default_rules()).redact(text)


SERVICE = f'dp.st.prd.{body(43)}'
"""A service token with the environment part `prd`."""


@pytest.mark.parametrize(
    'line',
    [
        'DOPPLER_TOKEN={t}',
        'export DOPPLER_TOKEN="{t}"',
        '{{"token": "{t}"}}',
        'doppler run --token {t} -- ./serve',
        'Authorization: Bearer {t}',
        'curl "https://api.example.com/v3/configs?token={t}"',
        'serviceToken: {t}',
        '| prd | {t} |',
        'https://{t}@example.com/v3/me',
    ],
)
def test_a_service_token_is_replaced_whole_in_every_position(line: str) -> None:
    text = line.format(t=SERVICE)
    first = redacted(text)

    assert first == line.format(t='[redacted token 1]')
    assert redacted(first) == first


def test_a_bare_personal_token_in_a_sentence_is_replaced_as_a_token() -> None:
    assert redacted(f'Rotate dp.pt.{body(43)} today.') == 'Rotate [redacted token 1] today.'


def test_a_token_whose_letters_read_as_a_class_name_is_replaced_whole() -> None:
    for index in range(50):
        value = f'dp.{CODES[index % len(CODES)]}.{class_tail(40 + index % 5)}'
        text = f'use {value} now'

        assert [(found, kind) for found, kind, _ in findings(text)] == [(value, Kind.TOKEN)]
        assert redacted(text) == 'use [redacted token 1] now'


def test_a_log_excerpt_naming_classes_comes_back_as_written() -> None:
    assert findings(LOG) == []
    assert redacted(LOG) == LOG
    assert redacted(redacted(LOG)) == LOG


def test_a_class_name_under_a_secret_name_or_after_a_naming_word_stays_replaced() -> None:
    assert redacted(f'API_TOKEN={N}') == 'API_TOKEN=[redacted token 1]'
    assert redacted(f'the token {N} works') == 'the token [redacted token 1] works'


def test_a_name_outside_the_shape_keeps_its_entropy_finding() -> None:
    value = 'io.northwind.payments.Pay3dsChallengeHandler'
    assert findings(f'The handler {value} failed') == [(value, Kind.SECRET, ('entropy',))]


def test_a_doppler_placeholder_reads_as_before() -> None:
    header = 'Authorization: Bearer dp.pt.<your-personal-token>'
    run = f'use dp.pt.{"x" * 43} now'

    assert findings(header) == [('dp.pt.<your-personal-token>', Kind.TOKEN, ('auth-headers',))]
    assert redacted(header) == 'Authorization: Bearer [redacted token 1]'
    assert redacted(run) == run


@pytest.mark.model
def test_the_default_pipeline_leaves_class_names_and_replaces_a_class_shaped_token(model_dir: Path) -> None:
    line = f'use dp.pt.{class_tail(43)} now'
    with Redactor.default(model_dir) as redactor:
        log_first = redactor.redact(LOG)
        log_second = redactor.redact(log_first)
        line_first = redactor.redact(line)
        line_second = redactor.redact(line_first)

    assert log_first == LOG
    assert log_second == LOG
    assert re.fullmatch(r'use \[redacted [a-z ]+ 1\] now', line_first) is not None
    assert line_second == line_first

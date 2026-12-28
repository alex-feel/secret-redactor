"""Tests that the shape stages read typographic quotes around a value as plain quotes.

Every value is made up and built from parts at run time.
"""

import random

import pytest

from benchmark import synth
from secret_redactor.stages import PasswordShapes
from secret_redactor.stages import PrivateKeys
from secret_redactor.stages import TokenShapes

RNG = random.Random(20261228)
TOKEN = 'ghp' + '_' + synth.random_string(RNG, synth.ALNUM, 36)
PASSWORD = ''.join(['Xk9', '#mQ', '2!v', 'Lp'])
KEY = '\n'.join(
    [
        '-----BEGIN RSA ' + 'PRIVATE KEY-----',
        *(synth.random_string(RNG, synth.ALNUM + '+/', 64) for _ in range(4)),
        '-----END RSA ' + 'PRIVATE KEY-----',
    ]
)
PH = '[redacted password 1]'
LSQ = '\u2018'
PAIRS = [('“', '”'), (LSQ, '\u2019'), ('«', '»')]
IDS = ['double curly quotes', 'single curly quotes', 'guillemets']


def spans(stage: PasswordShapes | PrivateKeys | TokenShapes, text: str) -> list[tuple[int, int, str]]:
    return sorted((span.start, span.end, span.kind) for span in stage.detect(text))


def plain(opener: str) -> str:
    return "'" if opener == LSQ else '"'


@pytest.mark.parametrize(('opener', 'closer'), PAIRS, ids=IDS)
def test_a_password_between_typographic_quotes_has_the_shape_it_has_between_plain_ones(opener: str, closer: str) -> None:
    template = 'the password is {o}' + PASSWORD + '{c} ok'
    found = spans(PasswordShapes(), template.format(o=opener, c=closer))

    assert found
    assert found == spans(PasswordShapes(), template.format(o=plain(opener), c=plain(opener)))


@pytest.mark.parametrize(('opener', 'closer'), PAIRS, ids=IDS)
def test_a_token_between_typographic_quotes_after_a_placeholder_is_found_as_between_plain_quotes(
    opener: str, closer: str
) -> None:
    template = PH + '{o}' + TOKEN + '{c}'
    found = spans(TokenShapes(), template.format(o=opener, c=closer))

    assert found
    assert found == spans(TokenShapes(), template.format(o=plain(opener), c=plain(opener)))


@pytest.mark.parametrize(('opener', 'closer'), PAIRS[:2], ids=IDS[:2])
def test_a_key_block_between_curly_quotes_after_a_placeholder_is_found_as_between_plain_ones(opener: str, closer: str) -> None:
    template = PH + '{o}' + KEY + '{c}'
    found = spans(PrivateKeys(), template.format(o=opener, c=closer))

    assert found
    assert found == spans(PrivateKeys(), template.format(o=plain(opener), c=plain(opener)))

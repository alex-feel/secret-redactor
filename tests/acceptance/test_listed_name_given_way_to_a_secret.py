"""Acceptance tests of a first call that replaces part of the next assignment after a list comma.

A value's final `,` stays outside it when blanks and the next `NAME=` or `NAME :=` follow. When a call
replaces the start of that name, a part inside it, its end or its sign, the redactor reads its own
output again in the same call, so the first call returns what a second call on its output returns.
Every value is made up and built from parts at run time.
"""

import random
import string
from collections.abc import Callable
from collections.abc import Sequence

import pytest

from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import Stage
from secret_redactor.stages import Keywords
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.helpers import check_redaction

HEX = ''.join(random.Random(7).choice('0123456789abcdef') for _ in range(32))
VALUE = 'apiKey:/srv/app-' + HEX
"""A value that reads as a path without its final comma and as an api key with it."""

PIPELINES: dict[str, Callable[[], Sequence[Stage]]] = {
    'default rules': default_rules,
    'token shapes and keywords': lambda: [TokenShapes(), Keywords()],
}


def provider_token() -> str:
    """Return a made-up token of a provider shape, built from parts at run time."""
    rng = random.Random(11)
    return 'gh' + 'p_' + ''.join(rng.choice(string.ascii_letters + string.digits) for _ in range(36))


def first_and_second(redactor: Redactor, text: str) -> tuple[str, str]:
    redaction = redactor.redact_with_findings(text)
    check_redaction(text, redaction)
    return redaction.text, redactor.redact(redaction.text)


@pytest.mark.parametrize('pipeline', sorted(PIPELINES))
@pytest.mark.parametrize(
    ('tail', 'offset', 'length'),
    [
        pytest.param(', username=x', 2, 4, id='start-of-the-name'),
        pytest.param(', username=x', 4, 3, id='inside-the-name'),
        pytest.param(', username=x', 6, 4, id='end-of-the-name'),
        pytest.param(', username=x', 10, 1, id='the-sign'),
        pytest.param(', username := x', 2, 4, id='start-of-the-name-before-colon-equals'),
        pytest.param(', username := x', 11, 2, id='colon-equals'),
        pytest.param(',  username=x', 2, 1, id='second-blank'),
    ],
)
def test_the_first_call_returns_the_stable_output_when_a_step_replaces_part_of_the_next_assignment(
    pipeline: str, tail: str, offset: int, length: int
) -> None:
    text = VALUE + tail
    start = text.index(',') + offset
    span = Span(start, start + length, 'secret')
    model = FakeStage('model', find=lambda seen: [span] if seen == text else [])
    redactor = Redactor([model, *PIPELINES[pipeline]()])

    first, second = first_and_second(redactor, text)

    assert second == first
    assert VALUE not in first


@pytest.mark.parametrize('pipeline', sorted(PIPELINES))
@pytest.mark.parametrize('sign', ['=x', ' := x'])
def test_the_first_call_returns_the_stable_output_when_a_token_glued_to_the_next_name_is_replaced(
    pipeline: str, sign: str
) -> None:
    text = VALUE + ', ' + provider_token() + 'Password' + sign
    redactor = Redactor(PIPELINES[pipeline]())

    first, second = first_and_second(redactor, text)

    assert second == first
    assert provider_token() not in first

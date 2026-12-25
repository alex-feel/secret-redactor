"""Tests of what `Entropy` leaves of a mail address whose parts are words and digits, and what it still reports."""

import pytest

from secret_redactor.stages import Entropy
from tests.stages.address_values import OLDER_FORM_WITH_DIGIT
from tests.stages.address_values import PLAIN
from tests.stages.address_values import digits
from tests.stages.address_values import mixed_key
from tests.stages.address_values import noreply
from tests.stages.address_values import reply_keys

ENTROPY = Entropy()
TAGGED = f'mira.stone+orders{digits(3, 10)}@mail.example.org'
"""Words and a plus tag with a ten-digit run."""


def found(text: str) -> list[str]:
    return [text[span.start : span.end] for span in ENTROPY.detect(text)]


@pytest.mark.parametrize(
    'text',
    [
        f'Reply to <{PLAIN}> for billing.',
        f'From: Jane <{TAGGED}>',
        f'Signed-off-by: {OLDER_FORM_WITH_DIGIT}',
        f'Signed-off-by: x{noreply("jdoe")}',
        f'{{"author_email": "{PLAIN}"}}',
        f'Body: author_email={PLAIN}',
        f'Contact:<{PLAIN}>',
        f'notify+{digits(1, 20)}@example.com',
        f'svc+tok{digits(2, 24)}@example.com',
    ],
)
def test_a_plain_address_the_stage_judges_as_itself_gives_no_finding(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'finding'),
    [
        (f'alice+{mixed_key(1, 24)}@example.com', f'alice+{mixed_key(1, 24)}@example.com'),
    ],
)
def test_a_value_that_is_no_plain_address_is_scored_as_before(text: str, finding: str) -> None:
    assert found(text) == [finding]


@pytest.mark.parametrize('text', [f'contact={PLAIN}&user=bob', f'<<{PLAIN}>>'])
def test_a_plain_address_glued_to_marks_and_plain_parts_is_left(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize('line', reply_keys())
def test_a_reply_key_keeps_its_finding(line: str) -> None:
    assert found(line) == [line.split()[-1]]

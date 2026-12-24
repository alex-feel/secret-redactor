"""Tests of what `Entropy` leaves of an account no-reply address and what it still reports around one."""

import pytest

from secret_redactor.stages import Entropy
from tests.stages.address_values import ACCOUNT_ID
from tests.stages.address_values import ADDRESS
from tests.stages.address_values import DASHED
from tests.stages.address_values import OLDER_FORM_WITH_DIGIT
from tests.stages.address_values import WORD_LOGIN_40
from tests.stages.address_values import mixed_login
from tests.stages.address_values import noreply
from tests.stages.address_values import reply_keys

ENTROPY = Entropy()
NO_LABEL = f'{ACCOUNT_ID}+jdoe-dev@users.example.com'


def found(text: str) -> list[str]:
    return [text[span.start : span.end] for span in ENTROPY.detect(text)]


@pytest.mark.parametrize(
    'text',
    [
        f'Co-authored-by: Jane Doe <{ADDRESS}>',
        f'Send replies to {ADDRESS} please.',
        f'Signed-off-by: <{DASHED}>',
        f'`{ADDRESS}`',
        f'<{ADDRESS}>.',
        f'<{ADDRESS}>,',
        f'Contact:{ADDRESS}',
        f'GET /users/profile/{ADDRESS} failed',
        f'see {ADDRESS}x today',
        f'Co-authored-by: Jane Doe <{noreply(mixed_login(1, 39))}>',
        NO_LABEL,
        f'<{NO_LABEL}>',
        OLDER_FORM_WITH_DIGIT,
        f'Co-authored-by: Jane Doe <{noreply(WORD_LOGIN_40)}>',
    ],
)
def test_an_address_the_stage_judges_as_itself_gives_no_finding(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'finding'),
    [
        (noreply(mixed_login(2, 40)), noreply(mixed_login(2, 40))),
    ],
)
def test_a_token_that_holds_more_than_the_address_is_scored_as_before(text: str, finding: str) -> None:
    assert found(text) == [finding]


@pytest.mark.parametrize(
    'text',
    [
        f'<<{ADDRESS}>>',
        f'<{ADDRESS} today',
        f'<{ADDRESS}>-x',
        f'/{ADDRESS}',
        f'{{{ADDRESS}}}',
        f'<mailto:{ADDRESS}>',
        f'{ADDRESS}- today',
    ],
)
def test_a_token_that_holds_the_address_glued_to_marks_and_plain_parts_is_left(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize('line', reply_keys())
def test_a_reply_key_keeps_its_finding(line: str) -> None:
    token = line.split()[-1]

    assert found(line) == [token]

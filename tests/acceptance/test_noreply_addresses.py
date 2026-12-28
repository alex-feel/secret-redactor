"""Acceptance tests of an account no-reply address, through the public `Redactor`."""

import re
from pathlib import Path

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import default_steps
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.stages.address_values import ADDRESS
from tests.stages.address_values import DASHED
from tests.stages.address_values import mixed_login
from tests.stages.address_values import noreply
from tests.stages.address_values import reply_keys

TRAILERS = (
    'Fix the retry loop\n\n'
    f'Co-authored-by: Jane Doe <{ADDRESS}>\n'
    f'Co-authored-by: Sam Roe <{noreply("sam-roe")}>\n'
    f'Signed-off-by: Jane Doe <{DASHED}>'
)
SENTENCE = f'Send replies to {ADDRESS} please.'
ANY_ADDRESS = re.compile(r'[A-Za-z0-9._%+=-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+')


def every_address(text: str) -> list[Span]:
    return [Span(match.start(), match.end(), Kind.SECRET) for match in ANY_ADDRESS.finditer(text)]


def two_passes(redactor: Redactor, text: str) -> tuple[str, str]:
    first = redactor.redact(text)
    return first, redactor.redact(first)


@pytest.mark.parametrize('text', [TRAILERS, SENTENCE, f'author_email = "{ADDRESS}"'])
def test_the_rules_leave_an_account_no_reply_address_as_written(text: str) -> None:
    with Redactor(default_rules()) as redactor:
        assert two_passes(redactor, text) == (text, text)


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'password: {ADDRESS}', 'password: [redacted password 1]'),
        (f'SMTP_PASSWORD={ADDRESS}', 'SMTP_PASSWORD=[redacted password 1]'),
        (noreply(mixed_login(2, 40)), '[redacted secret 1]'),
        (reply_keys()[0], 'Reply-To: [redacted secret 1]'),
        (reply_keys()[3], 'Return-Path: [redacted secret 1]'),
    ],
)
def test_the_rules_keep_replacing_an_address_after_a_secret_name_a_long_login_and_a_reply_key(
    text: str, expected: str
) -> None:
    with Redactor(default_rules()) as redactor:
        assert two_passes(redactor, text) == (expected, expected)


def stand_in_redactor() -> Redactor:
    return Redactor(default_steps(FakeStage('model', find=every_address)))


@pytest.mark.parametrize(
    'text',
    [
        TRAILERS,
        SENTENCE,
        f'[redacted password 1] Co-authored-by: Jane Doe <{ADDRESS}>',
        f'Co-authored-by: Jane Doe <{noreply(mixed_login(3, 30))}>',
    ],
)
def test_a_model_finding_on_a_marked_address_is_cut_on_both_passes(text: str) -> None:
    with stand_in_redactor() as redactor:
        assert two_passes(redactor, text) == (text, text)


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'password: {ADDRESS}', 'password: [redacted password 1]'),
        (
            f'git clone https://{ADDRESS}/team/app.git',
            'git clone https://[redacted secret 1]@users.noreply.example.com/team/app.git',
        ),
        (f'Contact:{ADDRESS}', 'Contact:[redacted secret 1]'),
        (
            f'Contact:{ADDRESS}\nCo-authored-by: Jane Doe <{ADDRESS}>',
            'Contact:[redacted secret 1]\nCo-authored-by: Jane Doe <[redacted secret 1]>',
        ),
        (f'GET /api/v1/invite?email={ADDRESS} failed', f'GET /api/v1/invite?[redacted secret 1]{ADDRESS} failed'),
    ],
)
def test_a_model_finding_on_an_unmarked_address_a_copy_and_a_wider_token_stay_replaced(text: str, expected: str) -> None:
    with stand_in_redactor() as redactor:
        assert two_passes(redactor, text) == (expected, expected)


@pytest.mark.model
@pytest.mark.parametrize('text', [TRAILERS, SENTENCE])
def test_the_default_pipeline_leaves_an_account_no_reply_address_as_written_on_both_passes(model_dir: Path, text: str) -> None:
    with Redactor.default(model_dir) as redactor:
        first, second = two_passes(redactor, text)

    addresses = ANY_ADDRESS.findall(text)
    assert all(address in first for address in addresses)
    assert all(address in second for address in addresses)

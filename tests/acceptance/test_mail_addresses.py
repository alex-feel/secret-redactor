"""Acceptance tests of a mail address of plain words and digits, through the public `Redactor`."""

import random
import re
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import default_steps
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.stages.address_values import CAPITAL_PLAIN
from tests.stages.address_values import EMAIL
from tests.stages.address_values import OLDER_FORM
from tests.stages.address_values import OLDER_FORM_WITH_DIGIT
from tests.stages.address_values import PLAIN
from tests.stages.address_values import digits
from tests.stages.address_values import mixed_key
from tests.stages.address_values import reply_keys

ANY_ADDRESS = re.compile(r'[A-Za-z0-9._%+=-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+')
LONG_RUN = re.compile(r'[^\s`]{8,}')
HELP_DESK = f'Reply to <{PLAIN}> for billing.'
TAGGED = f'mira.stone+orders{digits(3, 10)}@mail.example.org'
VALUE = 'Xk9' + synth.random_string(random.Random(12), synth.ALNUM, 17)


def every_address(text: str) -> list[Span]:
    return [Span(match.start(), match.end(), Kind.SECRET) for match in ANY_ADDRESS.finditer(text)]


def every_long_run(text: str) -> list[Span]:
    return [Span(match.start(), match.end(), Kind.SECRET) for match in LONG_RUN.finditer(text)]


def two_passes(redactor: Redactor, text: str) -> tuple[str, str]:
    first = redactor.redact(text)
    return first, redactor.redact(first)


@pytest.mark.parametrize(
    'text',
    [
        f'Thanks for the report.\n{HELP_DESK}',
        f'From: Jane <{TAGGED}>',
        f'{{"author_email": "{PLAIN}"}}',
        f'Signed-off-by: Jane Doe {OLDER_FORM_WITH_DIGIT}',
    ],
)
def test_the_rules_leave_a_plain_address_as_written(text: str) -> None:
    with Redactor(default_rules()) as redactor:
        assert two_passes(redactor, text) == (text, text)


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'password: {PLAIN}', 'password: [redacted password 1]'),
        (f'SMTP_PASSWORD={PLAIN}', 'SMTP_PASSWORD=[redacted password 1]'),
        (f'alice+{mixed_key(1, 24)}@example.com', '[redacted secret 1]'),
        (reply_keys()[0], 'Reply-To: [redacted secret 1]'),
    ],
)
def test_the_rules_keep_replacing_an_address_after_a_secret_name_and_a_key(text: str, expected: str) -> None:
    with Redactor(default_rules()) as redactor:
        assert two_passes(redactor, text) == (expected, expected)


def test_the_rules_leave_an_address_in_a_list_glued_from_plain_parts_as_written() -> None:
    text = f'contact={PLAIN}&user=bob'

    with Redactor(default_rules()) as redactor:
        assert two_passes(redactor, text) == (text, text)


def stand_in_redactor() -> Redactor:
    return Redactor(default_steps(FakeStage('model', find=every_address)))


@pytest.mark.parametrize(
    'text',
    [
        'Send replies to alice@example.com please.',
        HELP_DESK,
        f'Signed-off-by: {OLDER_FORM}',
        f'write to notify+{digits(1, 20)}@example.com',
        f'write to tok{digits(2, 24)}@example.com',
    ],
)
def test_a_model_finding_on_a_marked_plain_address_is_cut_on_both_passes(text: str) -> None:
    with stand_in_redactor() as redactor:
        assert two_passes(redactor, text) == (text, text)


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'Contact:{PLAIN}', 'Contact:[redacted secret 1]'),
        (
            'git clone https://alice+20261222@example.com/team/app.git',
            'git clone https://[redacted secret 1]@example.com/team/app.git',
        ),
        (
            f'login: alice@example.com password: {VALUE}',
            'login: alice@example.com password: [redacted password 1]',
        ),
        (
            'Return-Path: <list-bounces+jdoe=example.org@lists.example.net>',
            'Return-Path: [redacted secret 1]example.org@lists.example.net>',
        ),
        ('git clone git@git.example.com:team/app.git', 'git clone git@git.example.com[redacted secret 1]'),
    ],
)
def test_what_stays_replaced_beside_a_marked_plain_address(text: str, expected: str) -> None:
    with stand_in_redactor() as redactor:
        assert two_passes(redactor, text) == (expected, expected)


def vetoed_without_rules() -> Redactor:
    return Redactor([veto(widen(FakeStage('model', find=every_long_run)), by=Allowlist())])


def mixed_case_hex() -> str:
    value = synth.make_hex(random.Random(41), 40).lower()
    letters = [index for index, character in enumerate(value) if character.isalpha()]
    upper = set(letters[::2])
    return ''.join(character.upper() if index in upper else character for index, character in enumerate(value))


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'{EMAIL}\n{CAPITAL_PLAIN}', f'{EMAIL}\n{CAPITAL_PLAIN}'),
        (f'{EMAIL}\n*{CAPITAL_PLAIN}', f'{EMAIL}\n[redacted secret 1]'),
        (f'{EMAIL}\n{mixed_case_hex()}!', f'{EMAIL}\n[redacted secret 1]'),
        (f'Write to *{CAPITAL_PLAIN} today.', f'Write to *{CAPITAL_PLAIN} today.'),
    ],
)
def test_a_vetoed_model_without_rules_keeps_its_finding_on_a_value_the_lone_password_rule_reports(
    text: str, expected: str
) -> None:
    with vetoed_without_rules() as redactor:
        assert two_passes(redactor, text) == (expected, expected)


@pytest.mark.model
@pytest.mark.parametrize(('text', 'address'), [(HELP_DESK, PLAIN), ('Write to alice@example.com today.', 'alice@example.com')])
def test_the_default_pipeline_leaves_a_plain_address_as_written_on_both_passes(
    model_dir: Path, text: str, address: str
) -> None:
    with Redactor.default(model_dir) as redactor:
        first, second = two_passes(redactor, text)

    assert address in first
    assert address in second

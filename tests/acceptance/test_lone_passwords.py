"""Acceptance tests of a password that stands alone beside an account, through the public API."""

import random
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import default_steps
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

LOWER = 'abcdefghijkmnpqrstuvwxyz'
UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
DIGITS = '23456789'
EMAIL = 'anna.lee@example.com'
LEAD = 'Here are the credentials for the staging site:'


def shaped(rng: random.Random, mark: str, *, length: int = 12) -> str:
    """Make a value of the password shape.

    Returns:
        Lowercase letters, one capital and one digit in a seeded order, with `mark` in the middle.
    """
    chars = [rng.choice(LOWER) for _ in range(length - 3)] + [rng.choice(UPPER), rng.choice(DIGITS)]
    rng.shuffle(chars)
    chars.insert(length // 2, mark)
    return ''.join(chars)


RNG = random.Random(20261223)
V = shaped(RNG, '!')
OTHER = shaped(RNG, '%')


def form_a(value: str) -> str:
    return f'{LEAD}\n`{EMAIL}`\n`{value}`'


def test_a_password_alone_in_a_code_span_under_an_email_is_replaced() -> None:
    redactor = Redactor(default_rules())

    redaction = redactor.redact_with_findings(form_a(V))

    assert redaction.text == f'{LEAD}\n`{EMAIL}`\n`[redacted password 1]`'
    [finding] = redaction.findings
    assert finding.kind == Kind.PASSWORD
    assert 'lone-passwords' in finding.stages
    assert redactor.redact(redaction.text) == redaction.text


@pytest.mark.parametrize(
    'text',
    [
        f'Run this:\n`{V}`',
        f'{EMAIL}\nAlice.Doe+Inbox7@example.com',
        f'`{EMAIL}`\n`Alice.Doe+Inbox7@example.com`',
        'Account:\nAlice.Doe+Inbox7@example.com',
        'Account:\nAlice.Doe+Inbox7@example.com.',
        'Test accounts:\nBob.Ray8@example.org,\nCid.Moe9@example.org;\nDan.Poe3@example.org',
    ],
    ids=['no account', 'address bare', 'address in a span', 'address under an account line', 'address and a period', 'list'],
)
def test_a_value_with_no_account_nearby_and_a_mail_address_come_back_as_written(text: str) -> None:
    assert Redactor(default_rules()).redact(text) == text


def test_a_named_password_keeps_the_finding_of_the_rules_that_name_it() -> None:
    text = f'`{EMAIL}`\npassword: {V}'

    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert redaction.text == f'`{EMAIL}`\npassword: [redacted password 1]'
    [finding] = redaction.findings
    assert finding.stages == ('key-values', 'keywords')


def key_block(rng: random.Random) -> str:
    """Make a private key block of twelve lines, its armor assembled at run time.

    Returns:
        The armor lines around ten lines of random base64.
    """
    label = 'PRIVATE' + ' KEY'
    body = [synth.random_string(rng, synth.ALNUM, 64) for _ in range(10)]
    return '\n'.join([f'-----BEGIN {label}-----', *body, f'-----END {label}-----'])


SECOND_PASS_RNG = random.Random(20261224)
NAMED = synth.random_string(SECOND_PASS_RNG, synth.ALNUM, 16)
SHORTCUT = 'Ctrl+Shift+F11'
SECOND_PASS = {
    'after an assigned password': (
        f'db_pass={NAMED}\nsee the notes\n`{V}`',
        f'db_pass=[redacted password 1]\nsee the notes\n`{V}`',
    ),
    'after a URL with a password': (
        f'https://anna:{NAMED}@example.com/a\nsee the notes\n`{SHORTCUT}`',
        f'https://anna:[redacted password 1]@example.com/a\nsee the notes\n`{SHORTCUT}`',
    ),
    'two values under an email': (
        f'`{EMAIL}`\n`{V}`\n`{OTHER}`',
        f'`{EMAIL}`\n`[redacted password 1]`\n`{OTHER}`',
    ),
    'after a key block': (
        f'Account details\n{key_block(SECOND_PASS_RNG)}\n`{V}`',
        f'Account details\n[redacted private key 1]\n`{V}`',
    ),
}


@pytest.mark.parametrize(('text', 'redacted'), SECOND_PASS.values(), ids=SECOND_PASS.keys())
def test_a_value_the_first_pass_leaves_stays_as_written_on_a_second_pass(text: str, redacted: str) -> None:
    redactor = Redactor(default_rules())

    once = redactor.redact(text)

    assert once == redacted
    assert redactor.redact(once) == once


def test_a_value_entropy_also_reports_comes_back_as_a_password() -> None:
    value = shaped(random.Random(20261225), '+', length=40)
    text = f'`{EMAIL}`\n`{value}`'

    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert redaction.text == f'`{EMAIL}`\n`[redacted password 1]`'
    [finding] = redaction.findings
    assert {'entropy', 'lone-passwords'} <= set(finding.stages)


def test_the_default_steps_replace_a_password_alone_beside_an_account() -> None:
    steps = default_steps(FakeStage('model'))

    assert Redactor(steps).redact(form_a(V)) == f'{LEAD}\n`{EMAIL}`\n`[redacted password 1]`'


@pytest.mark.model
@pytest.mark.parametrize('seed', [1, 2, 3])
@pytest.mark.parametrize('lead', [True, False], ids=['with a lead', 'with no lead'])
def test_the_default_pipeline_replaces_a_password_alone_beside_an_account(seed: int, lead: bool, model_dir: Path) -> None:
    value = shaped(random.Random(seed), '!')
    text = form_a(value) if lead else f'`{EMAIL}`\n`{value}`'

    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)

    assert value not in redaction.text
    covering = [finding for finding in redaction.findings if text[finding.start : finding.end] == value]
    assert [finding.kind for finding in covering] == [Kind.PASSWORD]
    assert 'lone-passwords' in covering[0].stages

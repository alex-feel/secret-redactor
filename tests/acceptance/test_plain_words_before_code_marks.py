"""Acceptance tests of a plain word before a comma, a semicolon or a closing bracket, through the public API.

After a naming word or under a name that names a secret, a word of letters with a run of `,`, `;`,
`)`, `]` and `}` glued after it, bare or with the run inside its quotes, comes back as written from
the rule stages, as the same word alone does: such a word is a name and is left to the model step.
A word before a period, `!`, `?` or `:`, a value with a digit or another mark, an opening bracket,
and the credential positions and headers keep their reading. In the default steps a model finding on
such a word stands: the allowlist marks nothing there to veto it. Every value is made up, and every
case asserts that a second call changes nothing.
"""

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import default_steps
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.helpers import check_redaction

RULES = Redactor(default_rules())

Finding = tuple[str, str]


def redact(text: str) -> tuple[str, list[Finding]]:
    """Redact with the rule stages, check the invariants, and check that a second call changes nothing.

    Returns:
        The redacted text and its findings as (value, kind) pairs.
    """
    redaction = RULES.redact_with_findings(text)
    check_redaction(text, redaction)
    assert RULES.redact(redaction.text) == redaction.text
    return redaction.text, [(text[f.start : f.end], str(f.kind)) for f in redaction.findings]


@pytest.mark.parametrize(
    'text',
    [
        'Secret Masking Upgrade: PayTrack, Billing and Reports',
        'secret masking upgrade: paytrack, billing and reports',
        'Token Rotation Guide: PayTrack, Billing and Reports',
        'Secret: PayTrack, Billing and Reports',
        'password: sunshine, then log in',
        'password: sunflowers,',
        'password: string;',
        'token: bearer)',
        'secret: sunshine]',
        'secret: sunshine}',
        'password: sunshine,;)',
        'пароль: солнышко, потом вход',
        'password: O\u2019Brien, then',
        'password: "sunshine,"',
        'the password is "sunshine," he said',
        'secret=sunshine,',
        'PASSWORD=$__vault{kv:secret/grafana/smtp:password}',
    ],
)
def test_a_plain_word_before_a_comma_a_semicolon_or_a_closer_comes_back_as_written(text: str) -> None:
    assert redact(text) == (text, [])


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('Secret Masking Upgrade: PayTrack. Billing and Reports', 'PayTrack'),
        ('Secret Masking Upgrade: PayTrack! Billing and Reports', 'PayTrack!'),
        ('password: Changeme?', 'Changeme?'),
        ('Secret Masking Upgrade: PayTrack: Billing and Reports', 'PayTrack:'),
    ],
)
def test_a_plain_word_before_a_sentence_mark_or_a_colon_stays_replaced(text: str, value: str) -> None:
    output, found = redact(text)

    assert output != text
    assert [found_value for found_value, _ in found] == [value]


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('Secret Masking Upgrade: hunter2pass, then log in', 'hunter2pass,'),
        ('The Secret for staging: PayTrack2024!', 'PayTrack2024!'),
        ('password: Pay+Track,', 'Pay+Track,'),
        ('password: PayTrack,x', 'PayTrack,x'),
        ('password: PayTrack,.', 'PayTrack,.'),
        ('password = (PayTrack)', '(PayTrack)'),
    ],
)
def test_a_value_with_a_digit_another_mark_or_an_opening_bracket_stays_replaced(text: str, value: str) -> None:
    output, found = redact(text)

    assert output != text
    assert value in [found_value for found_value, _ in found]


@pytest.mark.parametrize(
    ('text', 'kind'),
    [
        ('password=sunshine,', 'password'),
        ('--password=sunshine,', 'password'),
        ('X-API-Key: sunshine,', 'api key'),
        ('Authorization: Bearer sunshine,', 'token'),
    ],
)
def test_a_credential_position_or_a_header_keeps_its_reading(text: str, kind: str) -> None:
    output, found = redact(text)

    assert output != text
    assert found == [('sunshine,', kind)]


@pytest.mark.parametrize(
    'text',
    [
        'Secret: PayTrack',
        'password: sunshine',
        'password: "sunshine"',
        'Secret Masking Upgrade: PayTrack and Billing',
        'Secret Masking Upgrade: Billing-Reports, then log in',
    ],
)
def test_a_plain_word_alone_before_a_blank_or_in_quotes_stays_as_written(text: str) -> None:
    assert redact(text) == (text, [])


@pytest.mark.parametrize(
    ('text', 'value', 'expected'),
    [
        ('password: sunshine, then log in', 'sunshine', 'password: [redacted secret 1] then log in'),
        ('password: string;', 'string', 'password: [redacted secret 1]'),
        ('secret: sunshine]', 'sunshine', 'secret: [redacted secret 1]'),
        ('password: "sunshine,"', 'sunshine', 'password: "[redacted secret 1]"'),
        ('secret=sunshine,', 'sunshine', 'secret=[redacted secret 1]'),
        (
            'Secret Masking Upgrade: PayTrack, Billing and Reports',
            'PayTrack',
            'Secret Masking Upgrade: [redacted secret 1] Billing and Reports',
        ),
    ],
)
def test_a_model_finding_on_a_plain_word_before_a_code_mark_stands_in_the_default_steps(
    text: str, value: str, expected: str
) -> None:
    redactor = Redactor(default_steps(FakeStage('model', values={value: Kind.SECRET})))

    redaction = redactor.redact_with_findings(text)

    check_redaction(text, redaction)
    assert redaction.text == expected
    assert [f.stages for f in redaction.findings] == [('model',)]
    assert redactor.redact(redaction.text) == redaction.text
    assert Allowlist().detect(text) == []

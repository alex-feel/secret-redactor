"""Acceptance tests of an issue key right after a link phrase, left as written when only a model step reports it."""

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import default_steps
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

KEY = 'cBilling-37'
PASSWORD = 'Falcon-' + '5512'


def model_reporting(*values: str) -> FakeStage:
    return FakeStage('model', values=dict.fromkeys(values, Kind.SECRET))


def vetoed(*values: str) -> Redactor:
    return Redactor([veto(widen(model_reporting(*values)), by=Allowlist()), *default_rules()])


@pytest.mark.parametrize(
    'text',
    [f'relates to {KEY}', f'subtask of {KEY}', f'State Fixed relates to {KEY}', f'This task relates to {KEY}.'],
    ids=['command', 'subtask', 'after another field', 'sentence'],
)
def test_an_issue_key_only_the_model_reports_comes_back_as_written_on_both_passes(text: str) -> None:
    with vetoed(KEY) as redactor:
        redaction = redactor.redact_with_findings(text)
        assert redaction.text == text
        assert redaction.findings == ()
        assert redactor.redact(redaction.text) == text


def test_the_words_a_command_sets_after_the_key_stay_replaced() -> None:
    text = f'relates to {KEY} State In Progress'

    with vetoed(f'{KEY} State In Progress') as redactor:
        first = redactor.redact(text)
        assert first == f'relates to {KEY}[redacted secret 1]'
        assert redactor.redact(first) == first


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'see {KEY}', 'see [redacted secret 1]'),
        (f'relates to: {KEY}', 'relates to: [redacted secret 1]'),
        (f'`relates to {KEY}`', '`relates to [redacted secret 1]`'),
        (f'"command": "relates to {KEY}"', '"command": "relates to [redacted secret 1]"'),
        (f'{KEY} is open\nrelates to {KEY}', '[redacted secret 1] is open\nrelates to [redacted secret 1]'),
    ],
    ids=['no phrase', 'after a colon', 'in backticks', 'quoted assigned value', 'copy without a mark'],
)
def test_a_model_finding_outside_the_issue_key_reading_stands(text: str, expected: str) -> None:
    with vetoed(KEY) as redactor:
        assert redactor.redact(text) == expected


def test_a_key_a_rule_stage_reports_stays_replaced_with_its_copy() -> None:
    with vetoed(PASSWORD) as redactor:
        assert redactor.redact(f'password: {PASSWORD} relates to {PASSWORD}') == (
            'password: [redacted password 1] relates to [redacted password 1]'
        )


def test_a_password_of_the_key_form_right_after_a_link_phrase_comes_back_as_written() -> None:
    text = f'The new admin password duplicates {PASSWORD} now'

    with vetoed(PASSWORD) as redactor:
        assert redactor.redact(text) == text


def test_the_link_phrases_given_to_the_default_steps_reach_the_allowlist() -> None:
    model = model_reporting(KEY)
    fixes = f'fixes {KEY}'
    relates = f'relates to {KEY}'

    assert Redactor(default_steps(model, link_phrases={'fixes'})).redact(fixes) == fixes
    assert Redactor(default_steps(model, link_phrases={'fixes'})).redact(relates) == 'relates to [redacted secret 1]'
    assert Redactor(default_steps(model, link_phrases=[])).redact(relates) == 'relates to [redacted secret 1]'

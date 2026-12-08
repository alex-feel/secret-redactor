"""Acceptance tests of redacting and observing, numbering, repeated values and kind words."""

import re

import pytest

from secret_redactor import ConfigurationError
from secret_redactor import Finding
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import StageError
from tests.helpers import FakeStage

PASSWORD = 'hunter-two-9x'
OTHER_PASSWORD = 'correct-horse-7'
TOKEN = 'tok3n-value-42'


def test_redact_replaces_and_find_leaves_text_unchanged() -> None:
    text = f'the staging password is `{PASSWORD}`, the token is {TOKEN}, rotate them'
    redactor = Redactor([FakeStage('rules', values={PASSWORD: Kind.PASSWORD, TOKEN: Kind.TOKEN})])

    clean = redactor.redact(text)
    findings = redactor.find(text)

    assert clean == 'the staging password is `[redacted password 1]`, the token is [redacted token 1], rotate them'
    assert text == f'the staging password is `{PASSWORD}`, the token is {TOKEN}, rotate them'
    assert [text[f.start : f.end] for f in findings] == [PASSWORD, TOKEN]
    rebuilt = text
    for finding in reversed(findings):
        rebuilt = rebuilt[: finding.start] + finding.placeholder + rebuilt[finding.end :]
    assert rebuilt == clean
    redaction = redactor.redact_with_findings(text)
    assert redaction.text == clean
    assert redaction.findings == findings


def test_numbering_continues_after_existing_placeholders() -> None:
    text = f'old [redacted password 2] and new {PASSWORD} and a token {TOKEN}'
    redactor = Redactor([FakeStage('rules', values={PASSWORD: Kind.PASSWORD, TOKEN: Kind.TOKEN})])

    assert redactor.redact(text) == 'old [redacted password 2] and new [redacted password 3] and a token [redacted token 1]'


def test_no_stage_reports_a_placeholder() -> None:
    text = 'a [redacted password 1] b [redacted token 4]c [redacted foo 2] d'
    placeholders = [match.span() for match in re.finditer(r'\[redacted [a-z]+ [0-9]+\]', text)]
    spans = [Span(0, len(text), Kind.SECRET), Span(5, 30, Kind.TOKEN), Span(40, 48, Kind.API_KEY)]
    redactor = Redactor([FakeStage('hostile', spans=spans)])

    findings = redactor.find(text)

    assert findings
    for finding in findings:
        for start, end in placeholders:
            assert finding.end <= start or finding.start >= end
    assert '[redacted password 1]' in redactor.redact(text)
    assert '[redacted token 4]' in redactor.redact(text)
    assert '[redacted foo 2]' in redactor.redact(text)


def test_repeated_value_shares_one_placeholder() -> None:
    stage = FakeStage('rules', spans=[Span(9, 9 + len(PASSWORD), Kind.PASSWORD)], values={OTHER_PASSWORD: 'password'})
    redactor = Redactor([stage])
    text = f'password {PASSWORD} again ({PASSWORD}) other {OTHER_PASSWORD} glued x{PASSWORD} end'

    redaction = redactor.redact_with_findings(text)

    assert redaction.text == (
        f'password [redacted password 1] again ([redacted password 1]) other [redacted password 2] glued x{PASSWORD} end'
    )
    copy = redaction.findings[1]
    assert (copy.start, copy.end, copy.stages, copy.placeholder) == (
        text.index(f'({PASSWORD}') + 1,
        text.index(f'({PASSWORD}') + 1 + len(PASSWORD),
        (),
        '[redacted password 1]',
    )
    assert redaction.findings[0].stages == ('rules',)


def test_repeated_value_shorter_than_min_repeat_length_is_not_propagated() -> None:
    redactor = Redactor([FakeStage('rules', spans=[Span(4, 7, Kind.PASSWORD)])], min_repeat_length=4)

    assert redactor.redact('pw: abc and abc') == 'pw: [redacted password 1] and abc'
    assert Redactor([FakeStage('rules', spans=[Span(4, 7, Kind.PASSWORD)])], min_repeat_length=3).redact(
        'pw: abc and abc'
    ) == ('pw: [redacted password 1] and [redacted password 1]')


def test_kind_words_and_fallback() -> None:
    model = FakeStage('model', values={PASSWORD: Kind.SECRET, OTHER_PASSWORD: Kind.SECRET, TOKEN: Kind.SECRET})
    rule = FakeStage('rule', values={OTHER_PASSWORD: Kind.PASSWORD})
    custom = FakeStage('custom', values={'acme-12-ab': 'acme key'})
    text = f'{PASSWORD} {OTHER_PASSWORD} {TOKEN} acme-12-ab'

    clean = Redactor([model, rule, custom]).redact(text)

    assert clean == '[redacted secret 1] [redacted password 1] [redacted secret 2] [redacted acme key 1]'
    bad = FakeStage('bad', spans=[Span(0, 3, 'Bad Kind 2')])
    with pytest.raises(StageError) as raised:
        Redactor([bad]).redact(text)
    assert raised.value.stage == 'bad'


def test_bad_configuration_is_rejected_at_construction() -> None:
    with pytest.raises(ConfigurationError):
        Redactor([])


def test_findings_carry_no_secret_value() -> None:
    finding = Redactor([FakeStage('rules', values={PASSWORD: Kind.PASSWORD})]).find(f'pw {PASSWORD}')[0]

    assert isinstance(finding, Finding)
    assert PASSWORD not in repr(finding)

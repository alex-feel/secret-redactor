"""Acceptance test of step order, a veto and a confirmation, set by the caller."""

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import confirm
from secret_redactor import veto
from secret_redactor import widen
from tests.helpers import FakeStage

KEY = 'acme-77-zz-q'
COMMIT = '3f2a9c1d8e7b'
SHARED = 'shared-val-5'
CONFIRMED = 'both-agree-8'
UNCONFIRMED = 'only-second-3'


def test_order_veto_and_confirmation_with_fake_stages() -> None:
    text = f'key {KEY} commit {COMMIT} shared {SHARED} second {CONFIRMED} and {UNCONFIRMED}'
    custom = FakeStage('custom', values={KEY: 'api key'})
    base = FakeStage('base', values={KEY: Kind.TOKEN, COMMIT: Kind.SECRET, SHARED: Kind.SECRET, CONFIRMED: Kind.SECRET})
    allow = FakeStage('allow', values={COMMIT: Kind.SECRET, SHARED: Kind.SECRET}, veto_only=True)
    rule = FakeStage('rule', values={SHARED: Kind.PASSWORD})
    second = FakeStage('second', values={CONFIRMED: Kind.PASSWORD, UNCONFIRMED: Kind.PASSWORD})

    for _ in range(3):
        redaction = Redactor([custom, veto(widen(base), by=allow), confirm(second, by=base), rule]).redact_with_findings(text)

        assert redaction.text == (
            f'key [redacted api key 1] commit {COMMIT} shared [redacted password 1] '
            f'second [redacted password 2] and {UNCONFIRMED}'
        )
        stages = {text[f.start : f.end]: f.stages for f in redaction.findings}
        assert stages == {KEY: ('custom', 'base'), SHARED: ('rule',), CONFIRMED: ('base', 'second')}


def test_list_order_decides_ties_between_specific_kinds() -> None:
    first = FakeStage('first', values={KEY: Kind.TOKEN})
    second = FakeStage('second', values={KEY: Kind.API_KEY})

    assert Redactor([first, second]).redact(KEY) == '[redacted token 1]'
    assert Redactor([second, first]).redact(KEY) == '[redacted api key 1]'

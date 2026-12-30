"""Acceptance tests of a reference to an issue or pull request of another repository, as in `owner/repo#123`.

A model step alone reports such a reference as a secret; the allowlist's veto leaves it as written, with
the bracket and the period beside it, while a name that names a secret, a naming word and a rule finding
keep their output.
"""

import random
import string

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.stages.allowlist_marks import token

URL = 'https://github.com/acme/widgets/issues/7'


def vetoed(*values: str) -> Redactor:
    model = FakeStage('model', values=dict.fromkeys(values, Kind.SECRET))
    return Redactor([veto(widen(model), by=Allowlist()), *default_rules()])


@pytest.mark.parametrize(
    ('text', 'values'),
    [
        ('(acme/relay-sdk#1482).', ['/relay-sdk#1482']),
        ('Fixed upstream (acme/relay-sdk#1482). Thanks!', ['acme/relay-sdk#1482']),
        ('See acme/runtime#118000.', ['acme/runtime#118000']),
        ('Closes acme/widgets#7, see also acme/gadgets#12.', ['acme/widgets#7', 'acme/gadgets#12']),
        ('The fix bundles: acme/widgets#7.', ['acme/widgets#7']),
        ('- acme/widgets#7\n- acme/gadgets#12\n- acme/tools#3', ['acme/widgets#7', 'acme/gadgets#12', 'acme/tools#3']),
        (f'[acme/widgets#7]({URL})', ['acme/widgets#7']),
    ],
    ids=['reported form', 'reported form mid-line', 'period', 'two references', 'after a label', 'list', 'link label'],
)
def test_a_reference_only_the_model_reports_comes_back_as_written_on_both_passes(text: str, values: list[str]) -> None:
    with vetoed(*values) as redactor:
        redaction = redactor.redact_with_findings(text)
        assert redaction.text == text
        assert redaction.findings == ()
        assert redactor.redact(redaction.text) == text


@pytest.mark.parametrize(
    ('text', 'value', 'expected'),
    [
        ('see acme/widgets#7 Qz7RkP2mWx9 now', 'acme/widgets#7 Qz7RkP2mWx9', 'see acme/widgets#7[redacted secret 1] now'),
        ('see Qz7RkP2mWx9 acme/widgets#7 now', 'Qz7RkP2mWx9 acme/widgets#7', 'see [redacted secret 1]acme/widgets#7 now'),
    ],
    ids=['word after', 'word before'],
)
def test_a_finding_that_runs_past_the_reference_keeps_the_rest_replaced(text: str, value: str, expected: str) -> None:
    with vetoed(value) as redactor:
        assert redactor.redact(text) == expected


def test_a_token_beside_a_reference_stays_replaced_while_the_reference_comes_back() -> None:
    value = token('github-pat')
    text = f'See acme/widgets#7. Token: {value}'

    with vetoed('acme/widgets#7', value) as redactor:
        assert redactor.redact(text) == 'See acme/widgets#7. Token: [redacted token 1]'


@pytest.mark.parametrize(
    ('text', 'value', 'expected'),
    [
        ('see acme/widgets#7,Qz7RkP2mWx9 now', 'acme/widgets#7', 'see [redacted secret 1] now'),
        ('sqlplus scott/Tiger#2024@orcl', 'scott/Tiger#2024@orcl', 'sqlplus [redacted secret 1]'),
        ('ref=acme/widgets#7', 'acme/widgets#7', 'ref=[redacted secret 1]'),
        ('password: ops/team#2024', 'ops/team#2024', 'password: [redacted password 1]'),
        (
            'password: ops/vault#9981\nsee ops/vault#9981 later',
            'ops/vault#9981',
            'password: [redacted password 1]\nsee [redacted password 1] later',
        ),
    ],
    ids=['glued by a comma', 'logon with a service', 'glued to its name', 'password field', 'copy of a password'],
)
def test_a_finding_outside_the_reference_reading_stands(text: str, value: str, expected: str) -> None:
    with vetoed(value) as redactor:
        assert redactor.redact(text) == expected


def test_a_long_random_value_of_the_form_stays_replaced_by_the_rules() -> None:
    rng = random.Random(7)
    parts = [''.join(rng.choice(string.ascii_letters + string.digits) for _ in range(30)) for _ in range(2)]
    value = f'{parts[0]}/{parts[1]}#2024'

    with vetoed(value) as redactor:
        redaction = redactor.redact_with_findings(f'see {value} now')
        assert redaction.text == 'see [redacted secret 1] now'
        assert 'entropy' in {stage for finding in redaction.findings for stage in finding.stages}


def test_a_login_and_password_written_as_one_token_of_the_form_come_back_where_only_the_model_reports_them() -> None:
    text = 'deploy/Winter#2024'

    with vetoed(text) as redactor:
        assert redactor.redact(text) == text

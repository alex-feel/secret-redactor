"""Acceptance: one call gives what two calls gave when a replacement removes the `;` a skipped token rested on.

In a text that already holds a placeholder, the entropy and password-shape rules skip a token whose `=`
a parameter name could reach from a `;` through the placeholder. When the same call replaces that `;`
as part of a copied value, the redactor runs its steps again on its own output, so the skipped token is
tested in that call and a second call changes nothing. Every value is made up and built from parts at
run time.
"""

from collections.abc import Callable
from collections.abc import Sequence

import pytest

from secret_redactor import Redactor
from secret_redactor import Stage
from secret_redactor import default_steps
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import PasswordShapes
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.helpers import check_redaction

PH = '[redacted ' + 'password 1]'
PW1 = 'Q7!m8D7' + '[WidA;'
PW2 = 'Q7s3M*BZ9AmG$HImK9Tr' + '@j~Q8mrT8bN4O'
Q1 = 'Rt5%kLm' + 'Np2;'
Q2 = 'Wz8&uVb' + 'Hq4!Ys'
HIGH = 'a8F3kQ9zX2' + 'mV7pL4wR1t' + 'Y6nB0cH5jD'
CONNECTION = 'the Driver={ODBC Driver 18 for SQL Server};Server=db.example.com;Database=orders;Uid=app;Pwd='
EXPLICIT = CONNECTION + PW1 + PH + ' Password=' + PW2 + '] ' + CONNECTION + PW1 + ', the'
REDUCED = 'Pwd=' + Q1 + PH + ' Password=' + Q2 + ' Pwd=' + Q1 + ','


def password(number: int) -> str:
    return f'[redacted password {number}]'


def password_shapes_alone() -> list[Stage]:
    return [PasswordShapes()]


def default_rules_and_password_shapes() -> list[Stage]:
    return [*default_rules(), PasswordShapes()]


def test_the_value_after_the_name_behind_the_placeholder_is_replaced_in_one_call() -> None:
    redactor = Redactor([PasswordShapes()])

    redaction = redactor.redact_with_findings(EXPLICIT)

    assert redaction.text == (
        CONNECTION + password(2) + PH + ' Password=' + password(3) + '] ' + CONNECTION + password(2) + ', the'
    )
    assert len(PW2) == 33
    assert [(f.start, f.end, f.stages) for f in redaction.findings] == [
        (93, 106, ()),
        (137, 170, ('password-shapes',)),
        (265, 278, ('password-shapes',)),
    ]
    assert EXPLICIT[137:170] == PW2
    check_redaction(EXPLICIT, redaction)


@pytest.mark.parametrize('steps', [password_shapes_alone, default_rules, default_rules_and_password_shapes])
def test_a_second_call_changes_nothing_on_the_example(steps: Callable[[], Sequence[Stage]]) -> None:
    redactor = Redactor(steps())

    once = redactor.redact(EXPLICIT)

    assert redactor.redact(once) == once


@pytest.mark.parametrize('steps', [default_rules, default_rules_and_password_shapes])
def test_the_rules_without_a_further_run_on_the_example_give_one_run_output(steps: Callable[[], Sequence[Stage]]) -> None:
    probe = FakeStage('probe')

    redaction = Redactor([probe, *steps()]).redact_with_findings(EXPLICIT)

    assert len(probe.calls) == 1
    assert PH in redaction.text
    check_redaction(EXPLICIT, redaction)


def test_the_default_rules_replace_a_skipped_high_entropy_parameter_in_one_call() -> None:
    text = 'Pwd=' + Q1 + PH + ' Host=' + HIGH + ' Pwd="' + Q1 + '"'
    redactor = Redactor(default_rules())

    redaction = redactor.redact_with_findings(text)

    assert redaction.text == 'Pwd=' + password(2) + PH + ' [redacted secret 1] Pwd="' + password(2) + '"'
    assert (37, 72, 'secret', ('entropy',)) in [(f.start, f.end, f.kind, f.stages) for f in redaction.findings]
    assert text[37:72] == 'Host=' + HIGH
    assert redactor.redact(redaction.text) == redaction.text


def test_a_harmless_value_after_a_capitalized_name_behind_the_placeholder_is_replaced_in_one_call() -> None:
    text = 'Pwd=' + Q1 + PH + ' Title=' + 'Q3Report!' + 'Draft' + ' Pwd="' + Q1 + '"'

    redacted = Redactor([PasswordShapes()]).redact(text)

    assert redacted == 'Pwd=' + password(2) + PH + ' Title=' + password(3) + ' Pwd="' + password(2) + '"'


def test_a_model_stage_runs_again_on_the_redactor_output() -> None:
    text = 'Pwd=' + Q1 + PH + ' Host=' + Q2 + ' Pwd="' + Q1 + '"'
    model = FakeStage('model')
    redactor = Redactor([veto(widen(model), by=Allowlist()), *default_rules(), PasswordShapes()])

    redacted = redactor.redact(text)

    assert model.calls == [text, 'Pwd=' + password(2) + PH + ' Host=' + Q2 + ' Pwd="' + password(2) + '"']
    assert redacted == 'Pwd=' + password(2) + PH + ' Host=' + password(3) + ' Pwd="' + password(2) + '"'
    assert redactor.redact(redacted) == redacted


def test_the_default_steps_read_the_text_of_each_run_as_written_and_with_the_stand_in() -> None:
    text = 'Pwd=' + Q1 + PH + ' Host=' + Q2 + ' Pwd="' + Q1 + '"'
    model = FakeStage('model')
    redactor = Redactor([*default_steps(model), PasswordShapes()])

    redacted = redactor.redact(text)

    further = 'Pwd=' + password(2) + PH + ' Host=' + Q2 + ' Pwd="' + password(2) + '"'
    assert model.calls == [
        text,
        text.replace(PH, 'REDACTED'),
        further,
        further.replace(PH, 'REDACTED').replace(password(2), 'REDACTED'),
    ]
    assert redacted == 'Pwd=' + password(2) + PH + ' Host=' + password(3) + ' Pwd="' + password(2) + '"'


def test_a_model_stage_runs_once_when_the_rules_report_the_copy_with_what_follows_it() -> None:
    model = FakeStage('model')

    Redactor([veto(widen(model), by=Allowlist()), *default_rules(), PasswordShapes()]).redact(REDUCED)

    assert len(model.calls) == 1

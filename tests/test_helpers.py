"""Tests of the invariants `check_redaction` asserts about copies, on redactions built by hand.

Every value is made up and built from parts at run time.
"""

import pytest

from secret_redactor import Finding
from secret_redactor import PlaceholderFormat
from secret_redactor import Redaction
from tests.helpers import check_redaction

V = 'Ab3d' + 'Ef5h'
PH = '[redacted ' + 'password 1]'
M1 = 'Rt5%k' + ';LmNp2'
W = '+' + 'Wz8&uVb' + 'Hq4Ys7'
TOUCHED = 'Pwd=' + M1 + PH + ' Host=' + W + " Pwd='" + M1 + "' see postgres://app:" + M1 + W + ' end'


def password(number: int) -> str:
    return f'[redacted password {number}]'


def redaction_of(text: str, findings: list[Finding]) -> Redaction:
    parts: list[str] = []
    position = 0
    for finding in findings:
        parts.extend((text[position : finding.start], finding.placeholder))
        position = finding.end
    parts.append(text[position:])
    return Redaction(''.join(parts), tuple(findings))


def test_a_copy_that_a_letter_touches_with_no_finding_beside_it_fails() -> None:
    text = V + ' x' + V
    redaction = redaction_of(
        text, [Finding(0, 8, 'password', ('rule',), password(1)), Finding(10, 18, 'password', (), password(1))]
    )

    with pytest.raises(AssertionError):
        check_redaction(text, redaction)


def test_a_free_occurrence_of_a_found_value_left_uncovered_fails() -> None:
    text = V + ' ' + V
    redaction = redaction_of(text, [Finding(0, 8, 'password', ('rule',), password(1))])

    with pytest.raises(AssertionError):
        check_redaction(text, redaction)


def test_in_a_call_of_one_run_a_free_occurrence_beside_a_finding_left_uncovered_fails() -> None:
    form = PlaceholderFormat('Redacted{kind}No{n}x')
    text = 'ab:' + V + ' ' + V
    findings = [
        Finding(0, 3, 'password', ('rule',), form.render('password', 1)),
        Finding(12, 20, 'password', ('rule',), form.render('password', 2)),
    ]
    redaction = redaction_of(text, findings)

    with pytest.raises(AssertionError):
        check_redaction(text, redaction, placeholder=form)


def test_in_a_call_of_one_run_a_copy_a_letter_touches_beside_a_finding_fails() -> None:
    text = V + ' ' + V + 'q end'
    findings = [
        Finding(0, 8, 'password', ('rule',), password(1)),
        Finding(9, 17, 'password', (), password(1)),
        Finding(17, 18, 'token', ('rule',), '[redacted token 1]'),
    ]
    redaction = redaction_of(text, findings)

    with pytest.raises(AssertionError):
        check_redaction(text, redaction)


def test_a_copy_beside_a_value_an_earlier_run_replaced_is_judged_by_the_end_of_that_value_placeholder() -> None:
    findings = [
        Finding(4, 15, 'password', (), password(2)),
        Finding(42, 56, 'password', ('password-shapes',), password(3)),
        Finding(62, 73, 'password', ('password-shapes',), password(2)),
        Finding(94, 105, 'password', (), password(2)),
        Finding(105, 119, 'password', (), password(3)),
    ]
    redaction = redaction_of(TOUCHED, findings)

    assert TOUCHED[104].isdigit()
    assert redaction.text == (
        'Pwd='
        + password(2)
        + PH
        + ' Host='
        + password(3)
        + " Pwd='"
        + password(2)
        + "' see postgres://app:"
        + password(2)
        + password(3)
        + ' end'
    )
    check_redaction(TOUCHED, redaction)

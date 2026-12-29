"""Tests of the invariants `check_redaction` asserts about copies, on redactions built by hand.

Every value is made up and built from parts at run time.
"""

import random
import string

import pytest

from secret_redactor import Finding
from secret_redactor import PlaceholderFormat
from secret_redactor import Redaction
from secret_redactor import Redactor
from secret_redactor.stages import Keywords
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import default_rules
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


def after_an_option(option: str, *, copied: bool) -> tuple[str, Redaction]:
    """Build a redaction of a found value and its occurrence right after an option, the occurrence copied or not.

    Returns:
        The text and its redaction.
    """
    text = V + ' ' + option + V
    findings = [Finding(0, 8, 'password', ('rule',), password(1))]
    if copied:
        at = len(text) - len(V)
        findings.append(Finding(at, len(text), 'password', (), password(1)))
    return text, redaction_of(text, findings)


def test_a_copy_right_after_a_one_letter_option_at_a_token_start_passes() -> None:
    check_redaction(*after_an_option('-p', copied=True))


def test_an_occurrence_right_after_a_one_letter_option_at_a_token_start_left_uncovered_fails() -> None:
    with pytest.raises(AssertionError):
        check_redaction(*after_an_option('-p', copied=False))


@pytest.mark.parametrize('option', ['-xp', '--p', '=-p', '-1'])
def test_a_copy_after_anything_but_a_one_letter_option_at_a_token_start_fails(option: str) -> None:
    with pytest.raises(AssertionError):
        check_redaction(*after_an_option(option, copied=True))


@pytest.mark.parametrize('option', ['-xp', '--p', '=-p', '-1'])
def test_an_occurrence_after_anything_but_a_one_letter_option_at_a_token_start_may_stay_uncovered(option: str) -> None:
    check_redaction(*after_an_option(option, copied=False))


def copy_of(found: str, copied: str) -> tuple[str, Redaction]:
    """Build a redaction of a quoted assignment of a found value and a copy of another text after it.

    Returns:
        The text and its redaction.
    """
    head = 'K="' + found + '"'
    text = head + ' then ' + copied
    findings = [
        Finding(0, len(head), 'token', ('rule',), '[redacted token 1]'),
        Finding(len(text) - len(copied), len(text), 'token', (), '[redacted token 2]'),
    ]
    return text, redaction_of(text, findings)


def test_a_copy_of_a_part_of_a_found_value_that_starts_and_ends_with_a_letter_or_digit_passes() -> None:
    check_redaction(*copy_of(V, V))


def test_a_copy_of_a_part_of_a_found_value_with_a_mark_at_its_edge_fails() -> None:
    with pytest.raises(AssertionError):
        check_redaction(*copy_of('-' + V, '-' + V))


def test_a_copy_of_a_text_that_occurs_in_no_found_value_fails() -> None:
    with pytest.raises(AssertionError):
        check_redaction(*copy_of(V, 'Zq9w' + 'Xy7u'))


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


WORD = 'pass' + 'word'


def found_under_its_name(name: str, tail: str, *, copied: bool = False) -> tuple[str, Redaction]:
    """Build a redaction of a word found after a name and `=`, followed by a tail that holds the word again.

    Returns:
        The text and its redaction, the last occurrence in the tail a copy where `copied` is set.
    """
    text = name + '=' + WORD + tail
    findings = [Finding(len(name) + 1, len(name) + 1 + len(WORD), 'password', ('rule',), password(1))]
    if copied:
        at = text.rindex(WORD)
        findings.append(Finding(at, at + len(WORD), 'password', (), password(1)))
    return text, redaction_of(text, findings)


def test_the_other_occurrences_of_a_value_under_its_own_name_may_stay_uncovered() -> None:
    check_redaction(*found_under_its_name(WORD, ' and ' + WORD))


def test_an_occurrence_of_a_value_under_its_own_name_after_a_one_letter_option_left_uncovered_fails() -> None:
    with pytest.raises(AssertionError):
        check_redaction(*found_under_its_name(WORD, ' and -p' + WORD))


def test_a_copy_of_a_value_under_its_own_name_after_a_one_letter_option_passes() -> None:
    check_redaction(*found_under_its_name(WORD, ' and -p' + WORD, copied=True))


def test_an_occurrence_of_a_value_under_another_name_left_uncovered_fails() -> None:
    with pytest.raises(AssertionError):
        check_redaction(*found_under_its_name('pwd', ' and ' + WORD))


def test_a_value_under_its_own_name_inside_a_finding_leaves_its_other_occurrences_free() -> None:
    assignment = WORD + '=' + WORD
    text = 'Authorization: Bearer ' + assignment + ' then ' + WORD + ' and -p' + WORD
    at = text.rindex(WORD)
    findings = [
        Finding(22, 22 + len(assignment), 'secret', ('rule',), '[redacted secret 1]'),
        Finding(at, at + len(WORD), 'password', (), password(1)),
    ]
    check_redaction(text, redaction_of(text, findings))


def test_a_copy_judged_on_the_text_of_a_run_that_an_opener_taken_away_started_passes() -> None:
    """A call whose first run replaced an open bracket before an `=` made a further run, whose copies the checks accept."""
    text = 'key=ABCD' + '1234(x, token=creds) creds)ABCD' + '1234(x'

    check_redaction(text, Redactor(default_rules()).redact_with_findings(text))


def test_a_copy_judged_on_the_text_of_a_run_that_a_replaced_listed_name_started_passes() -> None:
    """A call whose first run replaced the start of a name after a list comma made a further run, whose copies pass."""
    rng = random.Random(7)
    token = 'gh' + 'p_' + ''.join(rng.choice(string.ascii_letters + string.digits) for _ in range(36))
    value = '/srv/app-' + ''.join(rng.choice('0123456789abcdef') for _ in range(32))
    text = 'apiKey:' + value + ', ' + token + 'Password=x ' + token + value + ', end'

    check_redaction(text, Redactor([TokenShapes(), Keywords()]).redact_with_findings(text))

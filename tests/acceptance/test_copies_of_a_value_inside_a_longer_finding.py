"""Acceptance tests of the copies of a value found inside a longer finding, through the public API.

The copy step searches for the text of every merged region and also for the text of every single
finding inside a longer region whose first and last characters are letters or digits. So when one
rule reports a token and another the quoted header around it, as in
`AUTH_TOKEN="Authorization: Bearer ..."`, the header is one placeholder and every later free
occurrence of the token alone is replaced too, under a placeholder of its own, because its text
differs from the header's. A value whose first or last character is no letter or digit is not
copied, and where the same text is a found value of its own, its own placeholder is used.

Every value is made up and built from parts at run time.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules

P = 'my-' + 'token-12'
B = 'Zm9vYmFy' + 'OmJhejEy'
HEADER = 'AUTH_TOKEN="Authorization: Bearer ' + P + '"\n'
BASIC = 'AUTH="Authorization: Basic '

TOKEN_1 = '[redacted ' + 'token 1]'
TOKEN_2 = '[redacted ' + 'token 2]'
PASSWORD_1 = '[redacted ' + 'password 1]'
PASSWORD_2 = '[redacted ' + 'password 2]'
REPLACED_HEADER = 'AUTH_TOKEN="' + TOKEN_1 + '"\n'


def redacted_twice(text: str) -> str:
    """Redact a text with the rules and check that a second call changes nothing.

    Returns:
        The redacted text.
    """
    redactor = Redactor(default_rules())
    once = redactor.redact(text)
    assert redactor.redact(once) == once
    return once


@pytest.mark.parametrize(
    ('after', 'expected'),
    [
        ('retry with ' + P, 'retry with ' + TOKEN_2),
        ('then ' + P + ' and ' + P + ' ok', 'then ' + TOKEN_2 + ' and ' + TOKEN_2 + ' ok'),
        ('set "' + P + '" here', 'set "' + TOKEN_2 + '" here'),
        ('sshpass -p' + P, 'sshpass -p' + TOKEN_2),
    ],
    ids=['bare', 'every occurrence', 'quoted', 'after a one-letter option'],
)
def test_a_later_copy_of_a_token_replaced_inside_a_header_assigned_whole_is_replaced(after: str, expected: str) -> None:
    assert redacted_twice(HEADER + after) == REPLACED_HEADER + expected


def test_the_copy_of_a_value_found_inside_a_longer_finding_reports_no_stage() -> None:
    text = HEADER + 'retry with ' + P

    findings = Redactor(default_rules()).redact_with_findings(text).findings

    assert [(text[f.start : f.end], f.stages) for f in findings if f.placeholder == TOKEN_2] == [(P, ())]


def test_a_later_copy_of_a_basic_credential_replaced_inside_a_header_assigned_whole_is_replaced() -> None:
    text = BASIC + B + '"\nthen ' + B + ' ok'

    assert redacted_twice(text) == 'AUTH="' + PASSWORD_1 + '"\nthen ' + PASSWORD_2 + ' ok'


def test_a_value_found_alone_elsewhere_keeps_its_own_placeholder_for_the_copy() -> None:
    text = 'password=' + P + '\n' + HEADER + 'then ' + P + ' ok'

    assert redacted_twice(text) == 'password=' + PASSWORD_1 + '\n' + REPLACED_HEADER + 'then ' + PASSWORD_1 + ' ok'


@pytest.mark.parametrize('after', ['x' + P, P + 'x', '-xp' + P], ids=['letter before', 'letter after', 'two letters before'])
def test_an_occurrence_glued_to_a_letter_stays_as_written(after: str) -> None:
    assert redacted_twice(HEADER + 'then ' + after + ' ok') == REPLACED_HEADER + 'then ' + after + ' ok'


def test_an_inner_value_shorter_than_the_repeat_length_stays_as_written() -> None:
    text = 'AUTH_TOKEN="Authorization: Bearer ab1"\nthen ab1 ok'

    assert redacted_twice(text) == REPLACED_HEADER + 'then ab1 ok'


def test_a_value_whose_last_character_is_no_letter_or_digit_is_not_copied() -> None:
    text = BASIC + B + '=="\nthen ' + B + '== ok'

    assert redacted_twice(text) == 'AUTH="' + PASSWORD_1 + '"\nthen ' + B + '== ok'


@pytest.mark.parametrize('word', ['de' + 'mo', 'test' + 'ing'])
def test_a_word_a_rule_reports_under_bearer_is_replaced_where_it_recurs(word: str) -> None:
    """A word that a rule reports under `Bearer` is replaced where it recurs, as for a header not assigned to a name."""
    text = 'AUTH_TOKEN="Authorization: Bearer ' + word + '"\nthe ' + word + ' works'

    assert redacted_twice(text) == REPLACED_HEADER + 'the ' + TOKEN_2 + ' works'


@pytest.mark.parametrize('word', ['exam' + 'ple', 'change' + 'me'])
def test_a_word_no_rule_reports_under_bearer_stays_where_it_recurs(word: str) -> None:
    text = 'AUTH_TOKEN="Authorization: Bearer ' + word + '"\nthe ' + word + ' works'

    assert redacted_twice(text).endswith('\nthe ' + word + ' works')

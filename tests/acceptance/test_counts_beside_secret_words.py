"""Acceptance tests of a count of small numbers beside a word that names a secret, through the public API."""

from pathlib import Path

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

SECRET_1 = '[redacted secret 1]'
SECRET_2 = '[redacted secret 2]'
NBSP = '\u00a0'
EN_DASH = '\u2013'
SUMMARY = 'Scanner tally on the password checks: 12 → 57 found, 9 left over.'


def stand_in(*flagged: str) -> Redactor:
    """Return the default rules after a stand-in model that flags each string given, vetoed by the allowlist.

    Returns:
        The redactor.
    """
    model = FakeStage('model', values=dict.fromkeys(flagged, Kind.SECRET))
    return Redactor([veto(widen(model), by=Allowlist()), *default_rules()])


def redacted_twice(text: str, *flagged: str) -> str:
    """Redact a text, check that a second pass changes nothing, and return the first output.

    Returns:
        The redacted text.
    """
    redactor = stand_in(*flagged)
    first = redactor.redact(text)
    assert redactor.redact(first) == first
    return first


@pytest.mark.parametrize(
    ('text', 'flagged', 'expected'),
    [
        (SUMMARY, ('57', '9'), SUMMARY.replace(' 9 ', f' {SECRET_1} ')),
        (
            'Logins that held a password: 37 of 90 before, 81 of 90 after.',
            ('37 of 90', '81 of 90'),
            'Logins that held a password: 37 of 90 before, 81 of 90 after.',
        ),
        ('Rotated tokens: 64/120 done (53%).', ('64/120', '53%'), 'Rotated tokens: 64/120 done (53%).'),
        ('Recall on keys: 37 из 90.', ('37 из 90',), 'Recall on keys: 37 из 90.'),
    ],
)
def test_a_count_in_a_summary_of_secret_findings_comes_back_as_written(
    text: str, flagged: tuple[str, ...], expected: str
) -> None:
    assert redacted_twice(text, *flagged) == expected


def test_a_count_under_a_name_that_names_a_secret_comes_back_as_written() -> None:
    assert redacted_twice('password: 37 of 90', '37 of 90') == 'password: 37 of 90'


def test_a_count_the_rules_read_as_a_secret_value_stays_replaced() -> None:
    assert redacted_twice('DB_PASSWORD: 52/714', '52/714') == 'DB_PASSWORD: [redacted password 1]'
    assert Redactor(default_rules()).redact('DB_PASSWORD: 52/714') == 'DB_PASSWORD: [redacted password 1]'


def test_a_token_count_the_rules_read_stays_replaced_while_the_percentage_comes_back() -> None:
    text = 'Rotate the token: 64/120 done (53%).'
    assert redacted_twice(text, '64/120', '53%') == 'Rotate the token: [redacted token 1] done (53%).'


@pytest.mark.parametrize(
    ('text', 'flagged', 'expected'),
    [
        ('PIN changed: 4821 → 7754', '4821 → 7754', f'PIN changed: {SECRET_1}'),
        (f'door code 831 851 {EN_DASH} 5 tries', f'851 {EN_DASH} 5', f'door code 831 {SECRET_1} tries'),
        (f'code 831{NBSP}851 {EN_DASH} 5', f'851 {EN_DASH} 5', f'code 831{NBSP}{SECRET_1}'),
        ('5 of 1,250 runs', '1,250', f'5 of {SECRET_1} runs'),
        ('5 of 12 500 runs', '5 of 12 500', f'{SECRET_1} runs'),
        ('door code 12/05 731', '12/05 731', f'door code {SECRET_1}'),
        ('ratio 1/2/3', '1/2/3', f'ratio {SECRET_1}'),
        ('door code 482 / 913 / 220', '482 / 913 / 220', f'door code {SECRET_1}'),
        ('port 587', '587', f'port {SECRET_1}'),
        ('found 47', '47', f'found {SECRET_1}'),
    ],
)
def test_larger_numbers_digit_groups_chains_and_lone_numbers_stay_replaced(text: str, flagged: str, expected: str) -> None:
    assert redacted_twice(text, flagged) == expected


def test_a_secret_written_as_a_count_comes_back_as_written() -> None:
    assert redacted_twice('PIN changed: 765 → 262', '765 → 262') == 'PIN changed: 765 → 262'


@pytest.mark.parametrize('count', ['26/89', '53%'])
def test_a_count_inside_a_passphrase_shows_between_two_placeholders(count: str) -> None:
    text = f'passphrase: blue {count} kettle'
    assert redacted_twice(text, f'blue {count} kettle') == f'passphrase: {SECRET_1}{count}{SECRET_2}'


def test_a_count_after_an_opening_bracket_inside_one_token_shows_behind_the_placeholder() -> None:
    assert redacted_twice('wifi: hunter(12/40)', 'hunter(12/40)') == f'wifi: {SECRET_1}12/40)'


@pytest.mark.model
def test_the_default_pipeline_leaves_a_count_in_a_summary_of_secret_findings_as_written(model_dir: Path) -> None:
    with Redactor.default(model_dir) as redactor:
        first = redactor.redact(SUMMARY)
        again = redactor.redact(first)

    assert first == SUMMARY
    assert again == first

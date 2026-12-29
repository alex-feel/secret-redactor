"""Acceptance tests of a dummy value made of one repeated character, through the public API."""

import random
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

ZEROS = '0' * 16
SEVENS = '7' * 16
NIL_UUID = '-'.join('0' * length for length in (8, 4, 4, 4, 12))
MAX_UUID = '-'.join('f' * length for length in (8, 4, 4, 4, 12))
UUID_OF_A = '-'.join('a' * length for length in (8, 4, 4, 4, 12))
TOKEN = 'gh' + 'p_' + '0' * 36
"""A declared token prefix followed by a run, written in parts."""
SEEDED = synth.random_string(random.Random(20261219), synth.ALNUM, 20)
CONFIGURATION_PAGE = '\n'.join(
    [
        'API_KEY=' + '0' * 32,
        f'password: {SEVENS}',
        '{"client_secret": "' + 'A' * 24 + '"}',
        f'SECRET=test_{ZEROS}',
        f'Paste the token {TOKEN} into the form.',
        'postgres://app:' + '1' * 16 + '@db.example.com/app',
        f'ID={NIL_UUID}',
    ]
)


def redacted_twice(redactor: Redactor, text: str) -> str:
    """Redact a text, check that a second pass changes nothing, and return the first output.

    Returns:
        The redacted text.
    """
    first = redactor.redact(text)
    assert redactor.redact(first) == first
    return first


def stand_in(*flagged: str) -> Redactor:
    """Return the default rules after a stand-in model that flags each string given, vetoed by the allowlist.

    Returns:
        The redactor.
    """
    model = FakeStage('model', values=dict.fromkeys(flagged, Kind.SECRET))
    return Redactor([veto(widen(model), by=Allowlist()), *default_rules()])


def test_the_rules_leave_a_configuration_page_of_dummy_values_as_written() -> None:
    assert redacted_twice(Redactor(default_rules()), CONFIGURATION_PAGE) == CONFIGURATION_PAGE


def test_the_rules_leave_a_run_under_a_setting_name_with_a_sentence_tail_as_written() -> None:
    text = f'API_KEY: {ZEROS}.'

    assert redacted_twice(Redactor(default_rules()), text) == text


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('API_KEY=' + '0' * 15 + '.', '0' * 15),
        ('password: ' + '7' * 15 + ',', '7' * 15),
        ('password: ' + '7' * 15, '7' * 15),
        ('SECRET=' + NIL_UUID[:-1] + 'f', NIL_UUID[:-1] + 'f'),
        (f'password: {SEEDED}', SEEDED),
    ],
)
def test_the_rules_still_replace_a_value_that_is_no_filler_as_they_read_it(text: str, value: str) -> None:
    output = redacted_twice(Redactor(default_rules()), text)

    assert value not in output
    assert '[redacted ' in output


@pytest.mark.parametrize(
    ('text', 'flagged'),
    [
        (f'api_key: {SEVENS}', SEVENS),
        (f'DB_PASSWORD={SEVENS}', SEVENS),
        ('{"client_secret": "' + 'A' * 24 + '"}', 'A' * 24),
        (f'my password is {SEVENS} for the staging box', SEVENS),
        (ZEROS, ZEROS),
        ('ID=' + '0' * 32, '0' * 32),
        (f'Paste the token {TOKEN} into the form.', TOKEN),
        (f'ID={MAX_UUID}', MAX_UUID),
        (f'SECRET={MAX_UUID.upper()}', MAX_UUID.upper()),
        (f'{{"client_secret": "{UUID_OF_A}"}}', UUID_OF_A),
    ],
)
def test_a_model_finding_on_filler_is_cut_and_the_text_comes_back(text: str, flagged: str) -> None:
    assert redacted_twice(stand_in(flagged), text) == text


@pytest.mark.parametrize(
    ('text', 'flagged'),
    [
        (f'password={SEVENS}', SEVENS),
        (f'https://admin:{SEVENS}@example.com/x', SEVENS),
        ('Authorization: Bearer ' + '0' * 32, '0' * 32),
        (f'API_KEY: {ZEROS}.', ZEROS),
        (f'password:{SEVENS}', SEVENS),
        ('Body: ID=' + '0' * 32, '0' * 32),
        ('API_KEY=' + '0' * 15, '0' * 15),
        ('key ' + 'AK' + 'IA' + 'X' * 16 + ' here', 'AK' + 'IA' + 'X' * 16),
        (f'Build: {SEEDED}', SEEDED),
        (f'password={MAX_UUID}', MAX_UUID),
        ('ID=' + NIL_UUID[:-1] + 'f', NIL_UUID[:-1] + 'f'),
        ('ID=' + MAX_UUID[:-1] + 'F', MAX_UUID[:-1] + 'F'),
    ],
)
def test_a_model_finding_stays_where_the_allowlist_leaves_the_value_unmarked(text: str, flagged: str) -> None:
    output = redacted_twice(stand_in(flagged), text)

    assert flagged not in output
    assert '[redacted ' in output


@pytest.mark.model
@pytest.mark.parametrize(
    'text',
    ['{"client_secret": "' + 'A' * 24 + '"}', 'API_KEY=' + 'x' * 16, f'{{"client_secret": "{UUID_OF_A}"}}'],
)
def test_the_default_pipeline_leaves_filler_as_written(text: str, model_dir: Path) -> None:
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)
        again = redactor.redact(redaction.text)

    assert redaction.findings == ()
    assert redaction.text == text
    assert again == text

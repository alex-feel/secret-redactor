"""Acceptance tests of a bucket name right after a bucket word, left as written when only a model step reports it."""

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import default_steps
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import DEFAULT_RESOURCE_WORDS
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

NAME = 'ab3cdef7-metrics-backups'
PASSPHRASE = 'correct-' + 'horse-' + 'battery-' + 'staple'
DIGIT_GROUPS = 'k7x29-' + 'mq84-' + 'zl15'
MIRRORS = [f'the key for the bucket {NAME}', f'ключ для бакета {NAME}']


def model_reporting(*values: str) -> FakeStage:
    return FakeStage('model', values=dict.fromkeys(values, Kind.SECRET))


def vetoed(*values: str) -> Redactor:
    return Redactor([veto(widen(model_reporting(*values)), by=Allowlist()), *default_rules()])


@pytest.mark.parametrize('text', MIRRORS, ids=['english', 'russian'])
def test_a_bucket_name_only_the_model_reports_comes_back_as_written_on_both_passes(text: str) -> None:
    with vetoed(NAME) as redactor:
        redaction = redactor.redact_with_findings(text)
        assert redaction.text == text
        assert redaction.findings == ()
        assert redactor.redact(redaction.text) == text


@pytest.mark.parametrize(
    ('text', 'value', 'expected'),
    [
        (f'password for the database {NAME}', NAME, 'password for the database [redacted secret 1]'),
        (f'bucket: {NAME}', NAME, 'bucket: [redacted secret 1]'),
        (f'bucket "{NAME}"', NAME, 'bucket "[redacted secret 1]"'),
        (f'password for the bucket {DIGIT_GROUPS}', DIGIT_GROUPS, 'password for the bucket [redacted secret 1]'),
        (f'"text": "the key for the bucket {NAME}"', NAME, '"text": "the key for the bucket [redacted secret 1]"'),
    ],
    ids=['other word', 'after a colon', 'in quotes', 'digit groups', 'quoted assigned value'],
)
def test_a_model_finding_outside_the_bucket_name_reading_stands(text: str, value: str, expected: str) -> None:
    with vetoed(value) as redactor:
        assert redactor.redact(text) == expected


def test_a_bucket_name_in_a_url_keeps_the_url_reading() -> None:
    text = 'bucket s3://nw-metrics-backups/dumps'

    with vetoed('s3://nw-metrics-backups/dumps') as redactor:
        assert redactor.redact(text) == text


def test_a_passphrase_written_as_a_bucket_name_after_a_bucket_word_comes_back_as_written() -> None:
    text = f'password for the bucket {PASSPHRASE}'

    with vetoed(PASSPHRASE) as redactor:
        assert redactor.redact(text) == text


def test_a_copy_the_model_reports_elsewhere_replaces_the_name_at_both_places() -> None:
    with vetoed(NAME) as redactor:
        assert redactor.redact(f'the key for the bucket {NAME}; repeat: {NAME}') == (
            'the key for the bucket [redacted secret 1]; repeat: [redacted secret 1]'
        )


def test_a_copy_inside_a_url_leaves_the_text_as_written() -> None:
    text = f'the key for the bucket {NAME} (see s3://{NAME}/dumps)'

    with vetoed(NAME) as redactor:
        assert redactor.redact(text) == text


def test_the_resource_words_given_to_the_default_steps_reach_the_allowlist() -> None:
    model = model_reporting(NAME)
    container = f'the key for the container {NAME}'

    assert Redactor(default_steps(model)).redact(MIRRORS[0]) == MIRRORS[0]
    assert Redactor(default_steps(model, resource_words=[])).redact(MIRRORS[0]) == (
        'the key for the bucket [redacted secret 1]'
    )
    assert Redactor(default_steps(model)).redact(container) == 'the key for the container [redacted secret 1]'
    assert Redactor(default_steps(model, resource_words=DEFAULT_RESOURCE_WORDS | {'container'})).redact(container) == (
        container
    )

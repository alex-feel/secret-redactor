"""Tests of how the stages that read a value after a naming word or under a secret name read a path in brackets."""

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor.stages import Allowlist
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from tests.helpers import FakeStage
from tests.stages import russian

VALUE = 'Xk3vQ9' + 'pL2mZr8w'
"""A made-up value of letters and digits that is no path, built from parts."""
SLASHED = '/aB3dE5' + 'fG7hJ9kL1mN'
"""A made-up value made only of path characters after `/`, built from parts."""


def found(stage: Keywords | KeyValues, text: str) -> list[str]:
    return [text[span.start : span.end] for span in stage.detect(text)]


@pytest.mark.parametrize(
    'text',
    [
        'Enter file in which to save the key (/home/user/.ssh/id_ed25519):',
        'Enter file in which to save the key (/home/user/.ssh/id_ed25519): my_key',
        'Enter file in which the key is (/home/user/.ssh/id_rsa):',
        'Enter file in which to save the key (C:\\Users\\me/.ssh/id_ed25519):',
        'save the key [~/.ssh/id_rsa].',
        'the token (C:\\Users\\me\\token.txt) is read',
        'the key (C:\\src\\app\\auth.js:57) failed',
        'the key [C:\\src\\app\\auth.js:57:12] failed',
        f'the key (/home/{russian.IVAN.lower()}/.ssh/id_rsa) is read',
        'token: (/etc/app/token.txt).',
        'token: [/etc/app/token.txt]',
        'token = (/etc/app/token.txt)',
        'token: "(/etc/app/token.txt)"',
        'token: `(/etc/app/token.txt)`',
        'copy the key (keys/dev.pem) here',
        'token: (keys/dev.pem).',
        'save the key [keys/sa.json].',
    ],
)
def test_keywords_reports_no_path_in_brackets_after_a_naming_word_or_a_separator(text: str) -> None:
    assert found(Keywords(), text) == []


@pytest.mark.parametrize('text', ['password (/tmp): ' + VALUE, 'token: (/tmp) "' + VALUE + '"'])
def test_keywords_reads_on_past_a_bracketed_path_shorter_than_min_length(text: str) -> None:
    assert found(Keywords(), text) == [VALUE]


def test_keywords_reads_nothing_after_a_bracketed_path_that_holds_the_value_slot() -> None:
    """The bracketed path is the token that would have been the value, so it holds the value slot with nothing to read."""
    assert found(Keywords(), 'password (/tmp/x): ' + VALUE) == []
    assert found(Keywords(), 'password (conf/app.ini): ' + VALUE) == []


def test_keywords_reports_a_bracketed_relative_path_not_read_as_words_as_the_value() -> None:
    assert found(Keywords(), 'password (dir/.env): ' + VALUE) == ['(dir/.env)']


def test_keywords_reports_a_bracketed_path_with_text_glued_after_the_closer_whole() -> None:
    text = 'save the key (/home/user/.ssh/id_ed25519):my_key'

    assert found(Keywords(), text) == ['(/home/user/.ssh/id_ed25519):my_key']


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('the token is "(/etc/app/token.txt)"', '(/etc/app/token.txt)'),
        ('the key `(/home/user/.ssh/id_ed25519)` is read', '(/home/user/.ssh/id_ed25519)'),
    ],
)
def test_keywords_reports_a_quoted_bracketed_path_after_the_naming_word(text: str, value: str) -> None:
    """Only a quoted value after a separator is read without its brackets; one after the naming word keeps its reading."""
    assert found(Keywords(), text) == [value]


@pytest.mark.parametrize(
    'text',
    [
        'token=(/etc/app/token.txt)',
        'API_TOKEN=(/etc/app/token.txt)',
        'token: (/tmp) "' + VALUE + '"',
        '"token": "(/etc/app/token.txt)"',
        'TOKEN="(/etc/app/token.txt)"',
        'TOKEN=`(/etc/app/token.txt)`',
        'TOKEN_FILE=(keys/dev.pem)',
        'API_TOKEN=[keys/sa.json]',
        'token: "(config\\token.txt)"',
    ],
)
def test_key_values_reports_no_path_in_brackets_under_a_secret_name(text: str) -> None:
    assert found(KeyValues(), text) == []


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('token: (dir/.env)', '(dir/.env)'),
        ('password: (' + VALUE + ').', '(' + VALUE + ').'),
        ('token: ((keys/dev.pem))', '((keys/dev.pem))'),
        ('token: ((/etc/app/token.txt))', '((/etc/app/token.txt))'),
    ],
)
def test_key_values_reports_another_value_in_brackets_under_a_secret_name(text: str, value: str) -> None:
    assert found(KeyValues(), text) == [value]


@pytest.mark.parametrize(
    ('text', 'inner', 'vetoed'),
    [
        (
            'the key (/home/user/.ssh/id_ed25519) is read',
            '(/home/user/.ssh/id_ed25519)',
            'the key [redacted token 1] is read',
        ),
        ('token: (' + SLASHED + ')', '(' + SLASHED + ')', 'token: [redacted token 1]'),
    ],
)
def test_the_allowlist_marks_nothing_in_a_bracketed_path_and_a_model_finding_stays_whole(
    text: str, inner: str, vetoed: str
) -> None:
    model = FakeStage('model', values={inner: Kind.TOKEN})

    assert Allowlist().detect(text) == []
    assert Redactor([veto(model, by=Allowlist())]).redact(text) == vetoed

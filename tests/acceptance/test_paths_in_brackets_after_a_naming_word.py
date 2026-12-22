"""Acceptance tests of how the default rules read a path in brackets after a naming word, driven through the public API."""

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import default_rules

VALUE = 'Xk3vQ9' + 'pL2mZr8w'
"""A made-up value of letters and digits that is no path, built from parts."""
SLASHED = '/aB3dE5' + 'fG7hJ9kL1mN'
"""A made-up value made only of path characters after `/`, built from parts."""


def redacted(text: str) -> tuple[str, list[tuple[str, str, tuple[str, ...]]]]:
    """Return the redacted text and each finding's value, kind and stages, once a second call is seen to change nothing."""
    redactor = Redactor(default_rules())
    redaction = redactor.redact_with_findings(text)
    assert redactor.redact(redaction.text) == redaction.text
    return redaction.text, [(text[f.start : f.end], f.kind, f.stages) for f in redaction.findings]


@pytest.mark.parametrize(
    'text',
    [
        'add your SSH key (~/.ssh/id_ed25519.pub) to the server',
        'the token (~/.config/gh/hosts.yml) expired',
        'password (C:\\secrets\\db.txt).',
        'password to (C:\\secrets\\db.txt) here',
        'token: (/etc/app/token.txt).',
        'the password file: (C:\\secrets\\db.txt) here',
        'Enter file in which to save the key (/home/user/.ssh/id_ed25519):',
        'Enter file in which to save the key (/home/user/.ssh/id_ed25519): my_key',
        'Enter file in which the key is (/home/user/.ssh/id_rsa):',
        'Enter file in which to save the key (C:\\Users\\me/.ssh/id_ed25519):',
        'save the key [~/.ssh/id_rsa].',
        'the key [C:\\src\\app\\auth.js:57:12] failed',
        'token: [/etc/app/token.txt]',
        'token = (/etc/app/token.txt)',
        'TOKEN_FILE_PATH=(/etc/app/token.txt)',
        'API_TOKEN=(/etc/app/token.txt)',
        'token: "(/etc/app/token.txt)"',
        '"token": "(/etc/app/token.txt)"',
    ],
)
def test_a_path_in_brackets_right_after_a_naming_word_or_a_separator_stays_as_written(text: str) -> None:
    """A path in brackets is read without its brackets, so the prompt of a key generator stays as written."""
    assert redacted(text) == (text, [])


def test_a_bracketed_path_holds_the_value_slot() -> None:
    assert redacted('password (/tmp/x): ' + VALUE) == ('password (/tmp/x): ' + VALUE, [])
    assert redacted('password (/tmp): ' + VALUE)[0] == 'password (/tmp): [redacted password 1]'
    assert redacted('token: (/tmp) "' + VALUE + '"')[0] == 'token: (/tmp) "[redacted token 1]"'


@pytest.mark.parametrize(
    ('text', 'value', 'stages'),
    [
        ('password: (letmein).', '(letmein).', ('key-values', 'keywords')),
        ('the password (' + VALUE + ') works', '(' + VALUE + ')', ('keywords',)),
        ('token: (keys/dev.pem)', '(keys/dev.pem)', ('key-values', 'keywords')),
        ('token: (/u/x9K2mQ+7pL4)', '(/u/x9K2mQ+7pL4)', ('key-values', 'keywords')),
        ('token: ((/etc/app/token.txt))', '((/etc/app/token.txt))', ('key-values', 'keywords')),
        ('token: (/etc/app/token.txt)x', '(/etc/app/token.txt)x', ('key-values', 'keywords')),
        ('save the key (/home/user/.ssh/id_ed25519):my_key', '(/home/user/.ssh/id_ed25519):my_key', ('keywords',)),
        ('the token is "(/etc/app/token.txt)"', '(/etc/app/token.txt)', ('keywords',)),
    ],
)
def test_other_bracketed_values_after_a_naming_word_are_replaced(text: str, value: str, stages: tuple[str, ...]) -> None:
    replaced, findings = redacted(text)

    assert [(found, found_stages) for found, _, found_stages in findings] == [(value, stages)]
    assert replaced == text.replace(value, f'[redacted {findings[0][1]} 1]')


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('password=(/etc/app/token.txt)', 'password=[redacted password 1]'),
        ('PWD=(/home/runner/work/app)', 'PWD=[redacted password 1]'),
        ('mysql --password=(/etc/app/token.txt) db', 'mysql --password=[redacted password 1] db'),
    ],
)
def test_a_path_in_brackets_in_a_credential_position_stays_replaced(text: str, expected: str) -> None:
    """A value in a credential position is replaced whatever it looks like, a path in brackets included."""
    assert redacted(text)[0] == expected


@pytest.mark.parametrize('text', ['token: (' + SLASHED + ')', 'the key (/srv/app/' + 'aB3dE5fG7hJ9kL1mN)'])
def test_a_path_shaped_secret_in_brackets_is_left_to_the_model(text: str) -> None:
    """The rules page states this cost."""
    assert redacted(text) == (text, [])


@pytest.mark.parametrize(
    'text',
    [
        'add your SSH key ~/.ssh/id_ed25519.pub to the server',
        'token: /etc/app/token.txt here',
        'password C:\\Users\\me\\db.txt, see',
        'the token file (~/.config/gh/hosts.yml) expired',
        'the password file (C:\\Users\\me\\db.txt), see',
    ],
)
def test_the_same_path_without_brackets_or_after_another_word_stays_as_written(text: str) -> None:
    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert redaction.findings == ()
    assert redaction.text == text


def test_a_drive_path_with_a_line_reference_right_after_a_naming_word_is_replaced() -> None:
    text = 'token C:\\src\\app\\auth.js:57'

    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert [(text[f.start : f.end], f.kind) for f in redaction.findings] == [('C:\\src\\app\\auth.js:57', Kind.TOKEN)]


def test_a_value_after_a_separator_keeps_the_sentence_mark_glued_to_a_path() -> None:
    text = 'password: C:\\Users\\me\\db.txt, see'

    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert [text[f.start : f.end] for f in redaction.findings] == ['C:\\Users\\me\\db.txt,']

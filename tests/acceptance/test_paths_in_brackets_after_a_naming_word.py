"""Acceptance tests of how the default rules read a path in brackets after a naming word, driven through the public API."""

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import default_rules


@pytest.mark.parametrize(
    ('text', 'value', 'kind'),
    [
        ('add your SSH key (~/.ssh/id_ed25519.pub) to the server', '(~/.ssh/id_ed25519.pub)', Kind.SECRET),
        ('the token (~/.config/gh/hosts.yml) expired', '(~/.config/gh/hosts.yml)', Kind.TOKEN),
        ('password (C:\\secrets\\db.txt).', '(C:\\secrets\\db.txt)', Kind.PASSWORD),
        ('password to (C:\\secrets\\db.txt) here', '(C:\\secrets\\db.txt)', Kind.PASSWORD),
        ('token: (/etc/app/token.txt).', '(/etc/app/token.txt).', Kind.TOKEN),
        ('the password file: (C:\\secrets\\db.txt) here', '(C:\\secrets\\db.txt)', Kind.PASSWORD),
    ],
)
def test_a_path_in_brackets_right_after_a_naming_word_or_a_separator_is_replaced(text: str, value: str, kind: Kind) -> None:
    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert [(text[f.start : f.end], f.kind) for f in redaction.findings] == [(value, kind)]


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

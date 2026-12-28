"""Acceptance tests of a one-token value that follows a quoted interface label after other words.

A naming word inside a quoted label names the label. A value of one token written after the label
and a word that is no connector word, as `then` in `Enter "Password login" then "..."` or the next
attribute's name in an HTML tag, comes back as written, while a value after nothing but marks,
blanks and connector words is replaced. Every value that looks like a secret is joined from parts at
run time, and every case asserts that a second call changes nothing.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules

SECRET = 'Xk9#mPq2' + 'vL7wQ'
SHORT = 'Qw8zLm3' + 'pVt'
VALUE = 'Vb6nMq1' + 'xZk'


def redact(text: str) -> str:
    """Return the redacted text, after asserting that a second call gives it back unchanged."""
    redactor = Redactor(default_rules())
    redacted = redactor.redact(text)
    assert redactor.redact(redacted) == redacted
    return redacted


@pytest.mark.parametrize(
    'text',
    [
        f'Enter "Password login" then "{SECRET}"',
        '<input placeholder="Enter your password" id="pwd-input-2">',
        '<button aria-label="Show password" class="eye-icon-v2">',
        f'{{"label": "Reset password", "value": "{SHORT}"}}',
    ],
)
def test_a_value_after_a_quoted_label_and_a_word_that_is_no_connector_comes_back_as_written(text: str) -> None:
    assert redact(text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'the `admin password` is `{SECRET}`', 'the `admin password` is `[redacted password 1]`'),
        (f'"db password" -> "{VALUE}"', '"db password" -> "[redacted password 1]"'),
        (f"'deploy token' set to '{VALUE}'", "'deploy token' set to '[redacted token 1]'"),
        (f'`пароль от базы` это `{VALUE}`', '`пароль от базы` это `[redacted password 1]`'),
        (f'DB_PASSWORD={VALUE}', 'DB_PASSWORD=[redacted password 1]'),
    ],
)
def test_a_value_after_marks_blanks_or_connector_words_is_replaced(text: str, expected: str) -> None:
    assert redact(text) == expected

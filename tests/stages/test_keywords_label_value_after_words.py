"""Tests of a one-token value that follows a quoted interface label holding a naming word after other words.

A naming word inside a quoted label, as `password` in `"Password login"`, names the label. A value
of one token after the label is still read when nothing but marks, digits, blanks and connector
words stand between the label's closing quote and the value, as in ``the `admin password` is `...` ``,
and dropped when a word that is no connector word stands there, as `then` in
`Enter "Password login" then "..."`. Every value that looks like a secret is joined from parts at
run time.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords

SECRET = 'Xk9#mPq2' + 'vL7wQ'
TOKEN = 'a8F3kQ9z' + 'L2mX7pW4'
SHORT = 'Qw8zLm3' + 'pVt'
VALUE = 'Vb6nMq1' + 'xZk'
PASSWORD_FOR_THE_DATABASE = '`пароль от базы`'
"""'password for the database', a quoted label in Russian."""
ACCESS_TOKEN = '`токен доступа`'
"""'access token', a quoted label in Russian."""

BUILTIN = NamingWords.builtin()


def found(text: str, stage: Keywords | None = None) -> list[tuple[str, str]]:
    return [(text[span.start : span.end], span.kind) for span in (stage or Keywords()).detect(text)]


def with_connectors(*connectors: str) -> Keywords:
    """Return a `Keywords` stage with the built-in naming words and a deployment's own connectors."""
    kinds: dict[str, list[str]] = {}
    for word, kind in BUILTIN.kinds.items():
        kinds.setdefault(kind, []).append(word)
    words = NamingWords(kinds=kinds, pairs=BUILTIN.pairs, connectors=list(connectors), labels=BUILTIN.labels)
    return Keywords(naming_words=words)


THEN_LINE = f'Enter "Password login" then "{SECRET}"'
CLASS_LINE = '<button aria-label="Show password" class="eye-icon-v2">'
JSON_LINE = f'{{"label": "Reset password", "value": "{SHORT}"}}'
NOW_LINE = f'"db password" now "{VALUE}"'


@pytest.mark.parametrize(
    'text',
    [
        THEN_LINE,
        f'the `token role` field holds `{TOKEN}`',
        '<input placeholder="Enter your password" id="pwd-input-2">',
        CLASS_LINE,
        JSON_LINE,
        f'the "deploy token" to use: {VALUE}',
        f'the `vault token` value `{SECRET}`',
        f'в {ACCESS_TOKEN} лежит `{VALUE}`',
        f"Click 'Reset password' then '{SHORT}'",
        f'"db password" "x" is "{VALUE}"',
        f'the "admin password" value: "{VALUE}"',
        f'the "root password" for mysql: {VALUE}',
        f'"Admin password" (prod): {VALUE}',
        f'"Reset password" then code={VALUE}',
        f'"Reset password" then `{VALUE}`',
        f"`the 'Reset password' button` then `{VALUE}`",
        f'"Reset password token" then "{VALUE}"',
        f'<input placeholder="Enter password" value="{VALUE}">',
    ],
)
def test_a_one_token_value_after_a_quoted_label_and_a_word_that_is_no_connector_is_not_reported(text: str) -> None:
    assert found(text) == []


def test_a_naming_word_outside_the_label_reads_the_value_under_its_own_kind() -> None:
    text = f'"Reset password" then token "{VALUE}"'

    assert found(text) == [(VALUE, 'token')]


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'"db password" set "{VALUE}"', VALUE),
        (f'the `admin password` is `{SECRET}`', SECRET),
        (f'the "service password" is "{SHORT}"', SHORT),
        (f'the "service password" IS "{SHORT}"', SHORT),
        (f"'deploy token' set to '{VALUE}'", VALUE),
        (f'"db password" -> "{VALUE}"', VALUE),
        (NOW_LINE, VALUE),
        (f'"db password" #2 "{VALUE}"', VALUE),
        (f'{PASSWORD_FOR_THE_DATABASE} это `{VALUE}`', VALUE),
        (f'- "root password": {SECRET}', SECRET),
        (f'"New password": "{SHORT}"', SHORT),
        (f'"Admin password": use "{SHORT}"', SHORT),
        (f'"db password" is2 "{VALUE}"', VALUE),
        (f'"db password" is_now "{VALUE}"', VALUE),
        (f'"db password" set-to "{VALUE}"', VALUE),
        (f'"db password" to set "{VALUE}"', VALUE),
        (f'"db password" set  to "{VALUE}"', VALUE),
        (f'"db password"\tis\t"{VALUE}"', VALUE),
        (f'"db password" Set To "{VALUE}"', VALUE),
        (f'"db password" — "{VALUE}"', VALUE),
        (f'{PASSWORD_FOR_THE_DATABASE} теперь `{VALUE}`', VALUE),
        (f'{PASSWORD_FOR_THE_DATABASE} ЭТО `{VALUE}`', VALUE),
        (f'"Reset password" - {VALUE}', VALUE),
        (f'the "admin password" is: "{VALUE}"', VALUE),
        (f'<input name="password" value="{VALUE}">', VALUE),
        ('<a aria-label="Change password" to="acct-pw-change-7">', 'acct-pw-change-7'),
        (f'Enter password then "{SECRET}"', SECRET),
        (f'"password" then "{SECRET}"', SECRET),
        (f'"Password login 2" then "{SECRET}"', SECRET),
    ],
)
def test_a_value_after_marks_blanks_and_connector_words_or_outside_a_label_is_still_reported(text: str, value: str) -> None:
    assert [text for text, _ in found(text)] == [value]


@pytest.mark.parametrize(
    'text',
    [
        '"Reset password" -> "Send reset link"',
        'the "admin password" is "correct horse battery staple"',
    ],
)
def test_a_value_that_holds_whitespace_after_a_quoted_label_is_not_reported(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(('text', 'value'), [(THEN_LINE, SECRET), (CLASS_LINE, 'eye-icon-v2'), (JSON_LINE, SHORT)])
def test_no_written_forms_read_the_value_after_any_word(text: str, value: str) -> None:
    assert [text for text, _ in found(text, Keywords(max_form_length=0))] == [value]


def test_the_connectors_of_the_stage_decide_which_words_keep_the_value_read() -> None:
    stage = with_connectors('is', 'then')

    assert [text for text, _ in found(f'"db password" then "{VALUE}"', stage)] == [VALUE]
    assert found(NOW_LINE, stage) == []


@pytest.mark.parametrize('connector', ["c'est", 'est', 'set-to', 'set to'])
def test_each_run_of_letters_of_a_connector_written_with_a_mark_keeps_the_value_read(connector: str) -> None:
    stage = with_connectors("c'est", 'set-to')

    assert [text for text, _ in found(f'"db password" {connector} "{VALUE}"', stage)] == [VALUE]


@pytest.mark.parametrize('connector', ['is', 'then'])
def test_a_word_that_is_no_connector_of_the_stage_drops_the_value(connector: str) -> None:
    stage = with_connectors("c'est", 'set-to')

    assert found(f'"db password" {connector} "{VALUE}"', stage) == []


def test_with_no_connectors_every_word_drops_the_value_and_marks_still_keep_it_read() -> None:
    stage = with_connectors()

    assert found(f'"db password" is "{VALUE}"', stage) == []
    assert [text for text, _ in found(f'"db password" -> "{VALUE}"', stage)] == [VALUE]


@pytest.mark.parametrize(
    'text',
    [THEN_LINE, CLASS_LINE, JSON_LINE, f'the `admin password` is `{SECRET}`', f'"Reset password" then token "{VALUE}"'],
)
def test_a_second_pass_changes_nothing(text: str) -> None:
    redactor = Redactor([Keywords()])
    redacted = redactor.redact(text)

    assert redactor.redact(redacted) == redacted

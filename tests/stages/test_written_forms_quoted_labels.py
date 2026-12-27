"""Tests of the quoted interface label a naming word stands in (`WrittenForms.quoted_label_closer`)."""

import re

import pytest

from secret_redactor.stages import NamingWords
from secret_redactor.stages import _written_forms
from secret_redactor.stages._written_forms import WrittenForms
from secret_redactor.stages._written_forms import builtin_written_forms

MEGABYTE = 1 << 20
NAMING = re.compile(r'(?<!\w)(?:password|token|kennwort)(?!\w)', re.IGNORECASE)
A191 = 'a' * 191


def closer(text: str, forms: WrittenForms | None = None, occurrence: int = 0) -> int:
    """Return the closer the forms give for one naming word of a text, the first by default."""
    match = list(NAMING.finditer(text))[occurrence]
    return (forms or builtin_written_forms()).quoted_label_closer(text, *match.span())


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('"Reset password" -> "Send reset link"', 15),
        ("'Reset password' -> 'Send the link'", 15),
        ('`Reset password` -> `Send reset link`', 15),
        ("`the 'Reset password' button` shows `Send reset link`", 20),
        ('press "Forgot password?" and then "Send me a link"', 23),
        ('"Forgot password..." -> "Send reset link"', 19),
        ('"Forgot password…" -> "Send reset link"', 17),
        ('"Don\'t share your password" -> "Send the link"', 26),
        ('"' + A191 + ' password" -> "Send reset link"', 201),
        ('"password ' + A191 + '" -> "Send reset link"', 201),
        ('the "admin password" is: "correct horse battery"', 19),
        ('кнопка "Сбросить пароль" -> "Отправить ссылку"', 23),
    ],
)
def test_a_word_inside_a_quoted_label_gives_the_closing_quote(text: str, expected: int) -> None:
    match = re.search(r'(?<!\w)(?:password|token|пароль)(?!\w)', text)
    assert match is not None

    assert builtin_written_forms().quoted_label_closer(text, *match.span()) == expected
    assert text[expected] in '"\'`'


@pytest.mark.parametrize(
    'text',
    [
        '"' + A191 + 'a password" -> "Send reset link"',
        '"password ' + A191 + 'a" -> "Send reset link"',
        '"New password": "Send reset link"',
        '"New password"  : "Send reset link"',
        '"api token"\t= "Send reset link"',
        '"api token" = "Send reset link"',
        '"password" -> "Send reset link"',
        '"please do not ever share your account password with anyone" -> "Send reset link"',
        '"Reset password 2" -> "Send reset link"',
        '"Forgot password?!" -> "Send reset link"',
        'password -> "Send reset link"',
        '"Reset\npassword" -> "Send reset link"',
        '“Reset password” -> “Send reset link”',
        "it's the root password don't share: x",
        "the bot's token wasn't rotated: x",
        "'Don't share your password' -> 'Send the link'",
        "'Reset password don't' -> 'Send the link'",
    ],
)
def test_a_word_in_no_quoted_label_gives_none(text: str) -> None:
    assert closer(text) == -1


def test_the_form_bound_of_zero_turns_the_reading_off() -> None:
    forms = WrittenForms.of(NamingWords.builtin(), max_form_length=0)

    assert closer('"Reset password" -> "Send reset link"', forms) == -1
    assert closer("Click 'Forgot password' then 'Send the link'", forms) == -1


def test_the_label_words_and_word_bounds_of_a_deployment_decide() -> None:
    german = WrittenForms.of(NamingWords(kinds={'secret': ['kennwort']}))
    text = '"Neues Kennwort" -> "Link senden"'

    assert closer(text, german) == 15
    assert closer(text) == -1
    assert closer('"Reset password" -> "Send reset link"', WrittenForms.of(NamingWords.builtin(), min_label_words=3)) == -1
    assert closer('"Enter new password" -> "Send reset link"', WrittenForms.of(NamingWords.builtin(), min_label_words=3)) == 19
    assert closer('"Enter new password" -> "Send reset link"', WrittenForms.of(NamingWords.builtin(), max_label_words=2)) == -1


def test_a_label_of_exactly_the_form_bound_counts_under_a_smaller_bound() -> None:
    forms = WrittenForms.of(NamingWords.builtin(), max_form_length=14)

    assert closer('"Reset password" -> "Send reset link"', forms) == 15
    assert closer('"Resets password" -> "Send reset link"', forms) == -1


def megabyte(head: str, unit: str) -> str:
    return head + unit * (MEGABYTE // len(unit))


@pytest.mark.parametrize(
    ('head', 'unit'),
    [
        ('"', 'Reset password and token now '),
        ('', 'password " \' ` '),
        ('', '`Reset password and token '),
    ],
)
def test_a_megabyte_without_labels_gives_none_at_every_naming_word(head: str, unit: str) -> None:
    text = megabyte(head, unit)
    forms = builtin_written_forms()

    closers = {forms.quoted_label_closer(text, *match.span()) for match in NAMING.finditer(text)}

    assert closers == {-1}


def test_a_megabyte_of_labels_gives_each_closing_quote() -> None:
    text = megabyte('', '"Reset password" -> "Send reset link" ')
    forms = builtin_written_forms()

    for match in NAMING.finditer(text):
        assert forms.quoted_label_closer(text, *match.span()) == text.index('"', match.end())


@pytest.mark.parametrize(
    ('unit', 'tests_per_word'),
    [
        ('password " \' ` ', 0),
        ('`Reset password and token ', 0),
        ('"Reset password" -> "Send reset link" ', 1),
    ],
)
def test_the_label_test_runs_only_where_a_label_can_stand(
    monkeypatch: pytest.MonkeyPatch, unit: str, tests_per_word: int
) -> None:
    calls = [0]
    real = _written_forms.is_interface_label

    def counting(
        text: str, start: int, end: int, *, words: frozenset[str], min_words: int, max_words: int, max_length: int
    ) -> bool:
        calls[0] += 1
        return real(text, start, end, words=words, min_words=min_words, max_words=max_words, max_length=max_length)

    monkeypatch.setattr(_written_forms, 'is_interface_label', counting)
    text = megabyte('', unit)
    forms = builtin_written_forms()
    words = 0
    for match in NAMING.finditer(text):
        words += 1
        forms.quoted_label_closer(text, *match.span())

    assert words > 0
    assert calls[0] == tests_per_word * words

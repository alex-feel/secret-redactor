"""Shapes of harmless values that a naming word reaches in written text.

After a word that names a secret, a text often says what the secret looks like or where it goes
rather than giving it: a key template made of placeholders, as `user:{id}:lock`, an interface
label that names the secret, as "Enter new password", and a cast to a generic type, as
`(List<String>)`. Each function tells whether a whole value has one such shape, and the shared
value-shape test (`_value_shapes.has_value_shape`) rejects a value that does, with the bounds of
`WrittenForms` the stage that calls it holds.
"""

import re
from dataclasses import dataclass
from functools import cache
from typing import Self

from secret_redactor.errors import ConfigurationError
from secret_redactor.stages._naming_words import NamingWords

__all__ = [
    'DEFAULT_MAX_FORM_LENGTH',
    'DEFAULT_MAX_LABEL_WORDS',
    'DEFAULT_MIN_LABEL_WORDS',
    'WrittenForms',
    'builtin_written_forms',
    'is_interface_label',
    'is_key_template',
    'is_type_cast',
]

DEFAULT_MIN_LABEL_WORDS = 2
"""The fewest words of an interface label, unless a caller sets another bound."""
DEFAULT_MAX_LABEL_WORDS = 8
"""The most words of an interface label, unless a caller sets another bound."""
DEFAULT_MAX_FORM_LENGTH = 200
"""The most characters of any of the three forms, unless a caller sets another bound."""

_PLACEHOLDER = re.compile(r'<[A-Za-z_][\w.-]*>|\{[A-Za-z_][\w.-]*\}', re.ASCII)
"""One placeholder of a key template: a name in angle brackets or in braces, as in `<tenant>` or `{scope}`."""
_LITERAL = re.compile(r'[a-z][a-z0-9]*', re.ASCII)
"""A literal part of a key template: a lowercase ASCII word, digits allowed after its first letter."""
_TEMPLATE_JOINS = frozenset(':|/.,#@=_-')
"""The single marks that join the parts of a key template."""

_LABEL_WORD = re.compile(r'[^\W\d_]+')
"""The letters of one word of a label, of any alphabet."""
_LABEL_ENDS = ('...', '?', '!', '.', '\u2026')
"""The marks an interface label may end with, tried in this order."""
_APOSTROPHES = "'\u2019"
"""The apostrophes a word of a label may hold inside it."""

_CAST = re.compile(r'\(([a-z.]*)([A-Z][A-Za-z]*)(<[\w?,.<\[\]][\w?,.<>\[\]]*>|\[\])\)', re.ASCII)
"""A cast to a generic or array type written without blanks: package, type name, then arguments or `[]`."""


def is_key_template(text: str, start: int, end: int, *, max_length: int) -> bool:
    """Tell whether a value is a key template: placeholders and lowercase words joined by single marks.

    The value is two or more parts, each joined to the next by exactly one of `:`, `|`, `/`, `.`,
    `,`, `#`, `@`, `=`, `_` and `-`. A part is a placeholder, a name in angle brackets or braces
    that opens with an ASCII letter or `_` and holds ASCII letters, digits, `_`, `.` and `-`, or a
    lowercase ASCII word with digits allowed after its first letter, and at least one part is a
    placeholder. So `<dimension>:<value>` and `user:{id}:lock` are templates, while a lone
    placeholder, a value with no placeholder, a capital or a leading digit in a word, two marks in
    a row, any other character and a mark at either end make none.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.
        max_length: The most characters a template holds; a longer value is none.

    Returns:
        Whether the whole value is such a template.
    """
    if end - start > max_length:
        return False
    placeholders = parts = 0
    at = start
    while True:
        found = _PLACEHOLDER.match(text, at, end)
        if found is not None:
            placeholders += 1
        else:
            found = _LITERAL.match(text, at, end)
        if found is None:
            return False
        parts += 1
        at = found.end()
        if at == end:
            return placeholders >= 1 and parts >= 2
        if text[at] not in _TEMPLATE_JOINS:
            return False
        at += 1


def is_interface_label(
    text: str, start: int, end: int, *, words: frozenset[str], min_words: int, max_words: int, max_length: int
) -> bool:
    """Tell whether a value is an interface label that names a secret, as "Enter new password".

    After one end mark is set aside, the first of `...`, `?`, `!`, `.` and an ellipsis the value
    ends with, the value splits at single blanks into `min_words` to `max_words` words. A word is
    letters of any alphabet, with an apostrophe allowed inside it but not at its start or end, and
    at least one word, as written and case-folded, is one of `words`. A digit, any other mark,
    a combining mark, two blanks in a row, a blank at either end and a second end mark make none.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.
        words: The case-folded one-word naming forms a label holds one of.
        min_words: The fewest words of a label.
        max_words: The most words of a label.
        max_length: The most characters a label holds; a longer value is none.

    Returns:
        Whether the whole value is such a label.
    """
    if end - start > max_length:
        return False
    value = text[start:end]
    for mark in _LABEL_ENDS:
        if value.endswith(mark):
            value = value[: -len(mark)]
            break
    parts = value.split(' ')
    if not min_words <= len(parts) <= max_words:
        return False
    for part in parts:
        bare = part.replace("'", '').replace('\u2019', '')
        if part[:1] in _APOSTROPHES or part[-1:] in _APOSTROPHES or _LABEL_WORD.fullmatch(bare) is None:
            return False
    return any(part.casefold() in words for part in parts)


def is_type_cast(text: str, start: int, end: int, *, max_length: int) -> bool:
    """Tell whether a value is a cast to a generic or array type, as `(List<?>)` or `(java.util.Map<K,V>)`.

    Inside the parentheses, with no blank, stand optional package parts of lowercase ASCII letters
    each ending in a single `.`, a type name of ASCII letters that opens with a capital, and type
    arguments in angle brackets, which open with no `>`, or `[]`. A plain `(Name)` is no such cast,
    because a value in parentheses can have that shape, and neither is a primitive array cast such
    as `(byte[])`, a dotted type name or a blank inside.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.
        max_length: The most characters a cast holds; a longer value is none.

    Returns:
        Whether the whole value is such a cast.
    """
    if end - start > max_length:
        return False
    found = _CAST.fullmatch(text, start, end)
    if found is None:
        return False
    package = found.group(1)
    return not package or (package.endswith('.') and '..' not in package and not package.startswith('.'))


@dataclass(frozen=True, slots=True)
class WrittenForms:
    """The bounds and label words with which a stage tells the three written forms.

    Attributes:
        label_words: The case-folded one-word naming forms of the stage; a label holds one of them.
        min_label_words: The fewest words of an interface label.
        max_label_words: The most words of an interface label.
        max_form_length: The most characters of any of the three forms; 0 turns all three off.
    """

    label_words: frozenset[str]
    min_label_words: int = DEFAULT_MIN_LABEL_WORDS
    max_label_words: int = DEFAULT_MAX_LABEL_WORDS
    max_form_length: int = DEFAULT_MAX_FORM_LENGTH

    def __post_init__(self) -> None:
        """Check the bounds.

        Raises:
            ConfigurationError: When `min_label_words` is below 1, `max_label_words` is below
                `min_label_words`, or `max_form_length` is below 0.
        """
        if self.min_label_words < 1:
            raise ConfigurationError('min_label_words must be at least 1')
        if self.max_label_words < self.min_label_words:
            raise ConfigurationError('max_label_words must be at least min_label_words')
        if self.max_form_length < 0:
            raise ConfigurationError('max_form_length must be at least 0')

    @classmethod
    def of(
        cls,
        naming_words: NamingWords,
        *,
        min_label_words: int = DEFAULT_MIN_LABEL_WORDS,
        max_label_words: int = DEFAULT_MAX_LABEL_WORDS,
        max_form_length: int = DEFAULT_MAX_FORM_LENGTH,
    ) -> Self:
        """Build the forms of a stage from its naming words and bounds.

        Args:
            naming_words: The stage's naming words; their forms without a blank are the label words.
            min_label_words: The fewest words of an interface label.
            max_label_words: The most words of an interface label.
            max_form_length: The most characters of any of the three forms.

        Returns:
            The forms, with each label word case-folded.
        """
        return cls(
            frozenset(form.casefold() for form in naming_words.kinds if ' ' not in form),
            min_label_words=min_label_words,
            max_label_words=max_label_words,
            max_form_length=max_form_length,
        )

    def is_form(self, text: str, start: int, end: int) -> bool:
        """Tell whether a value is a key template, an interface label or a generic cast.

        Args:
            text: The text holding the value.
            start: The offset of the value's first character.
            end: The offset just past the value.

        Returns:
            Whether the whole value has one of the three forms within these bounds.
        """
        length = self.max_form_length
        return (
            is_key_template(text, start, end, max_length=length)
            or is_interface_label(
                text,
                start,
                end,
                words=self.label_words,
                min_words=self.min_label_words,
                max_words=self.max_label_words,
                max_length=length,
            )
            or is_type_cast(text, start, end, max_length=length)
        )


@cache
def builtin_written_forms() -> WrittenForms:
    """Return the forms with the default bounds and the built-in naming words, for a caller that holds none.

    Returns:
        The same forms on every call.
    """
    return WrittenForms.of(NamingWords.builtin())

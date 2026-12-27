"""Shapes of harmless values that a naming word reaches in written text.

After a word that names a secret, a text often says what the secret looks like or where it goes
rather than giving it: a key template made of placeholders, as `user:{id}:lock`, an interface
label that names the secret, as "Enter new password", and a cast to a generic type, as
`(List<String>)`. A text also says where a secret is kept, so a store location, a path of
lowercase parts such as `secret/data/billing/ci-token`, is the fourth such shape. Each function
tells whether a whole value has one such shape, and the shared value-shape test
(`_value_shapes.has_value_shape`) rejects a value that does, with the bounds of `WrittenForms`
the stage that calls it holds. A text also says which setting a token or secret carries, or which
grant a client uses, so a claim pair such as `plc=shared` or `grant_type=client_credentials`
(`is_claim_pair`) is no secret either; the value-shape test tests it beside the four forms, with
no bound.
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
    'is_claim_pair',
    'is_interface_label',
    'is_key_template',
    'is_store_location',
    'is_type_cast',
]

DEFAULT_MIN_LABEL_WORDS = 2
"""The fewest words of an interface label, unless a caller sets another bound."""
DEFAULT_MAX_LABEL_WORDS = 8
"""The most words of an interface label, unless a caller sets another bound."""
DEFAULT_MAX_FORM_LENGTH = 200
"""The most characters of any of the written forms, unless a caller sets another bound."""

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
_LABEL_END_LASTS = frozenset(mark[-1] for mark in _LABEL_ENDS)
"""The last characters of the marks an interface label may end with."""
_APOSTROPHES = "'\u2019"
"""The apostrophes a word of a label may hold inside it."""

_CAST = re.compile(r'\(([a-z.]*)([A-Z][A-Za-z]*)(<[\w?,.<\[\]][\w?,.<>\[\]]*>|\[\])\)', re.ASCII)
"""A cast to a generic or array type written without blanks: package, type name, then arguments or `[]`."""

_LABEL_QUOTES = ('"', "'", '`')
"""The quotes an interface label stands between when a naming word inside it is read."""

_LOCATION_MARKS = frozenset('-_.')
"""The single marks that may join the letters of one part of a store location."""

_CLAIM_NAME = re.compile(r'[a-z][a-z0-9_]*=', re.ASCII)
"""The name of a claim pair and its `=`: a lowercase ASCII letter, then ASCII lowercase letters, digits and `_`."""
_CLAIM_RUN = re.compile(r'[^\W\d_]+')
"""One run of letters of the value of a claim pair, of any alphabet and in either case."""
_CLAIM_MARKS = frozenset('-_.')
"""The single marks that may stand between two runs of letters of the value of a claim pair."""
_SECRET_FRAGMENTS = ('pass', 'pwd', 'secret', 'token', 'key', 'auth', 'cred', 'login')
"""The fragments a name of a claim pair holds none of, because a name holding one names a secret."""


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


def _is_location_part(part: str) -> bool:
    """Tell whether a part of a store location is ASCII lowercase letters joined by single marks.

    Args:
        part: One part between `/`, or the field after `#`.

    Returns:
        Whether the part opens and ends with a letter, holds no two of `-`, `_` and `.` in a row,
        and every other character is an ASCII lowercase letter.
    """
    if not part or part[0] in _LOCATION_MARKS or part[-1] in _LOCATION_MARKS:
        return False
    previous_mark = False
    for character in part:
        mark = character in _LOCATION_MARKS
        if mark and previous_mark:
            return False
        previous_mark = mark
        if not mark and not (character.isascii() and character.isalpha() and character.islower()):
            return False
    return True


def is_store_location(text: str, start: int, end: int, *, max_length: int) -> bool:
    """Tell whether a value is a store location, as `secret/data/billing/ci-token` or `kubernetes.io/tls`.

    Split at its first `#` into a path and an optional field, the value is a path of two or more
    parts joined by single `/` and, when a `#` stands in it, a non-empty field after it. Each
    part, and the field, is ASCII lowercase letters `a` to `z` with single `-`, `_` or `.` between
    them, opening and ending with a letter. So the paths of a secret store, as
    `kv/billing/prod/keycloak#billing-ci`, secret types, MIME types such as `application/json` and
    `read/write` are store locations, while a digit or a capital anywhere, a letter outside ASCII,
    one part alone, a leading, trailing or doubled `/`, a part that opens or ends with a mark, two
    marks in a row, a `#` with no field or a second `#`, a blank and any other mark keep the value.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.
        max_length: The most characters a store location holds; a longer value is none.

    Returns:
        Whether the whole value is such a location.
    """
    if end - start > max_length:
        return False
    path, hashed, field = text[start:end].partition('#')
    parts = path.split('/')
    if len(parts) < 2 or (hashed and not _is_location_part(field)):
        return False
    return all(_is_location_part(part) for part in parts)


def is_claim_pair(text: str, start: int, end: int) -> bool:
    """Tell whether a value is a claim pair, as `plc=shared`, `grant_type=client_credentials` or `username=admin`.

    The whole value is a name, one `=` and a word. The name is an ASCII lowercase letter, then
    ASCII lowercase letters, digits and `_`, and holds none of `pass`, `pwd`, `secret`, `token`,
    `key`, `auth`, `cred` and `login` anywhere inside it, because a name holding one names a secret
    and keeps its value a value. The word is runs of letters of any alphabet and in either case,
    each joined to the next by exactly one of `-`, `_` and `.`, opening and ending with a letter.
    So a token claim, an OAuth grant type and the `username=admin` of
    `--from-literal=username=admin` are claim pairs, while a capital, a dash or a leading digit
    in the name, a digit or any other mark in the word, two marks in a row, a mark at either end of
    the word, a second `=` and an empty word keep the value. The function reads the range once,
    in linear time, and so needs no length bound.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the whole value is such a pair.
    """
    name = _CLAIM_NAME.match(text, start, end)
    if name is None or any(fragment in name.group() for fragment in _SECRET_FRAGMENTS):
        return False
    at = name.end()
    while True:
        run = _CLAIM_RUN.match(text, at, end)
        if run is None:
            return False
        at = run.end()
        if at == end:
            return True
        if text[at] not in _CLAIM_MARKS:
            return False
        at += 1


@dataclass(frozen=True, slots=True)
class WrittenForms:
    """The bounds and label words with which a stage tells the written forms.

    Attributes:
        label_words: The case-folded one-word naming forms of the stage; a label holds one of them.
        min_label_words: The fewest words of an interface label.
        max_label_words: The most words of an interface label.
        max_form_length: The most characters of any of the written forms, the store location
            among them; 0 turns them all off. It is also the most characters of a quoted interface
            label a naming word stands in (`quoted_label_closer`), and 0 turns that reading off too.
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
            max_form_length: The most characters of any of the written forms.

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
        """Tell whether a value is a key template, an interface label, a generic cast or a store location.

        Args:
            text: The text holding the value.
            start: The offset of the value's first character.
            end: The offset just past the value.

        Returns:
            Whether the whole value has one of the four forms within these bounds.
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
            or is_store_location(text, start, end, max_length=length)
        )

    def quoted_label_closer(self, text: str, start: int, end: int) -> int:
        """Find the closing quote of a quoted interface label that a naming word stands in.

        The nearest of each quote before the word and the same quote after it, on the word's line
        and within `max_form_length` characters of it, enclose a value; when that value is an
        interface label (`is_interface_label`, with these bounds and label words) and the first
        character after the closing quote and any blanks or tabs is neither `:` nor `=`, the word
        names the label, as `password` in `"Reset password" -> "Send reset link"`. An apostrophe
        counts as a quote only at the edge of a word: no letter or digit stands right before the
        opening one or right after the closing one, so the apostrophes of `it's` and `don't` never
        enclose a label. A label followed by `:` or `=` names an assignment, as
        `"New password": "..."`, and its naming word still reads the value. At a
        `max_form_length` of 0 no word is inside such a label. The label test runs only on a value
        that opens with a letter and ends with a letter or the last character of an end mark, which
        every label has, so a pair of quotes that can hold no label costs no test.

        Args:
            text: The text holding the word.
            start: The offset of the word's first character.
            end: The offset just past the word.

        Returns:
            The offset of the closing quote, or -1 when the word stands in no such label.
        """
        reach = self.max_form_length
        low = max(0, start - reach)
        high = min(len(text), end + reach)
        line_start = max(low, text.rfind('\n', low, start) + 1)
        line_end = text.find('\n', end, high)
        if line_end < 0:
            line_end = high
        for quote in _LABEL_QUOTES:
            opener = text.rfind(quote, line_start, start)
            closer = text.find(quote, end, line_end)
            if opener < 0 or closer < 0:
                continue
            if quote in _APOSTROPHES and (
                (opener > 0 and text[opener - 1].isalnum()) or (closer + 1 < len(text) and text[closer + 1].isalnum())
            ):
                continue
            if _LABEL_WORD.match(text, opener + 1, closer) is None or (
                text[closer - 1] not in _LABEL_END_LASTS and _LABEL_WORD.match(text, closer - 1, closer) is None
            ):
                continue
            if not is_interface_label(
                text,
                opener + 1,
                closer,
                words=self.label_words,
                min_words=self.min_label_words,
                max_words=self.max_label_words,
                max_length=reach,
            ):
                continue
            after = closer + 1
            while after < line_end and text[after] in ' \t':
                after += 1
            if after >= line_end or text[after] not in ':=':
                return closer
        return -1


@cache
def builtin_written_forms() -> WrittenForms:
    """Return the forms with the default bounds and the built-in naming words, for a caller that holds none.

    Returns:
        The same forms on every call.
    """
    return WrittenForms.of(NamingWords.builtin())

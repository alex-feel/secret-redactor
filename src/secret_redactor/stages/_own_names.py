"""A value written right after a name that equals it, such as `password=password`.

Code passes a variable under its own name (`connect(password=password)`), and setup guides write a
default credential so; either way the word also stands in the text around it as the name it is, so
the copy step takes no copies of such a value.
"""

import re

from secret_redactor.stages._naming_words import NamingWords

__all__ = ['under_own_name', 'value_core']

_NAME_BEFORE = re.compile(
    r'(?:(?<=\.)|(?<![\w.-]))(?P<dashes>-{1,2})?["\']?(?P<name>[^\W\d][\w-]*)'
    r'(?:["\']?[ \t]*(?::=|=>|=|:)[ \t]*["\']?|(?(dashes)[ \t]+|(?!)))\Z'
)
"""A name right before a value: an identifier, or the last part of a dotted one, optionally quoted, then
`=`, `:`, `:=` or `=>` with blanks and an opening quote around it, or an option of one or two dashes
and blanks."""

_NAME_WINDOW = 80
"""How many characters before a value the name search reads."""

_EDGE = re.compile(r'^[\W_]+|[\W_]+$')


def _folded(word: str) -> str:
    return word.replace('_', '').replace('-', '').casefold()


def _secret_words() -> frozenset[str]:
    words = NamingWords.builtin()
    return frozenset(_folded(word) for word in (*words.kinds, *words.identifiers) if ' ' not in word)


_SECRET_WORDS = _secret_words()
"""The one-word naming words and identifier words of the built-in lists, folded."""


def value_core(value: str) -> str:
    """Return a value without the characters other than letters and digits at its two ends, folded.

    Returns:
        The core, without case, `_` and `-`.
    """
    return _folded(_EDGE.sub('', value))


def under_own_name(text: str, start: int, end: int) -> bool:
    """Tell whether a value stands right after a name that equals it and names a secret.

    The name and the value are compared without case, without the name's `_` and `-`, and without
    the characters other than letters and digits at the value's ends, as in `password=password`,
    `PASSWORD: password`, `api_key=apikey`, `self.token = token` and `--password password`; the
    name must hold a built-in naming or identifier word, so a URL user name before a password equal
    to it (`root:root@`) is no such name.

    Returns:
        Whether the name right before `text[start:end]` equals the value.
    """
    match = _NAME_BEFORE.search(text, max(0, start - _NAME_WINDOW), start)
    if match is None:
        return False
    core = value_core(text[start:end])
    return bool(core) and _folded(match['name']) == core and any(word in core for word in _SECRET_WORDS)

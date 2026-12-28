"""What the shared value-shape test reads as a name rather than a value.

A name is made only of letters of any alphabet joined by single `-`, `_` or `.`, or by the curly
apostrophe, so a contraction such as shouldn't written with it is a word, also with the code
marks a statement glues after it when it holds `-`, `_` or `.`, or with the underscores code puts
around a private or special member (`is_name`). The shared value-shape test rejects a name, because a name written after a
secret name refers to the secret rather than holding it.
"""

import re

from secret_redactor.stages._typography import APOSTROPHES

__all__ = ['is_name', 'is_word']

_LETTER_WORDS = re.compile(r'[^\W\d_](?:[^\W\d_]|[-_.' + re.escape(''.join(sorted(APOSTROPHES))) + r'](?=[^\W\d_]))*')
"""Letters joined by single `-`, `_`, `.` or an apostrophe mark such as the curly apostrophe.

Unicode letters, so a word in any alphabet is a word.
"""

_CODE_TAIL = frozenset(',;)]}')
"""The marks code glues after a name it passes or assigns: a comma, a semicolon and the closers `)`, `]` and `}`."""


def is_word(text: str, start: int, end: int) -> bool:
    """Tell whether a value is made only of letters joined by `-`, `_`, `.` or an apostrophe mark, as a name is.

    The letters may be of any alphabet, so `app`, `svc-orders` and `админ` are words, and so is a
    contraction such as shouldn't written with the curly apostrophe, while a value
    holding a digit, two marks in a row or a mark at either end is none.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the whole value is such a word.
    """
    return _LETTER_WORDS.fullmatch(text, start, end) is not None


def is_name(text: str, start: int, end: int) -> bool:
    """Tell whether a value is a name: a word, a word before code marks, or an underscored member name.

    A value is a name when it is a word (`is_word`). Without the run of `,`, `;`, `)`, `]` and `}`
    that ends it, of any length, it is a name too when what is left is a word that holds `.`, `_`
    or `-`, so `settings.SECRET_KEY,`, `process.env.TOKEN;` and `os.environ.TOKEN)` are names,
    while a plain word before such a mark, as `sunflowers,`, is none. A value that holds `_` is a
    name, with or without such a run after it, when each of its parts between dots becomes a word
    once its runs of `_` are cut to one and a leading and a trailing `_` are set aside, as
    `self._token`, `__API_KEY__` and `self._password;`. A digit anywhere, a mark inside the value,
    an opening bracket, a period or any other mark at its end, and a part left empty, as in
    `self._` or `a.._b`, keep the value from being a name.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the value is such a name.
    """
    if is_word(text, start, end):
        return True
    core = _code_tail_start(text, start, end)
    if core < end and is_word(text, start, core) and any(mark in text[start:core] for mark in '._-'):
        return True
    return _is_underscored_name(text, start, core)


def _code_tail_start(text: str, start: int, end: int) -> int:
    """Return where the run of code marks that ends a value starts.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        The end of the value without its trailing run of `,`, `;`, `)`, `]` and `}`, or `end` when
        it ends in none of those marks.
    """
    while end > start and text[end - 1] in _CODE_TAIL:
        end -= 1
    return end


def _is_underscored_name(text: str, start: int, end: int) -> bool:
    """Tell whether a value is a name whose parts between dots open or end with `_` or join letters with `__`.

    Code names private and special members so, as in `self._token`, `__API_KEY__` and
    `self.__api_key`, which `is_word` rejects because a mark there does not stand between two
    letters. Each part between dots is read with its runs of `_` cut to one and its leading and
    trailing `_` set aside, and the value counts when what is left is a word.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the value holds `_` and is such a name.
    """
    value = text[start:end]
    if '_' not in value:
        return False
    parts = ('_'.join(piece for piece in part.split('_') if piece) for part in value.split('.'))
    return _LETTER_WORDS.fullmatch('.'.join(parts)) is not None

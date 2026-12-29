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

_PASSWORD_FLAG_BEFORE = re.compile(r'(?<![^\s`"\'])-p(?:\\?["\'])?\Z')
"""A `-p` password flag that opens a token, with an opening quote or an escaped one, right before a value glued to it."""

_QUOTES = '"\''
_OPENERS = '`"\''
_BLANKS = ' \t'
_WHITESPACE = ' \t\r\n'
_SIGNS = ':=>'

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


def _back(text: str, at: int, chars: str, most: int | None = None) -> int:
    """Step back from an offset over characters of a set, over at most `most` of them when given.

    Returns:
        The offset of the first of those characters.
    """
    floor = 0 if most is None else max(0, at - most)
    while at > floor and text[at - 1] in chars:
        at -= 1
    return at


def _name_floor(text: str, start: int, most: int) -> int:
    """Find where the search for a name right before a value begins.

    Steps back from the value over an opening quote, blanks, a sign, blanks and a quote, and then
    over the letters, digits, `_` and `-` of a name, until the name holds more letters and digits
    than `most`, the length of the value's core: a name that holds more cannot equal the value, so
    a long run of name characters is read only as far as the value is long.

    Returns:
        An offset at or before the start of every name that can equal the value.
    """
    at = _back(text, start, _QUOTES, 1)
    at = _back(text, _back(text, _back(text, at, _BLANKS), _SIGNS, 2), _BLANKS)
    at = _back(text, at, _QUOTES, 1)
    held = 0
    while at and held <= most:
        char = text[at - 1]
        if char.isalnum():
            held += 1
        elif char not in '_-':
            break
        at -= 1
    return at


def _after_password_option(text: str, start: int, options: frozenset[str]) -> bool:
    """Tell whether one of a table's password options and blanks stand right before a value.

    The option opens a token, and an opening quote or an escaped one may stand between the blanks
    and the value, as in `-P "PASS"`.

    Returns:
        Whether an option of `options`, at the text start or after whitespace, a backtick or a quote,
        ends right before the blanks.
    """
    at = start
    if at >= 2 and text[at - 2] == '\\' and text[at - 1] in _QUOTES:
        at -= 2
    elif at and text[at - 1] in _QUOTES:
        at -= 1
    blank = _back(text, at, _BLANKS)
    if blank == at:
        return False
    for option in options:
        first = blank - len(option)
        if (
            first >= 0
            and text.startswith(option, first)
            and (first == 0 or text[first - 1] in _OPENERS or text[first - 1].isspace())
        ):
            return True
    return False


def _after_password_option_item(text: str, start: int, options: frozenset[str]) -> bool:
    """Tell whether a value is the quoted item after a quoted item that is one of a table's password options.

    As `list_option_passwords` reads a list, a comma with blanks or line breaks around it stands
    between the two items, as in `"-a", "PASS"`.

    Returns:
        Whether an opening quote stands right before the value and an item of `options`, in the same
        quotes on both sides, and a comma before that quote.
    """
    if not start or text[start - 1] not in _QUOTES:
        return False
    at = _back(text, start - 1, _WHITESPACE)
    if not at or text[at - 1] != ',':
        return False
    close = _back(text, at - 1, _WHITESPACE)
    if not close or text[close - 1] not in _QUOTES:
        return False
    quote = text[close - 1]
    for option in options:
        first = close - 1 - len(option)
        if first >= 1 and text[first - 1] == quote and text.startswith(option, first):
            return True
    return False


def under_own_name(text: str, start: int, end: int, *, password_options: frozenset[str] = frozenset()) -> bool:
    """Tell whether a value stands right after a name that equals it and names a secret.

    The name and the value are compared without case, without the name's `_` and `-`, and without
    the characters other than letters and digits at the value's ends, as in `password=password`,
    `PASSWORD: password`, `api_key=apikey`, `self.token = token` and `--password password`; the
    name must hold a built-in naming or identifier word, so a URL user name before a password equal
    to it (`root:root@`) is no such name. A name of any length is read. A value glued to a `-p` flag
    that opens a token, as in `mysql -u root -ppassword`, stands under the flag's name when it is the
    word `password`, the flag's long name, and so does the word `password` after one of the password
    options of a client table and blanks, as in `sqlcmd -U sa -P password`, or written as the quoted
    item after that option in a list, as in `["sqlcmd", "-P", "password"]`.

    Args:
        text: The text.
        start: The offset of the value's first character.
        end: The offset just past the value.
        password_options: The options of the password-option clients (`password_options`).

    Returns:
        Whether the name right before `text[start:end]` equals the value.
    """
    core = value_core(text[start:end])
    if not core:
        return False
    if _PASSWORD_FLAG_BEFORE.search(text, max(0, start - 4), start) is not None:
        return core == 'password'
    if core == 'password' and (
        _after_password_option(text, start, password_options) or _after_password_option_item(text, start, password_options)
    ):
        return True
    match = _NAME_BEFORE.search(text, _name_floor(text, start, len(core)), start)
    return match is not None and _folded(match['name']) == core and any(word in core for word in _SECRET_WORDS)

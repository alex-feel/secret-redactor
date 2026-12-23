"""The next named field of a list after a short own value of a naming word, and the hexadecimal value still read there.

People write a list of fields after a naming word that carries a short symbol of its own, as a test
step does in `login=L2, password=P2, appName=...`: the field after the symbol is the next field of
the list, not the word's value. The search after a naming word (`NamingValues`) tells such a
symbol (`is_symbol`) and the start of the next field right after it (`opens_next_field`), and then
reads only a later value written in hexadecimal digits alone that holds a digit (`is_hex`), as a
generated key, digest or signature is written.
"""

import re

__all__ = ['is_hex', 'is_symbol', 'opens_next_field']

_NEXT_FIELD = re.compile(r'(?:[,;&][ \t]*|[ \t]+)-{0,2}[^\W\d][\w.-]*[ \t]*(?::=|=|:(?!//))')
"""The start of the next named field of a list: a `,`, `;`, `&` or blanks, then a name with its own separator.

The name may open with one or two dashes, as an option does. When the value before already ends
with its `,` or `;`, blanks alone lead to the name.
"""
_HEX = re.compile(r'(?:0x)?(?=[0-9A-Fa-f]*[0-9])[0-9A-Fa-f]+')
"""A value of hex digits alone that holds a digit, as a generated key, digest or signature is written."""


def opens_next_field(text: str, end: int) -> bool:
    """Tell whether the next named field of a list starts right after a value.

    Returns:
        Whether a `,`, `;`, `&` or blanks and then a name with its own `=`, `:=` or `:` that
        opens no `://` (`_NEXT_FIELD`) start at `end`, or at the final `,` or `;` of the value.
    """
    if end > 0 and text[end - 1] in ',;' and _NEXT_FIELD.match(text, end - 1):
        return True
    return _NEXT_FIELD.match(text, end) is not None


def is_symbol(text: str, start: int, end: int) -> bool:
    """Tell whether a value is one word or symbol of letters and digits.

    Returns:
        Whether the value without one or more final `,` or `;` is letters and digits alone.
    """
    return text[start:end].rstrip(',;').isalnum()


def is_hex(text: str, start: int, end: int) -> bool:
    """Tell whether a value is written in hexadecimal digits alone, as a generated key or digest is.

    Returns:
        Whether the value without one or more final `,` or `;` is hexadecimal digits alone that
        hold a digit, with a lowercase `0x` before them allowed (`_HEX`).
    """
    return _HEX.fullmatch(text[start:end].rstrip(',;')) is not None

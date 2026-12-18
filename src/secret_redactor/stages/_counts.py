"""The reading of a count: two small numbers joined, or a small percentage, standing as a word.

A count is one of two shapes. Two numbers of one to three ASCII digits joined by an arrow (`→`,
`->`, `=>`), a slash or an en dash, each with any blanks or tabs around it, or by one or more blanks
or tabs, then exactly `of`, `out of` or `из` in lowercase, then one or more blanks or tabs, as in
`12 → 57`, `3/40` and `37 of 90`; or a number of one to three ASCII digits, at most one blank or
tab, and `%`, as in `53%`. A digit of another script makes no count.

A count stands as a word: it starts at the start of the text or right after whitespace or one of
`(`, `[`, `«`, `"` and `'`, and it ends at the end of the text, or before any closers and marks
(`)`, `]`, `»`, `"`, `'`, `.`, `,`, `;`, `:`, `!`, `?`) followed by whitespace or the end of the
text, or right before a placeholder. So `{"tally": "12/57"}`, `x=12/57`, `12/57x` and `1/2/3` hold
none. Each shape is matched from left to right without overlapping, and the two shapes apart, so a
count of two numbers and a percentage can share a number, as in `12 of 50 %`.

A count is none when, on its own line, a digit group stands right before it: a decimal digit of any
script, one blank, tab, hyphen, no-break space or narrow no-break space, and any opening quotes or
brackets, as in a code written in groups, `831 851/5`. It is none too when a digit group follows
it: any closers and marks, one blank, no-break space or narrow no-break space, and a decimal digit of
any script, as in `5 of 12 500` or `12/05 2026`. A count that shares a character with a private key
block is none, as a short last body line of a key would otherwise be.

Two numbers joined are none, too, when they stand in a chain on their line: a digit and a joiner
right before them, or a joiner and a digit right after them, as in `2 → 4 → 8`, `12 → 57/90` and
`3/40 → 5/40`. A percentage keeps its own reading there, so `30 → 60 → 90%` holds `90%`.
"""

import re

from secret_redactor._intervals import Interval
from secret_redactor.stages._text import TextView
from secret_redactor.stages.private_keys import PrivateKeys

__all__ = ['counts']

_NUMBER = '[0-9]{1,3}'
_JOINER = r'(?:[ \t]*(?:\u2192|->|=>|/|\u2013)[ \t]*|[ \t]+(?:of|out of|\u0438\u0437)[ \t]+)'
_START = r'(?<![^\s(\[«"\'])'
_CLOSERS = r'[)\]»"\'.,;:!?]*'
_END = r'(?=' + _CLOSERS + r'(?:\s|\Z)|\[)'

_PAIR = re.compile(_START + _NUMBER + _JOINER + _NUMBER + _END)
"""Two numbers joined, standing as a word."""
_PERCENTAGE = re.compile(_START + _NUMBER + r'[ \t]?%' + _END)
"""A percentage, standing as a word."""

_DIGITS_BEFORE = re.compile(r'\d[ \t\u00a0\u202f-]["\'«\u201c\u2018\u201e(\[{<]*$')
"""A digit, one blank, tab, no-break space, narrow no-break space or hyphen, and opening quotes or brackets, at the end."""
_DIGITS_AFTER = re.compile(_CLOSERS + r'[ \u00a0\u202f]\d')
"""Closers and marks, one blank, no-break space or narrow no-break space, and a digit, at the start."""
_CHAIN_BEFORE = re.compile(r'\d' + _JOINER + '$')
"""A digit and a joiner, at the end: the two numbers after it continue a chain."""
_CHAIN_AFTER = re.compile(_JOINER + r'\d')
"""A joiner and a digit, at the start: the two numbers before it go on into a chain."""


def counts(view: TextView, private_keys: PrivateKeys) -> list[Interval]:
    """Return the counts of a text, each from its first digit through its last digit or its `%`.

    Args:
        view: The view of the text, whose placeholders a count may end right before.
        private_keys: The stage whose key blocks hold no count.

    Returns:
        The counts, sorted by start; two of them can share a number.
    """
    text = view.text
    placeholder_starts = {start for start, _ in view.placeholders}
    found: list[Interval] = []
    for shape in (_PAIR, _PERCENTAGE):
        for match in shape.finditer(text):
            start, end = match.span()
            if end < len(text) and text[end] == '[' and end not in placeholder_starts:
                continue
            line_start = text.rfind('\n', 0, start) + 1
            if _DIGITS_BEFORE.search(text, line_start, start) is not None:
                continue
            if _DIGITS_AFTER.match(text, end) is not None:
                continue
            if shape is _PAIR and _in_chain(text, line_start, start, end):
                continue
            found.append((start, end))
    if not found:
        return []
    blocks = [(span.start, span.end) for span in private_keys.detect(text)]
    return sorted((start, end) for start, end in found if not any(low < end and start < high for low, high in blocks))


def _in_chain(text: str, line_start: int, start: int, end: int) -> bool:
    """Tell whether two numbers joined stand in a chain of three numbers or more on their line.

    Returns:
        True when a digit and a joiner come right before them, or a joiner and a digit right after them.
    """
    return _CHAIN_BEFORE.search(text, line_start, start) is not None or _CHAIN_AFTER.match(text, end) is not None

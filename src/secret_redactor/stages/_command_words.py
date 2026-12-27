"""The words of a shell command, as the readers of client commands split one."""

import re
from collections.abc import Iterator

__all__ = ['COMMAND_ENDS', 'command_words', 'escaped_quote_value']

COMMAND_ENDS = ';&|'
"""The shell's control characters, which end a command where they stand unquoted."""

_COMMAND_PIECE = re.compile(r'\'[^\'\n]*\'|"[^"\n]*"|(?:\\(?!\r?\n)|[^\s\\\'"])+|[\'"]')
"""A piece of a word of a shell command.

A piece is a quote closed on its line with what it encloses, a run of characters other than
whitespace, a quote and a `\\` that continues the line, or a quote not closed on its line.
"""


def command_words(text: str, start: int, end: int) -> Iterator[tuple[int, int]]:
    """Yield the start and end of each word of a shell command between two offsets.

    A word is a run of pieces with nothing between them (`_COMMAND_PIECE`): whitespace and a `\\`
    that continues the line stand between words. A quote closed on its line takes what it encloses
    into the word, blanks and `;` included, as the statement in
    `mysql -e 'CREATE DATABASE shop;' -u root` is one argument; a quote not closed on its line is a
    character like any other.
    """
    first = last = -1
    for piece in _COMMAND_PIECE.finditer(text, start, end):
        if piece.start() != last:
            if last >= 0:
                yield first, last
            first = piece.start()
        last = piece.end()
    if last >= 0:
        yield first, last


def escaped_quote_value(text: str, at: int) -> tuple[int, int] | None:
    """Return the value that an escaped quote opens at an offset, as a command inside a JSON string writes one.

    In `"redis-cli -a \\"PASS\\" ping"` the value after the option is `PASS`: an escaped quote, `\\"`
    or `\\'`, opens it as a quote does, and it runs to the same escaped quote later on its line.

    Returns:
        `None` when no escaped quote stands at the offset; otherwise the start and end of what stands
        between it and the same escaped quote on its line, an empty value when none follows.
    """
    if text[at : at + 1] != '\\' or text[at + 1 : at + 2] not in {'"', "'"}:
        return None
    start = at + 2
    close = text.find(text[at:start], start)
    return (start, close) if close >= 0 and '\n' not in text[start:close] else (start, start)

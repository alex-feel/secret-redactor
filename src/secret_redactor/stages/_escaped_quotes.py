"""Reading a quote that a backslash escapes as the quote it stands for, level by level.

JSON written inside a string carries its quotes escaped, as in `{\\"token\\":\\"VALUE\\"}` inside a log
line, the body a shell command passes, or a document held as a string value of another document
(RFC 8259, section 7: a quotation mark inside a string is written `\\"`, a reverse solidus `\\\\`). A
document escaped twice writes its quotes `\\\\\\"`, three times `\\\\\\\\\\\\\\"`.

A run of backslashes right before `"` is read the way a JSON string is unescaped, one level at a time:
each level turns every `\\\\` into one backslash and the last `\\"` into the quote. A run of even length
holds backslashes of the value only, so the quote after it is a plain one. A run of odd length makes
the quote an escaped one, of level 1 for one backslash, 2 for three, 3 for seven; a run of five is a
quote of level 1 after one backslash of the value, as a Windows path ending in `\\` writes it inside an
escaped document.

The rule stages read an escaped quote as a plain one only where it has a partner: the next escaped quote
of the same level on its line. A value opened by an escaped quote is thus closed only by a quote of its
own level, and an escaped quote with no partner on its line stays as written, so the stages read that
line as they read it without this module. Each built-in rule stage searches the text with the run of
every paired escaped quote left out, the backslashes of the value excepted, and maps its findings back.
"""

import functools
import re
from collections.abc import Callable
from collections.abc import Iterable

from secret_redactor._quote_levels import quote_level
from secret_redactor._types import Span

__all__ = ['reads_escaped_quotes', 'unescaped_quotes']

_QUOTE_RUN = re.compile(r'(?<!\\)(\\+)"')
"""A whole run of backslashes right before `"`; the group is the run."""


class _Unescaped:
    """A text with the escape of every paired escaped double quote left out, and the way back to the text's offsets."""

    __slots__ = ('_origins', 'text')

    def __init__(self, text: str, removed: list[tuple[int, int]]) -> None:
        parts: list[str] = []
        origins: list[int] = []
        position = 0
        for start, end in removed:
            parts.append(text[position:start])
            origins.extend(range(position, start))
            position = end
        parts.append(text[position:])
        origins.extend(range(position, len(text)))
        self.text = ''.join(parts)
        self._origins = origins

    def back(self, span: Span) -> Span:
        """Map a span on the unescaped text back onto the text, over the same characters.

        Args:
            span: A span on the unescaped text, holding one character or more.

        Returns:
            The span that ends right after the character its last character came from, so a removed
            escape right after it stays outside, and one inside it is taken with it.
        """
        return Span(self._origins[span.start], self._origins[span.end - 1] + 1, span.kind)


def unescaped_quotes(text: str) -> _Unescaped | None:
    """Return the text without the escape of each paired escaped double quote, or `None` when it holds none.

    An escaped quote pairs with the next escaped quote of the same level on its line; one left without
    a partner keeps its backslashes.

    Args:
        text: The text to read.

    Returns:
        The reading, or `None` when no escaped quote of the text has a partner.
    """
    if '\\"' not in text:
        return None
    waiting: dict[tuple[int, int], tuple[int, int]] = {}
    removed: list[tuple[int, int]] = []
    line = 0
    counted = 0
    for match in _QUOTE_RUN.finditer(text):
        level, length = quote_level(len(match.group(1)))
        if not level:
            continue
        line += text.count('\n', counted, match.start())
        counted = match.start()
        escape = (match.end(1) - length, match.end(1))
        partner = waiting.pop((line, level), None)
        if partner is None:
            waiting[(line, level)] = escape
        else:
            removed += (partner, escape)
    if not removed:
        return None
    removed.sort()
    return _Unescaped(text, removed)


def reads_escaped_quotes[StageT](
    detect: Callable[[StageT, str], Iterable[Span]],
) -> Callable[[StageT, str], list[Span]]:
    """Have a stage's `detect` search the text with paired escaped double quotes read as plain ones.

    The wrapped method reads the text it is given and keeps the reading only for that call; a span that
    holds no character of the reading is dropped.

    Args:
        detect: The stage's `detect` method.

    Returns:
        The wrapped method; its spans are offsets into the text it was given.
    """

    @functools.wraps(detect)
    def wrapper(self: StageT, text: str, /) -> list[Span]:
        view = unescaped_quotes(text)
        if view is None:
            return list(detect(self, text))
        return [view.back(span) for span in detect(self, view.text) if span.start < span.end]

    return wrapper

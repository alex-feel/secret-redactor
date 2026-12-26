"""Where an inert token right after a naming word ends, so the search for a value after a separator starts past it."""

import re

from secret_redactor.stages._marks import trailing_mark_end
from secret_redactor.stages._text import TextView

__all__ = ['inert_token_end']

_MASK_SEPARATOR = re.compile(r'(?:\*+|x+)[:=]', re.IGNORECASE)
"""A run of `*` or of `x` in either case with a `:` or `=` right after it, as in `password ***: value`."""


def inert_token_end(view: TextView, start: int, *, min_length: int) -> int | None:
    """Return where the unquoted token right after a naming word or its connector ends when it is inert.

    A token that is an inert value as a whole, without the sentence marks after it
    (`trailing_mark_end`), as `[REDACTED:password]` or `$env:DB_PASSWORD` in
    `--password $env:DB_PASSWORD`, stands where the value goes, so the search for a value after
    a separator starts past it rather than at a colon or an `=` inside it. A braced shell
    reference, `${...}` or `$${...}`, is read inside as before, so the default written in
    `${DB_PASSWORD:-value}` is still a value after its separator. So is a token that opens with
    a run of `*` or of `x` in either case with a `:` or `=` right after it, so the value after
    `password ***: `, `password XXX: ` or `password ****=` is still read after that separator.

    Args:
        view: The scanned text.
        start: Where the unquoted token right after the naming word or its connector starts.
        min_length: The shortest value the reader reads, which keeps a trailing mark on a shorter
            token (`trailing_mark_end`).

    Returns:
        The end of the inert token, or `None` when the token is not inert or is read inside.
    """
    text = view.text
    if text.startswith(('${', '$${'), start) or _MASK_SEPARATOR.match(text, start):
        return None
    end = trailing_mark_end(text, start, view.value_end(start), min_length=min_length)
    return end if start < end and view.inert.is_inert(text, start, end) else None

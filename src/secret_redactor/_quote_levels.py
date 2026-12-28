"""The level of a quote that a run of backslashes escapes, read as nested JSON strings unescape it (RFC 8259, section 7)."""

__all__ = ['quote_level']


def quote_level(run: int) -> tuple[int, int]:
    """Return the level of the quote after a run of backslashes and the length of its escape.

    Unescaping one level halves the run and drops one backslash when the run is odd; the quote's level
    is how many levels leave it escaped. Its escape is the last `2 ** level - 1` backslashes of the run;
    the backslashes before them write backslashes of the value, as `\\\\\\\\` before the escape in
    `\\"C:\\\\\\\\dir\\\\\\\\\\"`.

    Args:
        run: The length of the run of backslashes right before the quote.

    Returns:
        The level, 0 for a plain quote, and the length of the escape, 0 for a plain quote.
    """
    level = 0
    while run % 2:
        level += 1
        run //= 2
    return level, (1 << level) - 1

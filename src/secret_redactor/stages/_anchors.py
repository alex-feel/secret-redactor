"""Where a rule may anchor: never in a token that a placeholder cuts.

Replacing a secret inside a token, such as the password of a URL, leaves the rest of that token
glued to the placeholder, and the rest no longer reads as what the whole token was: the remainder of
a URL holds no scheme and is no URL. A rule that anchored there on redacted text would find what it
did not find in the original, so a naming word or an assignment name in such a token anchors
nothing, and redacting a redacted text again changes nothing.
"""

from bisect import bisect_right

from secret_redactor.stages._text import TextView

__all__ = ['in_cut_token']


def in_cut_token(view: TextView, offset: int) -> bool:
    """Tell whether the token holding an offset borders a placeholder.

    Args:
        view: The scanned text.
        offset: An offset into the text.

    Returns:
        Whether the offset lies in a token that a placeholder ends right before or starts right after.
    """
    index = bisect_right(view.tokens, (offset, len(view.text) + 1)) - 1
    if index < 0:
        return False
    start, end = view.tokens[index]
    return start <= offset < end and view.touches_placeholder(start, end)

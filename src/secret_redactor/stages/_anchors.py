"""Where a rule may anchor: never in a token that a placeholder borders.

Replacing a secret inside a token, such as a provider token typed straight before a header name, leaves
the rest of that token glued to the placeholder, and the rest no longer reads as what the whole token
was: the remainder of a URL holds no scheme, and a header name glued behind the token now stands at a
boundary it did not have. A rule that anchored there on redacted text would find what it did not find
in the original, so a naming word, a pair word, an assignment name, a URL, a connection-string
parameter, a header name and a command flag in such a token anchor nothing, and redacting a redacted
text again changes nothing. The cost is that in a text that already holds a placeholder, a new secret
glued into the same token as the placeholder is not found by the rules.
"""

from bisect import bisect_right

from secret_redactor.stages._text import TextView

__all__ = ['in_cut_token']


def in_cut_token(view: TextView, offset: int) -> bool:
    """Tell whether an anchor at an offset stands in a token that borders a placeholder, or right after one.

    The second case covers an anchor that opens with a quote, which no token holds, as in a
    JSON-like `"Authorization": ...` glued behind a placeholder.

    Args:
        view: The scanned text.
        offset: An offset into the text.

    Returns:
        Whether the offset lies in a token that a placeholder ends right before or starts right after,
        or a placeholder ends at the offset.
    """
    after = len(view.text) + 1
    index = bisect_right(view.placeholders, (offset, after)) - 1
    if index >= 0 and view.placeholders[index][1] == offset:
        return True
    index = bisect_right(view.tokens, (offset, after)) - 1
    if index < 0:
        return False
    start, end = view.tokens[index]
    return start <= offset < end and view.touches_placeholder(start, end)

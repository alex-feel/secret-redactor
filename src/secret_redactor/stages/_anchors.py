"""The one definition of a token that a placeholder borders, where no rule anchors or reports anything.

Replacing a secret inside a token, such as a provider token typed straight before a header name, leaves
the rest of that token glued to the placeholder, and the rest no longer reads as what the whole token
was. A naming word, a pair word, an assignment name, a URL, a connection-string parameter, a header
name and a command flag in such a token anchor nothing, and `ClosedTokens` builds on this definition
the rule that no built-in rule stage reports anything there. `TextView` itself uses it to tell which
private key blocks a rule may report.
"""

from __future__ import annotations

from bisect import bisect_right
from typing import TYPE_CHECKING

if TYPE_CHECKING:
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

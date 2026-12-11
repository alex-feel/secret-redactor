"""The trailing sentence mark or unbalanced closer that the rules leave out of what they read.

A value typed in a sentence is often followed by a period, a comma or the closer of a bracket that
opened before it, as in `(see VALUE).`. The rules read such a value without that one character, so
punctuation around a secret neither hides it nor goes into its placeholder.
"""

__all__ = ['SENTENCE_MARKS', 'strip_trailing_mark']

SENTENCE_MARKS = frozenset('.,;:!?')
"""The marks that may end a sentence or a clause right after a value."""
_OPENERS = {')': '(', ']': '[', '}': '{', '>': '<'}


def strip_trailing_mark(text: str, start: int, end: int) -> int:
    """Return the end of a candidate without one trailing sentence mark or unbalanced closer.

    The last character is stripped when the candidate stands before whitespace or the end of the
    text and that character is one of `.`, `,`, `;`, `:`, `!` and `?`, or a closer `)`, `]`, `}` or
    `>` that has fewer matching openers than closers in the candidate.

    Args:
        text: The text holding the candidate.
        start: The offset of the candidate's first character.
        end: The offset just past the candidate.

    Returns:
        `end - 1` when the last character is stripped, otherwise `end`.
    """
    if end <= start or (end < len(text) and not text[end].isspace()):
        return end
    last = text[end - 1]
    if last in SENTENCE_MARKS:
        return end - 1
    if (opener := _OPENERS.get(last)) is not None and text.count(opener, start, end) < text.count(last, start, end):
        return end - 1
    return end

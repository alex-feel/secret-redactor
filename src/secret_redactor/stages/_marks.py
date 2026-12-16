"""The punctuation a sentence puts after a value, which some readings leave out of what they read.

A value typed in a sentence is often followed by a period, a comma or the closer of a bracket that
opened before it, as in `see VALUE.` or `(see VALUE)`. The readings that take a value from running
text, `Entropy`, `PasswordShapes` and the unquoted token or pair value after a naming word in
`Keywords`, report it without one such character before whitespace or the end of the text
(`strip_trailing_mark`), so that punctuation neither hides the value nor goes into its
placeholder, unless the value without it is shorter than `min_length` (`trailing_mark_end`): then
the character stays and goes into the placeholder, so a value one character short of `min_length`
is still found, with the mark after it. A sentence may also put two characters after
a value, a closer and a mark, as in `(see VALUE).`: these readings still leave out one character, so
the mark stays out and the closer goes into the placeholder, as in `(see [redacted secret 1].`. A
value after a separator or under a setting name keeps every mark and closer glued to it, and a
quoted value ends at its quote.

Both helpers read the punctuation only at the end of a token that whitespace or the end of the text
follows. A token that a closing quote or backtick ends keeps it, because a value in quotes or
backticks is the quoted text whole: a mark typed inside the closing quote, as in `"VALUE."`, is
part of the value, so a harmless shape is judged with it and a padded encoding with a mark inside
its quotes is not read as one.

`strip_trailing_marks` recognizes the two-character tail where no reported span is decided: when
`Entropy` judges the shape of a candidate, or the shape and the score of the value of an assignment
when it decides whether to score the assignment whole (the first scoring of that value takes it as
a scored form, which keeps the tail when leaving it out falls short of `min_length`), when the
candidate scan tests whether the value of an assignment holds nothing but `=` signs, when
the allowlist tests whether a token piece is a hex id, a digest, a uuid, a package file name or a
chat command addressed to a bot as a whole, or whether an assigned value is a prefixed digest, and
when `Keywords` tests whether the value after a naming word or a pair word is a path as a whole or
a Windows drive path that one line reference ends, which also decides whether a drive colon splits
that value. The URL reading tests whether a host ends a raw password with `sentence_tail_start`,
which reads the same tail also before a closing quote or backtick.
"""

__all__ = ['SENTENCE_MARKS', 'sentence_tail_start', 'strip_trailing_mark', 'strip_trailing_marks']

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
    return _without_mark(text, start, end) if _ends_before_space(text, end) else end


def strip_trailing_marks(text: str, start: int, end: int) -> int:
    """Return the end of a candidate without one unbalanced closer and one sentence mark after it, in either order.

    It strips what `strip_trailing_mark` strips, and then the character before that when it is of
    the other kind: an unbalanced closer before a stripped sentence mark, as in `VALUE).`, or a
    sentence mark before a stripped closer, as in `VALUE.)`. Two marks, as in `VALUE.,`, and two
    closers, as in `VALUE))`, lose one character only, and a balanced closer stays, as in `f(x).`.
    Like `strip_trailing_mark`, it strips nothing unless the candidate stands before whitespace or
    the end of the text, so `VALUE).` before a closing quote or backtick keeps its tail. The end it
    returns recognizes the tail and decides no reported span.

    Args:
        text: The text holding the candidate.
        start: The offset of the candidate's first character.
        end: The offset just past the candidate.

    Returns:
        The end without that tail: `end`, `end - 1` or `end - 2`.
    """
    return sentence_tail_start(text, start, end) if _ends_before_space(text, end) else end


def sentence_tail_start(text: str, start: int, end: int) -> int:
    """Return where the tail that `strip_trailing_marks` strips starts, whatever follows the stretch.

    The tail is one unbalanced closer and one sentence mark, in either order, or one of the two
    alone. Unlike `strip_trailing_marks`, this reads the tail also where a quote or a backtick, and
    not whitespace or the end of the text, follows the stretch, as after `db.example.com:5432.` in
    `"postgres://app:...@db.example.com:5432."`, where American punctuation puts the period inside
    the quotes.

    Args:
        text: The text holding the stretch.
        start: The offset of the stretch's first character.
        end: The offset just past the stretch.

    Returns:
        The end without that tail: `end`, `end - 1` or `end - 2`.
    """
    stripped = _without_mark(text, start, end)
    if stripped in {end, start}:
        return stripped
    if text[stripped] in SENTENCE_MARKS:
        return stripped - 1 if _unbalanced_closer(text, start, stripped - 1) else stripped
    return stripped - 1 if text[stripped - 1] in SENTENCE_MARKS else stripped


def _ends_before_space(text: str, end: int) -> bool:
    return end >= len(text) or text[end].isspace()


def _without_mark(text: str, start: int, end: int) -> int:
    """Return `end - 1` when the last character of a stretch is a sentence mark or an unbalanced closer, else `end`."""
    if end <= start:
        return end
    if text[end - 1] in SENTENCE_MARKS or _unbalanced_closer(text, start, end - 1):
        return end - 1
    return end


def _unbalanced_closer(text: str, start: int, at: int) -> bool:
    """Tell whether the character at `at` is a closer with fewer matching openers than closers from `start` through it.

    Returns:
        Whether the character is an unbalanced closer.
    """
    opener = _OPENERS.get(text[at])
    return opener is not None and text.count(opener, start, at + 1) < text.count(text[at], start, at + 1)

"""The punctuation a sentence puts after a value, which some readings leave out of what they read.

A value typed in a sentence is often followed by a period, a comma or the closer of a bracket that
opened before it, as in `see VALUE.` or `(see VALUE)`. The sentence marks are `.`, `,`, `;`, `:`,
`!`, `?` and the ellipsis character `…` (`_typography`), which is one mark, as one period is.
The readings that take a value from running text, `Entropy`,
`PasswordShapes` and the unquoted token or pair value after a naming word in
`Keywords`, report it without one such character before whitespace or the end of the text
(`strip_trailing_mark`), so that punctuation neither hides the value nor goes into its
placeholder, unless the value without it is shorter than `min_length` (`trailing_mark_end`): then
the character stays and goes into the placeholder, so a value one character short of `min_length`
is still found, with the mark after it. A sentence may also put two characters after
a value, a closer and a mark, as in `(see VALUE).`: these readings still leave out one character, so
the mark stays out and the closer goes into the placeholder, as in `(see [redacted secret 1].`,
except after the last piece of a route that `Entropy` reads, where both stay out (see below). A
value after a separator or under a setting name keeps every mark and closer glued to it, except a
sentence tail: a period, which is `.` or the ellipsis character `…`, or a closing `»` whose
opening `«` stands before the value on its line,
or one of each; and except, for a value assigned with `=` or `:=`, the closer and the comma of a
bracket that opened before it on its line (`bracket_closer_end`). The shared value-shape test
still judges a name that holds `.`, `_` or `-` without a run of `,`, `;`, `)`, `]` and `}` at its
end (`is_name`), while a value it passes keeps that run in its span. A quoted value ends at its quote.

`bracketed_core` reads the inside of a value written in brackets, `(` or `[` with its matching
closer at the end of the value or right before one sentence mark that ends it, as in
`(~/.ssh/id_ed25519):`; the readings after a naming word and under a setting name leave a value
whose inside is a path or a relative path to a file written as words (`is_bracketed_path`).

`bracket_closer_end` sets aside the closer of a bracket that opened before the name of a value
assigned with `=` or `:=`, and a comma glued to such a value inside a bracket, as in `get(url, auth=creds)`,
so `KeyValues`, the separator reading of `Keywords` and the connection-string password read the
value without them; `changes_open_brackets` tells the redactor when a replacement takes away an
opener or a closer that such a reading counted.

`named_value_ends` decides where a value after a separator or under a setting name ends: the inert
test reads it without its sentence tail, and its span ends before the tail only when one or more
spaces or tabs and another character follow the tail on the same line (`span_tail_start`), so at
the end of a line or of the text the tail stays in the span. The inert test also reads the value
without its tail when a run of backticks and then whitespace or the end of the text follow it, as
at the end of a code span or of a code block whose fence is glued to its last line, unless a
backtick stands right before the value; the span keeps the tail there. Neither end leaves the tail
out when the value is assigned with `=` or when the value without the tail would be shorter than
`min_length`. `KeyValues` and the separator reading of `Keywords` call it; `token_components` ends
a component before the same tail with `span_tail_start`, unless the character before the component
is `=`, so a widened model finding stops there.

`strip_trailing_mark` and `strip_trailing_marks` read the punctuation only at the end of a token
that whitespace or the end of the text follows. A token that a closing quote or backtick ends
keeps it, because a value in quotes or backticks is the quoted text whole: a mark typed inside the
closing quote, as in `"VALUE."`, is part of the value, so a harmless shape is judged with it and a
padded encoding with a mark inside its quotes is not read as one.

`strip_trailing_marks` recognizes the two-character tail, and all but one of the readings that call
it decide no reported span with it: when `Entropy` judges the shape of a candidate, or the shape
and the score of the value of an assignment
when it decides whether to score the assignment whole (the first scoring of that value takes it as
a scored form, which keeps the tail when leaving it out falls short of `min_length`), when the
candidate scan tests whether the value of an assignment holds nothing but `=` signs, when
the allowlist tests whether a token piece is a hex id, a digest, a uuid, a package file name or a
chat command addressed to a bot as a whole, or whether an assigned value is a prefixed digest or a
bare hex id, and
when `Keywords` tests whether the value after a naming word or a pair word is a path as a whole or
a Windows drive path that one line reference ends, which also decides whether a drive colon splits
that value. The URL reading tests whether a host ends a raw password with `sentence_tail_start`,
which reads the same tail also before a closing quote or backtick. One reading of `Entropy` takes a
reported span from it: a route is read piece by piece up to where `strip_trailing_marks` ends it,
so the last piece of a route ends there and both characters of the tail stay out of its span.
"""

import re
from bisect import bisect_left
from collections.abc import Iterable

from secret_redactor.stages._open_brackets import OpenBrackets
from secret_redactor.stages._typography import SENTENCE_MARKS as TYPOGRAPHIC_SENTENCE_MARKS

__all__ = [
    'SENTENCE_MARKS',
    'bracket_closer_end',
    'bracketed_core',
    'changes_open_brackets',
    'named_value_ends',
    'sentence_tail_start',
    'span_tail_start',
    'strip_trailing_mark',
    'strip_trailing_marks',
    'trailing_mark_end',
]

SENTENCE_MARKS = frozenset('.,;:!?') | TYPOGRAPHIC_SENTENCE_MARKS
"""The marks that may end a sentence or a clause right after a value, the ellipsis character among them (`_typography`)."""
_PERIODS = frozenset('.') | TYPOGRAPHIC_SENTENCE_MARKS
"""The marks a sentence tail reads as its period: `.` and the marks that end a sentence as a run of dots does."""
_OPENERS = {')': '(', ']': '[', '}': '{', '>': '<'}
_ROUND_SQUARE_CURLY = ((')', '('), (']', '['), ('}', '{'))


def named_value_ends(text: str, start: int, end: int, *, min_length: int) -> tuple[int, int]:
    """Return where a value read after a separator or under a setting name ends for the inert test and for its span.

    The inert test reads the value without its sentence tail (`span_tail_start` describes the
    tail), and the span ends before the tail when spaces or tabs and more text follow the tail
    directly on its line, so the span keeps a tail before closing backticks. Either end leaves the
    tail out only whole, and only when the value without it keeps at least `min_length` characters.
    A value assigned with `=`, glued to the sign or with spaces or tabs around it, keeps its tail
    for both.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.
        min_length: The shortest value the reading accepts.

    Returns:
        The end the inert test reads and the end of the span.
    """
    if _assigned_with_equals(text, start):
        return end, end
    inert_end = _value_tail_start(text, start, end)
    span_end = span_tail_start(text, start, end)
    return (
        inert_end if inert_end - start >= min_length else end,
        span_end if span_end - start >= min_length else end,
    )


def bracket_closer_end(text: str, start: int, end: int, brackets: OpenBrackets) -> int:
    """Return the end of a value assigned with `=` without the closer of a bracket that opened before its name.

    The last character of the value is set aside when it is `)`, `]` or `}` with more such closers
    than matching openers in the value, and a matching opener stands open before the value on its
    line, more of them than such closers between the start of the line and the value, as in
    `get(url, auth=creds)` and `[auth=service]`: the closer belongs to the bracket around the
    assignment, not to the value. Closers before it are set aside the same way while brackets
    opened before the value remain for them, as in `mount(Adapter(auth=handler))`. A value assigned
    otherwise, a closer whose opener is inside the value, as in `password=Pa55(w0rd)`, and a closer
    with no open bracket left before the value stay. A `,` glued to the end of the value is set
    aside first when a `(`, `[` or `{` stands open before the value on its line, as in
    `get(url, auth=basic, timeout=10)`, because there it separates the arguments of a call or the
    items of a list.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.
        brackets: The open brackets of `text`.

    Returns:
        The end without the closers set aside.
    """
    if end - start < 2 or not _assigned_with_equals(text, start):
        return end
    if text[end - 1] == ',' and brackets.any_open(start):
        end -= 1
    original_end = end
    while end - start >= 2:
        closer = text[end - 1]
        opener = _OPENERS.get(closer)
        if opener is None or opener == '<' or brackets.balance(start, end, opener) >= 0:
            break
        if brackets.count(start, opener) <= text.count(closer, end, original_end):
            break
        end -= 1
    return end


def changes_open_brackets(text: str, stretches: Iterable[tuple[int, int]]) -> bool:
    """Tell whether replacing stretches of a text could change the brackets open before a later value on its line.

    `bracket_closer_end` sets a closer or comma aside, and a `password=` after a glued comma is read
    as a parameter, by the brackets open before the value on its line: the number of each opener
    less the number of its closer there. When a replacement removes a `(`, `[` or `{` without its
    closer, or a `)`, `]` or `}` without its opener, that number changes for every value after the
    replaced stretch on the same line, so one that holds `=` may be read otherwise on the next
    pass, and the redactor runs its steps again on its output.

    Args:
        text: The text holding the stretches.
        stretches: The stretches, each as the offset of its first character and the offset just past it.

    Returns:
        Whether a stretch holds one such opener and its closer in unequal numbers and an `=` follows it on its line.
    """
    equals: list[int] | None = None
    for start, end in stretches:
        if all(text.count(opener, start, end) == text.count(closer, start, end) for closer, opener in _ROUND_SQUARE_CURLY):
            continue
        if equals is None:
            equals = [match.start() for match in re.finditer('[=\n]', text)]
        index = bisect_left(equals, end)
        if index < len(equals) and text[equals[index]] == '=':
            return True
    return False


def span_tail_start(text: str, start: int, end: int) -> int:
    """Return where a span ends before the sentence tail after it, when the line goes on after the tail.

    The tail is one period, `.` or `…`, or one closing `»` whose opening `«` stands before `start` on the same
    line with no `»` between that `«` and `start`, or one of each in either order. It is read only
    when whitespace or the end of the text follows the value, directly or after a run of backticks
    that closes a code span or a code block whose fence is glued to its last line (unless a
    backtick also stands right before the value, which then is the quoted text whole), and never
    so that nothing of the value is left. The span ends before it only when one or more spaces or
    tabs and then another character that is no whitespace follow it on the same line; at the end
    of a line or of the text the tail stays in the span.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        The end of the span: the start of the tail, or `end`.
    """
    tail = _value_tail_start(text, start, end)
    if tail == end:
        return end
    after = end
    while after < len(text) and text[after] in ' \t':
        after += 1
    goes_on = after > end and after < len(text) and not text[after].isspace()
    return tail if goes_on else end


def _value_tail_start(text: str, start: int, end: int) -> int:
    """Return where the sentence tail after a value starts, or `end` when it has none (`span_tail_start`)."""
    if end <= start or not _ends_before_space(text, _past_closing_backticks(text, start, end)):
        return end
    tail = end
    if text[tail - 1] in _PERIODS:
        tail -= 1
        if tail > start and _open_guillemet_closer(text, start, tail - 1):
            tail -= 1
    elif _open_guillemet_closer(text, start, tail - 1):
        tail -= 1
        if tail > start and text[tail - 1] in _PERIODS:
            tail -= 1
    return tail if tail > start else end


def _past_closing_backticks(text: str, start: int, end: int) -> int:
    """Return the offset past a run of backticks at `end`, or `end` when a backtick stands right before `start`."""
    if start > 0 and text[start - 1] == '`':
        return end
    while end < len(text) and text[end] == '`':
        end += 1
    return end


def _open_guillemet_closer(text: str, start: int, at: int) -> bool:
    """Tell whether the character at `at` is a `»` closing a `«` opened before `start` on its line.

    The opener is the last `«` before `start` on the line, and no `»` may stand between it and
    `start`, so a `«` or `»` inside the value pairs with nothing.

    Returns:
        Whether it is such a closer.
    """
    if text[at] != '»':
        return False
    line_start = text.rfind('\n', 0, start) + 1
    opener = text.rfind('«', line_start, start)
    return opener >= 0 and text.find('»', opener + 1, start) < 0


def _assigned_with_equals(text: str, start: int) -> bool:
    """Tell whether the nearest character before a value, past spaces and tabs, is `=`.

    Returns:
        Whether the value is assigned with `=`, with or without blanks around the sign.
    """
    at = start
    while at > 0 and text[at - 1] in ' \t':
        at -= 1
    return at > 0 and text[at - 1] == '='


def strip_trailing_mark(text: str, start: int, end: int) -> int:
    """Return the end of a candidate without one trailing sentence mark or unbalanced closer.

    The last character is stripped when the candidate stands before whitespace or the end of the
    text and that character is one of `.`, `,`, `;`, `:`, `!`, `?` and `…`, or a closer `)`, `]`, `}` or
    `>` that has fewer matching openers than closers in the candidate.

    Args:
        text: The text holding the candidate.
        start: The offset of the candidate's first character.
        end: The offset just past the candidate.

    Returns:
        `end - 1` when the last character is stripped, otherwise `end`.
    """
    return _without_mark(text, start, end) if _ends_before_space(text, end) else end


def trailing_mark_end(text: str, start: int, end: int, *, min_length: int) -> int:
    """Return the end of the form of a candidate that a length-bounded rule tests.

    The stripped form (`strip_trailing_mark`) is tested when it keeps at least `min_length`
    characters; otherwise the unstripped form is, so a value that truly ends in a mark is still
    long enough to test.

    Args:
        text: The text holding the candidate.
        start: The offset of the candidate's first character.
        end: The offset just past the candidate.
        min_length: The shortest value the rule tests.

    Returns:
        The end of the form to test.
    """
    stripped = strip_trailing_mark(text, start, end)
    return stripped if stripped - start >= min_length else end


def strip_trailing_marks(text: str, start: int, end: int) -> int:
    """Return the end of a candidate without one unbalanced closer and one sentence mark after it, in either order.

    It strips what `strip_trailing_mark` strips, and then the character before that when it is of
    the other kind: an unbalanced closer before a stripped sentence mark, as in `VALUE).`, or a
    sentence mark before a stripped closer, as in `VALUE.)`. Two marks, as in `VALUE.,`, and two
    closers, as in `VALUE))`, lose one character only, and a balanced closer stays, as in `f(x).`.
    Like `strip_trailing_mark`, it strips nothing unless the candidate stands before whitespace or
    the end of the text, so `VALUE).` before a closing quote or backtick keeps its tail. One reading
    takes a reported span from the end it returns: `Entropy` ends the last piece of a route there,
    so both characters of the tail stay out of that piece's span. Every other reading uses the end
    only to recognize the tail.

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


_BRACKETS = {'(': ')', '[': ']'}
"""The brackets a value written in brackets opens and closes with."""


def bracketed_core(text: str, start: int, end: int) -> tuple[int, int] | None:
    """Return the inside of a value written in brackets, without the bracket pair and one mark glued after it.

    The value opens with `(` or `[`, and its matching closer ends it, or stands right before one
    sentence mark that ends it, as in `(~/.ssh/id_ed25519):` or `[~/.ssh/id_rsa].`; the inside
    holds neither bracket of the pair and at least one character.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        The inside as `(start, end)`, or `None` when the value is not written in brackets.
    """
    closer = _BRACKETS.get(text[start]) if end > start else None
    if closer is None:
        return None
    stop = end - 1 if text[end - 1] in SENTENCE_MARKS else end
    if stop - start < 3 or text[stop - 1] != closer:
        return None
    inside = text[start + 1 : stop - 1]
    if text[start] in inside or closer in inside:
        return None
    return start + 1, stop - 1

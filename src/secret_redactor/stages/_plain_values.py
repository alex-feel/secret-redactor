"""The values assigned to names that hold a naming word and name no secret, read the same way by two stages.

A plain ending of the naming words, such as `public key token`, `public key` or `next page token`,
makes a setting name that ends in it name no secret (`secret_name_kind`). What such a name holds is
public by design: the public key token of a .NET assembly name is the last eight bytes of the SHA-1
hash of the assembly's public key, or `null` for an assembly without a strong name, a public key is
the half of a key pair that is published, and a page cursor is the opaque string a list operation
returns so that the caller can ask for the next page. `Entropy`
leaves such a value out of its findings (`blanked_plain_values`), and the `Allowlist` marks it
(`marked_plain_values`), so a veto takes it out of a model's findings too. Both read the values
through `plain_assignments`, whose bounds keep a value whose name's reading another finding rests on.
"""

import re
from bisect import bisect_left
from bisect import bisect_right
from collections.abc import Sequence

from secret_redactor._intervals import Interval
from secret_redactor._intervals import union
from secret_redactor._types import Span
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._components import token_components
from secret_redactor.stages._field_pairs import field_pairs
from secret_redactor.stages._html_comments import html_comments
from secret_redactor.stages._html_comments import inside_any
from secret_redactor.stages._marks import strip_trailing_marks
from secret_redactor.stages._naming_values import DEFAULT_MAX_GAP
from secret_redactor.stages._naming_values import DEFAULT_MIN_LENGTH
from secret_redactor.stages._naming_values import NamingValues
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._setting_names import plain_ending
from secret_redactor.stages._setting_names import secret_name_kind
from secret_redactor.stages._text import TextView
from secret_redactor.stages._written_forms import WrittenForms
from secret_redactor.stages.password_shapes import PasswordShapes
from secret_redactor.stages.token_shapes import TokenShapes

__all__ = [
    'PAGE_CURSOR',
    'PUBLIC_KEY',
    'PUBLIC_KEY_TOKEN',
    'blanked_plain_values',
    'commands_only',
    'holding_plain_values',
    'marked_plain_values',
    'plain_assignments',
]

PUBLIC_KEY_TOKEN = 'public key token'
"""The plain ending whose value is the public key token of an assembly name, and the kind of its mark."""
PUBLIC_KEY = 'public key'
"""The plain ending whose value is a public key written as one run of base64 characters, and the kind of its mark."""
PAGE_CURSOR = 'page cursor'
"""The kind of the mark of the value under every other plain ending."""
_OWN_KINDS = frozenset({PUBLIC_KEY_TOKEN, PUBLIC_KEY})
"""The plain endings whose mark takes the ending itself as its kind."""

_TOKEN = re.compile(r'(?:[0-9A-Fa-f]{16}|null)(?![A-Za-z0-9_])', re.ASCII)
"""A public key token: sixteen hexadecimal digits, or `null` for an assembly without a strong name.

What follows it, such as the `]]` that closes the type argument of an assembly-qualified generic
type name, the `,` before the next part of an assembly name or a closing quote, is no part of it.
"""
_CURSOR = re.compile(r'[A-Za-z0-9+/=_-]+', re.ASCII)
"""A page cursor or a public key: one run of the characters of base64 and base64url, which covers ids and digits too.

The characters are those of the two alphabets of RFC 4648 and their pad `=`, in any order.
"""

type _ShapeStage = TokenShapes | PasswordShapes


def marked_plain_values(view: TextView, naming_words: NamingWords) -> list[tuple[Interval, str]]:
    """Return the plain values the `Allowlist` marks: those whose name stands outside the component of the value.

    A value whose first character lies in a token component (`token_components`) that begins before
    the end of its name is left out, as the first query value of a route that does not open with `/`
    and an argument glued into a call are: a widened finding there holds the name and the value, and
    cutting the value out of it would leave the name replaced beside the value in clear. The
    components are read once and searched by bisection.

    Args:
        view: The view of the text.
        naming_words: The naming words whose plain endings name such values.

    Returns:
        Each such value with the kind of its mark, `public key token`, `public key` or `page cursor`,
        sorted by start.
    """
    found = plain_assignments(view, naming_words)
    if not found:
        return []
    components = token_components(view)
    kept = []
    for name, value, kind in found:
        index = bisect_right(components, (value[0], len(view.text))) - 1
        if index >= 0 and components[index][1] > value[0] and components[index][0] < name[1]:
            continue
        kept.append((value, kind))
    return sorted(kept)


def plain_assignments(view: TextView, naming_words: NamingWords) -> list[tuple[Interval, Interval, str]]:
    """Find the values of a text assigned to names that end in a plain ending of the naming words.

    A value is the value of an assignment (`assignments`), in any form that reading takes, whose name
    ends in a plain ending (`plain_ending`). Under the ending `public key token` it is the public key
    token the value opens with (`_TOKEN`), so `PublicKeyToken=...]].Run()` gives the sixteen digits
    alone; under any other plain ending it is the whole value, without the punctuation a sentence puts
    after it (`strip_trailing_marks`), when that is one run of base64 or base64url characters
    (`_CURSOR`).

    Four bounds make an assignment give no value, each because a first pass that replaces text the
    name's reading rests on would otherwise leave the value as a plain value and a second pass would
    read it under no plain name. (1) Its value starts inside an HTML comment (`html_comments`): a
    replacement before the comment can move the comment's end. (2) Its name starts inside the value of
    an assignment whose name names a secret (`secret_name_kind`), as in `password: nextToken=...`;
    the first field of a pair of fields (`field_pairs`), as `ParameterKey` in
    `ParameterKey=NextToken,ParameterValue=...`, names no secret here, because no stage reports the
    value of its own assignment.
    (3) Its name starts inside a credential position (`credential_positions`) or inside a value that
    `NamingValues` reads after a naming word or a pair word, as in `Authorization: Bearer nextToken =
    ...` and `key=nextToken: ...`. (4) A finding of `TokenShapes` or `PasswordShapes`, each with its
    default settings, takes text glued in front of the plain ending (`_glued_before`). For the fourth,
    the names the first three leave are grouped by the token that holds each name's first character;
    the two stages read once the text from the token's start through the end of the last such name in
    it, and, where the token holds more than one such name, each of them from the start of the name
    before it, or from the token's start, through its own end. Every character of a token is so read
    at most three times however many plain names it holds.

    Args:
        view: The view of the text.
        naming_words: The naming words whose plain endings name such values and whose identifier
            words and forms make a name name a secret.

    Returns:
        Each name, value and kind of mark, sorted by name: the ending itself under `public key token`
        and `public key`, and `page cursor` under every other plain ending.
    """
    if not naming_words.plain:
        return []
    text = view.text
    found = assignments(view, naming_words.fields)
    named = [
        (assignment, ending)
        for assignment in found
        if (ending := plain_ending(naming_words, text[slice(*assignment.name)])) is not None
    ]
    if not named:
        return []
    comments = list(html_comments(text))
    comment_starts = [start for start, _ in comments]
    heads = {pair.head for pair in field_pairs(view, naming_words.fields)}
    secret_values = union(
        assignment.value
        for assignment in found
        if assignment.name not in heads and secret_name_kind(naming_words, text[slice(*assignment.name)]) is not None
    )
    secret_starts = [start for start, _ in secret_values]
    naming_values = NamingValues(
        naming_words, max_gap=DEFAULT_MAX_GAP, min_length=DEFAULT_MIN_LENGTH, forms=WrittenForms.of(naming_words)
    )
    read = union(
        [
            *((position.start, position.end) for position in credential_positions(view)),
            *((value.start, value.end) for value in naming_values.find(view)),
        ]
    )
    read_starts = [start for start, _ in read]
    token_starts = [start for start, _ in view.tokens]
    left = [
        (assignment, ending, _token_start(view, token_starts, assignment.name))
        for assignment, ending in named
        if not (
            inside_any(comments, comment_starts, assignment.value[0])
            or inside_any(secret_values, secret_starts, assignment.name[0])
            or inside_any(read, read_starts, assignment.name[0])
        )
    ]
    reach: dict[int, int] = {}
    for assignment, _, token_start in left:
        reach[token_start] = max(reach.get(token_start, 0), assignment.name[1])
    stages: tuple[_ShapeStage, ...] = (TokenShapes(), PasswordShapes())
    token_shapes: dict[int, list[Interval]] = {}
    previous: tuple[int, int] | None = None
    values: list[tuple[Interval, Interval, str]] = []
    for assignment, ending, token_start in left:
        if token_start not in token_shapes:
            token_shapes[token_start] = _shapes_between(text, token_start, reach[token_start], stages)
        read_from = previous[1] if previous is not None and previous[0] == token_start else token_start
        previous = (token_start, assignment.name[0])
        own = []
        if read_from > token_start or reach[token_start] > assignment.name[1]:
            own = _shapes_between(text, read_from, assignment.name[1], stages)
        if _glued_before(text, assignment.name, ending, [*token_shapes[token_start], *own]):
            continue
        value = _value(text, assignment.value, ending)
        if value is not None:
            values.append((assignment.name, value, ending if ending in _OWN_KINDS else PAGE_CURSOR))
    return sorted(values)


def _value(text: str, value: Interval, ending: str) -> Interval | None:
    """Return the plain value an assigned value holds under a plain ending, or `None` when it holds none."""
    start, end = value
    if ending == PUBLIC_KEY_TOKEN:
        token = _TOKEN.match(text, start, end)
        return None if token is None else (start, token.end())
    form_end = strip_trailing_marks(text, start, end)
    if form_end > start and _CURSOR.fullmatch(text, start, form_end) is not None:
        return (start, form_end)
    return None


def _glued_before(text: str, name: Interval, ending: str, shapes: Sequence[Interval]) -> bool:
    """Tell whether a token shape or a password shape takes text glued in front of the plain ending of a name.

    The ending starts where counting its letters and digits back from the name's end reaches. A shape
    takes text in front of it when it starts before the name's first character and ends after it, or
    when it ends after the name's first character and no later than the ending's first character.
    Such a finding replaces text the name's reading rests on, so the value is read as under any other
    name, on both passes alike. A shape that starts with the name and runs on through it, as a password
    shape over `nextToken=...` does, takes nothing in front of it.

    Returns:
        Whether one of the shapes takes text in front of the ending.
    """
    letters = sum(1 for character in ending if character != ' ')
    ending_start = name[1]
    while letters and ending_start > name[0]:
        ending_start -= 1
        if text[ending_start].isalnum():
            letters -= 1
    return any(low < name[0] < high or (low < ending_start and name[0] < high <= ending_start) for low, high in shapes)


def _token_start(view: TextView, token_starts: Sequence[int], name: Interval) -> int:
    """Return where the token that holds a name's first character starts.

    Returns:
        The token's start, or the offset of that character when it lies in no token.
    """
    tokens = view.tokens
    index = bisect_right(token_starts, name[0]) - 1
    return tokens[index][0] if index >= 0 and tokens[index][1] > name[0] else name[0]


def _shapes_between(text: str, start: int, end: int, stages: Sequence[_ShapeStage]) -> list[Interval]:
    """Return the findings of the stages on the slice of the text between two offsets, as offsets of the text."""
    piece = text[start:end]
    return [(span.start + start, span.end + start) for stage in stages for span in stage.detect(piece)]


def blanked_plain_values(view: TextView, naming_words: NamingWords, found: Sequence[Span]) -> list[Interval]:
    """Return the plain values `Entropy` writes as blanks: those whose name no finding takes from outside the value.

    A value is kept out when a finding of the stage's first reading shares a character with its name and
    shares no character with any token that shares a character with the value, as the finding over a
    random value glued before the name with `;` does. The findings are searched by bisection over their
    starts, so they must come sorted by start and apart, as `Entropy` returns them.

    Args:
        view: The view of the text.
        naming_words: The naming words whose plain endings name such values.
        found: The findings of the stage's first reading.

    Returns:
        The values to write as blanks, sorted by start.
    """
    tokens = view.tokens
    token_starts = [start for start, _ in tokens]
    found_starts = [span.start for span in found]
    return sorted(
        value
        for name, value, _ in plain_assignments(view, naming_words)
        if not _name_taken(found, found_starts, tokens, token_starts, name, value)
    )


def _name_taken(
    found: Sequence[Span],
    found_starts: Sequence[int],
    tokens: Sequence[Interval],
    token_starts: Sequence[int],
    name: Interval,
    value: Interval,
) -> bool:
    """Tell whether a finding takes a name from outside the value assigned to it.

    Returns:
        Whether a finding shares a character with the name and none with the tokens that hold the value.
    """
    holding = []
    position = max(bisect_right(token_starts, value[0]) - 1, 0)
    while position < len(tokens) and tokens[position][0] < value[1]:
        if tokens[position][1] > value[0]:
            holding.append(tokens[position])
        position += 1
    index = bisect_left(found_starts, name[1]) - 1
    while index >= 0 and found[index].end > name[0]:
        span = found[index]
        if not any(low < span.end and span.start < high for low, high in holding):
            return True
        index -= 1
    return False


def holding_plain_values(view: TextView, values: Sequence[Interval]) -> list[Interval]:
    """Return the tokens that share a character with any of the values, by a bisection over the merged values.

    Args:
        view: The view of the text.
        values: The values.

    Returns:
        The tokens, in the order of the text.
    """
    merged = union(values)
    starts = [start for start, _ in merged]
    found = []
    for token in view.tokens:
        index = bisect_left(starts, token[1]) - 1
        if index >= 0 and merged[index][1] > token[0]:
            found.append(token)
    return found


def commands_only(view: TextView, region: Sequence[Interval]) -> list[str]:
    """Return the characters of a text with every command that holds no part of a region written as blanks.

    A command is a line together with the lines it continues onto (`TextView.command_start`). The
    line breaks stay, so every kept command keeps its offsets. The region is walked once, sorted by
    start, and a part that lies inside a command already kept is skipped.

    Args:
        view: The view of the text.
        region: The intervals whose commands are kept, sorted by start and apart.

    Returns:
        One character of the text, or a blank, for each offset of the text.
    """
    text = view.text
    kept = [character if character in '\r\n' else ' ' for character in text]
    last_end = -1
    for start, end in region:
        if start < last_end:
            continue
        command_start = view.command_start(start)
        command_end = end
        while True:
            newline = text.find('\n', command_end)
            if newline < 0:
                command_end = len(text)
                break
            if view.command_start(newline + 1) == newline + 1:
                command_end = newline
                break
            command_end = newline + 1
        kept[command_start:command_end] = text[command_start:command_end]
        last_end = command_end
    return kept

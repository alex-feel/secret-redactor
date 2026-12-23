"""Where a token splits into the pieces the rules judge apart.

A token is split at Markdown link syntax (`split_markdown`), at its first assignment separator after an
identifier-like name (`split_assignment`), and a command-line option's dashes are set aside so the option
reads as the assignment of the name after them (`OPTION_DASHES`). Every offset is a code-point offset into
the text, and every interval is half-open.
"""

import re

from secret_redactor._intervals import Interval

_IDENTIFIER = re.compile(r'[A-Za-z_][A-Za-z0-9_.-]*', re.ASCII)
OPTION_DASHES = r'(?<![^\s`"\'])--?(?=[A-Za-z_][A-Za-z0-9_.-]*=)'
"""The dashes of a command-line option written `--name=value`, `-name=value` or `-Dname=value`.

One or two `-` at the start of a token, the start of the text or after whitespace, a quote or a
backtick, before a name and an `=` glued to it. The dashes are no part of the name, so the option
is the assignment `name=value`. A dashed name takes no other separator and no other place, so
`--name: value`, `--name = value`, three dashes, and dashes after `=` or an opening bracket make no
option. `\\s` reads Unicode whitespace, as the token scan does, so a no-break space starts a token
for this reading too.
"""
_OPTION_DASHES = re.compile(OPTION_DASHES)


def split_markdown(text: str, start: int, end: int) -> list[Interval]:
    """Split a token at Markdown link syntax into its labels, targets and remaining text.

    A leading `[` or `(` is dropped, `[label](target)` yields the label and the target, and the
    target ends at the `)` that closes it, so a target may hold balanced parentheses. The text after
    a link is split the same way. A token without link syntax comes back whole, without its
    leading bracket.

    Args:
        text: The text holding the token.
        start: The offset of the token's first character.
        end: The offset just past the token.

    Returns:
        The non-empty pieces, left to right.
    """
    pieces: list[Interval] = []
    position = start
    while position < end:
        if text[position] in '[(':
            position += 1
        middle = text.find('](', position, end)
        if middle < 0:
            pieces.append((position, end))
            break
        pieces.append((position, middle))
        target = middle + 2
        depth = 0
        position = end
        for offset in range(target, end):
            character = text[offset]
            if character == '(':
                depth += 1
            elif character == ')':
                if depth == 0:
                    position = offset
                    break
                depth -= 1
        pieces.append((target, position))
        position += 1
    return [(piece_start, piece_end) for piece_start, piece_end in pieces if piece_start < piece_end]


def option_name_start(text: str, start: int, end: int) -> int:
    """Return where a name starts that may follow the dashes of a command-line option.

    Args:
        text: The text holding the name.
        start: The offset where the name, or the dashes before it, start.
        end: The offset just past the piece the name stands in.

    Returns:
        The offset past one or two dashes at the start of a token that a name and a glued `=`
        follow (`OPTION_DASHES`), as in `--password=` or `-Dpassword=`; otherwise `start`.
    """
    match = _OPTION_DASHES.match(text, start, end)
    return start if match is None else match.end()


def follows_option_dashes(text: str, start: int) -> bool:
    """Tell whether a name starts right after the dashes of a command-line option (`OPTION_DASHES`).

    Args:
        text: The text holding the name.
        start: The offset of the name's first character.

    Returns:
        Whether one or two dashes at the start of a token stand right before `start` and a name and a
        glued `=` follow them.
    """
    return any(option_name_start(text, start - dashes, len(text)) == start for dashes in (1, 2) if start >= dashes)


def split_assignment(text: str, start: int, end: int) -> tuple[Interval, Interval] | None:
    """Split a piece at its first `=` or `:` when an identifier-like name stands before it.

    The name matches `[A-Za-z_][A-Za-z0-9_.-]*` and runs from the start of the piece to the
    separator; `:=` counts as one separator. A piece that opens a token with one or two dashes, a
    name and a glued `=`, a command-line option such as `--password=...` or `-Dpassword=...`
    (`OPTION_DASHES`), is split at that `=`, and its name leaves the dashes out, so the option reads
    as `password=...`. A piece whose dashes do not open a token, as the one after the bracket of
    `(--password=...)` or after the first `=` of `x=--password=...`, opens with no name and is not
    split.

    Args:
        text: The text holding the piece.
        start: The offset of the piece's first character.
        end: The offset just past the piece.

    Returns:
        The name and the value, the value possibly empty, or `None` when the piece does not open
        with an identifier-like name followed by a separator.
    """
    start = option_name_start(text, start, end)
    match = _IDENTIFIER.match(text, start, end)
    if match is None or match.end() == end:
        return None
    separator = match.end()
    if text[separator] == '=':
        value_start = separator + 1
    elif text[separator] == ':':
        value_start = separator + 2 if text.startswith('=', separator + 1, end) else separator + 1
    else:
        return None
    return (start, separator), (value_start, end)

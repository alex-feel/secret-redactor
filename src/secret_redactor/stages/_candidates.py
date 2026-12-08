"""The candidates of the whole-value rules: tokens split at Markdown links and at assignments.

A rule that judges a value by its look alone, such as the entropy rule, scores the tokens of a text
rather than values after a name. A token is split further where people write link syntax and
assignments, so a link's label and its target, or a setting name and its value, are judged apart.

Link syntax is read as people write it. A `](` belongs to a link when an unclosed `[` opens its label
earlier on the same line, in the same token or in an earlier one, because a label of several words
spans several tokens, and a `)` later on the line closes its target. An image link and a link inside
parentheses are links too, and a target may carry a title. A placeholder counts as any number of
opening `[` and closes every `(` still open before it, because a value replaced on a first pass may
have taken the brackets of a link with it, and a second pass must still read the rest as the link it
was. The cost: after a placeholder, a `](` reads as a link even with no `[` before it. The end of a
link's label is a piece of its
own, and a link target is no candidate at all: a relative target is a path in the same document set,
and an absolute one is a URL, which the URL rules judge. A `](` with no link around it splits the
token too, but the token is also scored whole when none of its pieces passes, because generated
passwords hold brackets.

A leading `[` or `(` is set aside as punctuation only when the token holds link syntax or the
bracket's matching closer ends the token, and even then it is taken back when leaving it out would
make the form shorter than the rule's minimum length.
"""

from bisect import bisect_left
from collections.abc import Iterator
from dataclasses import dataclass

from secret_redactor._intervals import Interval
from secret_redactor.stages._text import TextView
from secret_redactor.stages._text import find_url
from secret_redactor.stages._text import split_assignment
from secret_redactor.stages._text import strip_trailing_mark
from secret_redactor.stages._text import trailing_mark_end

__all__ = ['Candidate', 'TokenCandidates', 'link_targets', 'scored_form', 'token_candidates']

_CLOSERS = {'[': ']', '(': ')'}
"""The brackets a candidate sets aside when a token starts with one, with the closer of each."""
_PLACEHOLDER_OPENER = -1
"""The mark a placeholder leaves among the open labels of a line: it opens any number of labels."""


@dataclass(frozen=True, slots=True)
class Candidate:
    """A piece of a token that a whole-value rule scores, with its value when it reads as an assignment.

    Attributes:
        piece: The piece: a token, the end of a link label, or text around link syntax.
        value: The non-empty part after the first `=`, `:` or `:=` when an identifier-like name
            stands before it, otherwise `None`.
    """

    piece: Interval
    value: Interval | None


@dataclass(frozen=True, slots=True)
class TokenCandidates:
    """The candidates of one token.

    Attributes:
        token: The token.
        pieces: The pieces to score, left to right.
        whole: The token as one candidate, to score when no piece passes; set only when the token
            holds `](` with no link around it and no URL.
    """

    token: Interval
    pieces: tuple[Candidate, ...]
    whole: Candidate | None


def link_targets(view: TextView) -> dict[int, int]:
    """Find the link syntax of a text that belongs to a Markdown link.

    Every line holding `](` is read once, left to right: a `]` closes the latest unclosed `[` of
    the line, or matches a placeholder before it, which stays open, and a `)` closes the latest
    unclosed `(`, as a placeholder closes every `(` still open before it.

    Args:
        view: The scanned text.

    Returns:
        The offset of the `]` of every `](` that belongs to a link, with the offset of the `)` that
        closes its target.
    """
    text = view.text
    links: dict[int, int] = {}
    middle = text.find('](')
    while middle >= 0:
        line_start = text.rfind('\n', 0, middle) + 1
        line_end = text.find('\n', middle)
        line_end = len(text) if line_end < 0 else line_end
        _read_line(view, line_start, line_end, links)
        middle = text.find('](', line_end)
    return links


def _read_line(view: TextView, start: int, end: int, links: dict[int, int]) -> None:
    text = view.text
    index = bisect_left(view.placeholders, (start, start))
    holes = {}
    while index < len(view.placeholders) and view.placeholders[index][0] < end:
        holes[view.placeholders[index][0]] = view.placeholders[index][1]
        index += 1
    labels: list[int] = []
    parentheses: list[int] = []
    closes: dict[int, int] = {}
    label_ends: list[int] = []
    position = start
    while position < end:
        hole_end = holes.get(position)
        if hole_end is not None:
            labels.append(_PLACEHOLDER_OPENER)
            closes.update(dict.fromkeys(parentheses, position))
            parentheses.clear()
            position = hole_end
            continue
        character = text[position]
        if character == '[':
            labels.append(position)
        elif character == ']' and labels:
            if labels[-1] != _PLACEHOLDER_OPENER:
                labels.pop()
            if text.startswith('(', position + 1):
                label_ends.append(position)
        elif character == '(':
            parentheses.append(position)
        elif character == ')' and parentheses:
            closes[parentheses.pop()] = position
        position += 1
    for middle in label_ends:
        close = closes.get(middle + 1)
        if close is not None:
            links[middle] = close


def _target_end(text: str, start: int, end: int) -> int:
    """Return where a target that is no link's ends inside its token: at the `)` that closes it, or the token end."""
    depth = 0
    for offset in range(start, end):
        if text[offset] == '(':
            depth += 1
        elif text[offset] == ')':
            if depth == 0:
                return offset
            depth -= 1
    return end


def _pieces(text: str, start: int, end: int, links: dict[int, int]) -> tuple[list[Interval], bool]:
    """Split a token at its link syntax.

    Returns:
        The pieces, each without one leading `[` or `(` except a target that is no link's, and whether
        some `](` of the token belongs to a link.
    """
    pieces: list[Interval] = []
    linked = False
    position = start
    while position < end:
        if text[position] in _CLOSERS:
            position += 1
        middle = text.find('](', position, end)
        if middle < 0:
            pieces.append((position, end))
            break
        pieces.append((position, middle))
        close = links.get(middle)
        if close is not None:
            linked = True
            position = close + 1
            continue
        target_end = _target_end(text, middle + 2, end)
        pieces.append((middle + 2, target_end))
        position = target_end + 1
    return [(piece_start, piece_end) for piece_start, piece_end in pieces if piece_start < piece_end], linked


def _candidate(text: str, start: int, end: int) -> Candidate:
    split = split_assignment(text, start, end)
    value = None if split is None or split[1][0] == split[1][1] else split[1]
    return Candidate((start, end), value)


def token_candidates(view: TextView) -> Iterator[TokenCandidates]:
    """Yield the candidates of every token of a text, left to right.

    A piece holding a URL is no candidate, because each URL component is judged by its position. A
    piece that opens with an identifier-like name and `=`, `:` or `:=` carries the part after the
    separator as its value, so a rule can score the value and the whole piece separately.

    Args:
        view: The scanned text.

    Yields:
        The candidates of each token that has any.
    """
    text = view.text
    links = link_targets(view)
    for start, end in view.tokens:
        pieces, linked = _pieces(text, start, end, links)
        candidates = tuple(_candidate(text, *piece) for piece in pieces if find_url(text, *piece) is None)
        whole = None
        if not linked and text.find('](', start, end) >= 0 and find_url(text, start, end) is None:
            whole = Candidate((start + 1 if text[start] in _CLOSERS else start, end), None)
        if candidates or whole is not None:
            yield TokenCandidates((start, end), candidates, whole)


def _opener_is_punctuation(text: str, start: int, end: int) -> bool:
    """Tell whether the `[` or `(` a token starts with is punctuation rather than part of a value.

    It is punctuation when the token holds link syntax `](`, or when the closer that matches it ends
    the token, not counting one trailing sentence mark or unbalanced closer, as in `(value)` or
    `[value],`. Otherwise, as in a generated password that starts with `(`, it belongs to the value.

    Returns:
        Whether the opener is punctuation.
    """
    if text.find('](', start, end) >= 0:
        return True
    opener = text[start]
    closer = _CLOSERS[opener]
    last = strip_trailing_mark(text, start, end) - 1
    depth = 0
    for offset in range(start + 1, last + 1):
        if text[offset] == opener:
            depth += 1
        elif text[offset] == closer:
            if depth == 0:
                return offset == last
            depth -= 1
    return False


def scored_form(text: str, token: Interval, start: int, end: int, *, min_length: int) -> Interval:
    """Return the form of a candidate that a rule scores.

    The token's leading `[` or `(`, which the candidate leaves out, is taken back in when it is no
    punctuation, and when the form without it would be shorter than `min_length`. The form then
    leaves out one trailing sentence mark or unbalanced closer, unless that makes it shorter than
    `min_length` (`trailing_mark_end`).

    Args:
        text: The text holding the candidate.
        token: The token the candidate belongs to.
        start: The offset of the candidate's first character.
        end: The offset just past the candidate.
        min_length: The shortest form the rule scores.

    Returns:
        The form's interval.
    """
    token_start, token_end = token
    if (
        start == token_start + 1
        and text[token_start] in _CLOSERS
        and (
            not _opener_is_punctuation(text, token_start, token_end)
            or strip_trailing_mark(text, start, end) - start < min_length
        )
    ):
        start = token_start
    return start, trailing_mark_end(text, start, end, min_length=min_length)

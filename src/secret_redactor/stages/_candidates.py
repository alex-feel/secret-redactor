"""The candidates of the whole-value rules: tokens split at Markdown links, at times between bars and at assignments.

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
passwords hold brackets; the whole token carries its value when it opens with an assignment, and a
token of a connection string is never scored whole.

A log line in a common layout joins its time, level, logger and the first word of its message with
bars, so a piece is also cut at every field that is a time of day and that a bar touches, from the
piece's start to a `|`, between two `|` or from a `|` to the piece's end, and the bars go with it; a
level name and its `|` right after a time that opens the piece go too, so the head
`2026-12-22T08:15:02.014Z|ERROR|Northwind.Billing.Scheduler` leaves the logger alone.

A leading `[` or `(` is set aside as punctuation only when the token holds link syntax or the
bracket's matching closer ends the token, not counting one trailing sentence mark or unbalanced
closer before whitespace or the end of the text, and even then it is taken back when leaving it out would
make the form shorter than the rule's minimum length.

A connection string is read one parameter at a time: a piece that is one splits where each
parameter starts, and each parameter gives its value alone, so a host, a port, a database name or
a user name is never part of a candidate with the value next to it. A piece is a connection string
when a `,` in it starts a parameter of the Redis client form, when a `;` in it starts a parameter
whose name has several capitalized words, as `;Initial Catalog=` does, when it continues a name of
several words from the token before it, or when it opens with a parameter name and `=` (or with
the `};` that ends a braced value) and one of these holds: two `;` in it start parameters; one `;`
starts a parameter whose name names a secret, as `;Password=` does; or every boundary of the piece
is a `;` before a name a client library documents, as `;Server=` or `;initial catalog=` is. A
lowercase name of several words counts only by that last clause.
Generated passwords hold `;`, `&`, letters and `=`, so any other piece is read as one value: a
token of two parameters whose second name is neither documented nor secret-naming, or whose first
value holds a `&` that starts a parameter, reads as an assignment whose value runs to the end of the
token, which leaves no part of a value visible; the stage then cuts the plain fields of a run of
`&`-joined fields out of the finding (`stages/_field_runs.py`). Such a piece still splits at a `;`
where a parameter name of several words starts (`starts_spaced_name`), into the text before it and the first word of
the name, because the scan carries that name on to the token that holds its `=`: a candidate that
took the `;` in would leave a redacted text with no name for a second pass to read.

A token that a placeholder borders gives no candidate at all, because no rule reports anything in
such a token (`ClosedTokens`). Neither does a token that would hold the `=` of a parameter name
that runs through a placeholder (`equals_behind_replaced_text`): the name may have gone on behind
the replaced text, in which case the first pass read the token as a parameter of the connection
string and scored its values one at a time, or it did not, and the redacted text cannot tell which.
That ambiguity outranks whatever the scan carries over from the token before. The other rules read
such a token the same on both passes, so a named value in it is still found.
"""

import re
from bisect import bisect_left
from collections.abc import Iterator
from dataclasses import dataclass

from secret_redactor._intervals import Interval
from secret_redactor.stages._assignments import option_inner_name
from secret_redactor.stages._closed_tokens import ClosedTokens
from secret_redactor.stages._connection import PASSWORD_PARAMETER
from secret_redactor.stages._connection import closing_semicolon_end
from secret_redactor.stages._connection import equals_behind_replaced_text
from secret_redactor.stages._connection import starts_capitalized_spaced_name
from secret_redactor.stages._connection import starts_documented_parameter
from secret_redactor.stages._connection import starts_spaced_name
from secret_redactor.stages._marks import strip_trailing_mark
from secret_redactor.stages._marks import strip_trailing_marks
from secret_redactor.stages._marks import trailing_mark_end
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._paths import password_name_before_path
from secret_redactor.stages._setting_names import secret_name_kind
from secret_redactor.stages._text import TextView
from secret_redactor.stages._token_splits import follows_option_dashes
from secret_redactor.stages._token_splits import split_assignment
from secret_redactor.stages._urls import find_url

__all__ = ['Candidate', 'TokenCandidates', 'link_targets', 'read_candidate', 'scored_form', 'token_candidates']

_CLOSERS = {'[': ']', '(': ')'}
"""The brackets a candidate sets aside when a token starts with one, with the closer of each."""
_PLACEHOLDER_OPENER = -1
"""The mark a placeholder leaves among the open labels of a line: it opens any number of labels."""
_FIRST_PARAMETER = re.compile(r'[A-Za-z_][A-Za-z0-9_.-]*(?:=|\};)', re.ASCII)
"""How a token of a connection string opens: a parameter name and `=`, or the end of a braced value and `;`."""
_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_.-]*(?==)', re.ASCII)
_LOG_TIME = re.compile(
    r'(?:[0-9]{4}-[0-9]{2}-[0-9]{2}T)?(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]'
    r'(?:[.,][0-9]{1,9})?(?:Z|[+-][0-9]{2}:?[0-9]{2})?',
    re.ASCII,
)
"""A time of day as a log line writes it: an optional date and `T`, the time with seconds, an optional fraction of 1
to 9 digits and an optional zone."""
_LOG_LEVEL = re.compile(r'(?i:trace|debug|info|warn|warning|error|fatal|critical)[|]', re.ASCII)
"""A level name and the `|` after it, as the head of a log line writes them after the time."""


@dataclass(frozen=True, slots=True)
class Candidate:
    """A piece of a token that a whole-value rule scores, with its value when it reads as an assignment.

    Attributes:
        piece: The piece: a token, the end of a link label, text around link syntax, or a part of one of
            these that is left once its time fields between bars are cut out (`_after_log_time`).
        value: The part after the first `=`, `:` or `:=` when an identifier-like name stands
            before it and that part is not empty, otherwise `None`.
        name_end: Where the name ends, the offset of its separator, when the piece is such a name and
            its separator with nothing after them but `=` signs and the punctuation a sentence puts
            after a value, one unbalanced closer and one sentence mark in either order before
            whitespace or the end of the text, as `NAME=`, `Pwd=;`, `QUJD==` and `QUJD==).` are;
            otherwise `None`. A parameter value of a connection
            string is a value already, so it never has one.
    """

    piece: Interval
    value: Interval | None
    name_end: int | None = None

    @property
    def empty_value(self) -> bool:
        """Whether the piece is a name and its separator with an empty value (`name_end`)."""
        return self.name_end is not None


@dataclass(frozen=True, slots=True)
class TokenCandidates:
    """The candidates of one token.

    Attributes:
        token: The token.
        pieces: The pieces to score, left to right; a parameter value of a connection string is a
            piece of its own.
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
        The pieces, each without one leading `[` or `(` except a target that is no link's, cut at the
        time fields between bars too (`_after_log_time`), and whether some `](` of the token belongs
        to a link.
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
    found = [(piece_start, piece_end) for piece_start, piece_end in pieces if piece_start < piece_end]
    found = [part for piece in found for part in _after_log_time(text, *piece)]
    return found, linked


def _after_log_time(text: str, start: int, end: int) -> list[Interval]:
    """Cut a piece at the fields between bars that are a time of day, as the fields of a log line are.

    A field is the text between two bars, or between the piece's start or end and a bar. A field that
    is a time (`_LOG_TIME`) and that a bar touches is cut out with its bars: a field that opens the
    piece with the bar after it, a field that ends the piece with the bar before it, and a field
    between two bars with both, which leaves the text before and the text after as two parts. A piece
    that is a time and nothing else is not cut. A level name and its bar right after a time that
    opens the piece are cut out with it (`_LOG_LEVEL`), so `HH:mm:ss.ffff|LEVEL|Logger` gives the
    logger alone.

    Returns:
        The text between the cut fields, left to right, without empty parts.
    """
    parts: list[Interval] = []
    position = start
    field_start = start
    while field_start <= end:
        bar = text.find('|', field_start, end)
        field_end = end if bar < 0 else bar
        time = _LOG_TIME.fullmatch(text, field_start, field_end)
        if time is not None and (bar >= 0 or field_start > start):
            parts.append((position, field_start - 1 if field_start > start else start))
            position = field_end + 1
            if field_start == start and bar >= 0:
                level = _LOG_LEVEL.match(text, position, end)
                position = position if level is None else level.end()
        if bar < 0:
            break
        field_start = max(bar + 1, position)
    parts.append((position, end))
    return [(part_start, part_end) for part_start, part_end in parts if part_start < part_end]


def read_candidate(text: str, start: int, end: int) -> Candidate:
    """Read a piece as a candidate, with its value when it opens with an assignment.

    A piece that opens a token with the dashes of a command-line option, as `--password=` and
    `-Dpassword=` do, opens with the assignment of the name after the dashes (`split_assignment`),
    and an option whose value opens with an inner name that names a secret, as
    `--from-literal=password=` does, is read from that inner name (`option_inner_name`), so the
    piece is `password=VALUE` and the option stays outside it.
    A connection-string password parameter, as `password=` is in the libpq form or alone, ends its
    value where a connection-string value ends: the `;` that closes the string is no part of the
    value or of the piece. A `pwd=` or `password=` whose value is a path, as the working directory of
    an `env` dump is, is no such parameter (`password_name_before_path`), and for where its value
    ends neither is the name of an option, `--password=` (`follows_option_dashes`), whose value takes
    the shared value end. A value that holds nothing
    but `=` signs, not counting the punctuation a sentence puts after it (one unbalanced closer and
    one sentence mark, in either order, before whitespace or the end of the text,
    `strip_trailing_marks`), is empty, as the value of `NAME=`, `Pwd=;`, the padded encoding
    `QUJD==` and `QUJD==).` is: the piece is a name and its separator, or an encoded body and its
    padding. A piece that a closing quote or backtick ends keeps that punctuation, so `QUJD==.` in
    quotes is no padded encoding.

    Returns:
        The candidate.
    """
    split = split_assignment(text, start, end)
    if split is not None and split[1][0] == split[0][1] + 1:
        inner = option_inner_name(text, split[0][1])
        if inner is not None:
            start = inner[0]
            split = split_assignment(text, start, end)
    if split is None:
        return Candidate((start, end), None)
    value_start, value_end = split[1]
    parameter = PASSWORD_PARAMETER.match(text, split[0][0], value_start)
    if parameter is not None and not follows_option_dashes(text, split[0][0]):
        closed_end = closing_semicolon_end(text, value_start, value_end)
        if not password_name_before_path(text, parameter.span(), (value_start, closed_end)):
            value_end = closed_end
            end = min(end, value_end)
    if not text[value_start : strip_trailing_marks(text, value_start, value_end)].strip('='):
        return Candidate((start, end), None, name_end=split[0][1])
    return Candidate((start, end), (value_start, value_end))


def _connection_boundaries(
    view: TextView, start: int, end: int, naming_words: NamingWords, *, continued: bool
) -> list[int] | None:
    """Return where the parameters of a piece start, when the piece is a connection string.

    A piece that continues a parameter name of several words from the token before it, as `ID=app`
    does in `;User ID=app`, belongs to that connection string whatever it holds.

    Returns:
        The offsets of the `;`, `&` and `,` outside URLs that start a parameter, or `None` when the
        piece is no connection string.
    """
    text = view.text
    boundaries: list[int] = []
    boundary = view.parameter_boundary(start, end)
    while boundary is not None:
        if view.url_containing(boundary) is None:
            boundaries.append(boundary)
        boundary = view.parameter_boundary(boundary + 1, end)
    commas = any(text[offset] == ',' for offset in boundaries)
    spaced = any(starts_capitalized_spaced_name(text, offset) for offset in boundaries)
    if continued or commas or spaced:
        return boundaries
    if _FIRST_PARAMETER.match(text, start, end) is None:
        return None
    semicolons = sum(text[offset] == ';' and not starts_spaced_name(text, offset) for offset in boundaries)
    if semicolons >= 2 or (semicolons == 1 and any(_names_secret(text, offset + 1, naming_words) for offset in boundaries)):
        return boundaries
    if boundaries and all(text[offset] == ';' and starts_documented_parameter(text, offset + 1) for offset in boundaries):
        return boundaries
    return None


def _names_secret(text: str, start: int, naming_words: NamingWords) -> bool:
    """Tell whether the parameter whose name starts at an offset names a secret, as `Password=` does.

    Returns:
        Whether the name names a secret with the naming words given.
    """
    name = _NAME.match(text, start)
    return name is not None and secret_name_kind(naming_words, name.group()) is not None


def _piece_candidates(
    view: TextView, start: int, end: int, naming_words: NamingWords, *, continued: bool
) -> tuple[Candidate, ...]:
    """Return the candidates of a piece: the piece itself, or the parameter values of a connection string.

    A piece that is no connection string splits where a parameter name of several words starts, as
    `VALUE;data source=` does, into ordinary pieces: the text before the `;` and the first word of
    the name, because the scan carries that name on to the token that holds its `=`.
    """
    text = view.text
    boundaries = _connection_boundaries(view, start, end, naming_words, continued=continued)
    if boundaries is None:
        spaced_name = view.spaced_name_start(start, end)
        parts = [(start, end)] if spaced_name is None else [(start, spaced_name), (spaced_name + 1, end)]
        return tuple(
            read_candidate(text, part_start, part_end)
            for part_start, part_end in parts
            if part_start < part_end and find_url(text, part_start, part_end) is None
        )
    candidates: list[Candidate] = []
    for part_start, part_end in zip([start, *(offset + 1 for offset in boundaries)], [*boundaries, end], strict=True):
        if find_url(text, part_start, part_end) is not None:
            continue
        split = split_assignment(text, part_start, part_end)
        value_start, value_end = (part_start, part_end) if split is None else split[1]
        value_end = closing_semicolon_end(text, value_start, value_end)
        if value_start < value_end:
            candidates.append(Candidate((value_start, value_end), None))
    return tuple(candidates)


def _whole(view: TextView, start: int, end: int, naming_words: NamingWords, *, continued: bool) -> Candidate | None:
    """Return a token holding `](` with no link around it as one candidate, when it is no connection string.

    The candidate carries its value when the token opens with an assignment, so a rule judges the
    value by itself and never masks a name with it. It ends before a `;` at which a parameter name
    of several words starts, as every piece does; such a `;` and the first word of the name close
    their token, so the `](` stands before it.

    Returns:
        The candidate, or `None` for a token of a connection string.
    """
    if _connection_boundaries(view, start, end, naming_words, continued=continued) is not None:
        return None
    spaced_name = view.spaced_name_start(start, end)
    return read_candidate(view.text, start, end if spaced_name is None else spaced_name)


def _continues_a_name(view: TextView, start: int, end: int, *, continued: bool) -> bool:
    """Tell whether the token after this one continues a parameter name of several words.

    It does when a `;` in this token starts such a name (`starts_spaced_name`), or when this token
    itself continues one and holds no `=`, as the middle word of `;Persist Security Info=` does.

    Returns:
        Whether the next token continues a parameter name.
    """
    if continued and view.text.find('=', start, end) < 0:
        return True
    return view.spaced_name_start(start, end) is not None


def _equals_through_placeholders(view: TextView, closed: ClosedTokens) -> list[int]:
    """Find the `=` signs that parameter names running into placeholders could reach behind them.

    A `;` whose following words run into a placeholder may have started a name that went on behind
    the replaced text to a word and its `=` (`equals_behind_replaced_text`). The token holding that
    `=` was a parameter of the connection string on the first pass, so its values were scored one at a
    time, or it was not, and the redacted text cannot tell which.

    Returns:
        The offsets of the `=` signs, sorted.
    """
    replaced = dict(view.placeholders)
    found = (equals_behind_replaced_text(view.text, start, cut, replaced) for start, cut in closed.name_runs)
    return sorted(offset for offset in found if offset is not None)


def _holds_any(offsets: list[int], start: int, end: int) -> bool:
    index = bisect_left(offsets, start)
    return index < len(offsets) and offsets[index] < end


def _through_stand_in(view: TextView, candidate: Candidate) -> Candidate | None:
    """Read a candidate against the stand-ins that span tokens.

    The candidate's value, or the piece when it has none, opens such a stand-in when
    `TextView.stand_in_end` finds one at its start. The candidate then ends where the stand-in does,
    and a stand-in that holds a placeholder gives no candidate, because what a first pass replaced
    in it was reported already. Any other candidate keeps clear of the brackets of a stand-in
    (`TextView.stand_in_bound`).

    Returns:
        The candidate as read, or `None` when it gives none.
    """
    start = candidate.piece[0] if candidate.value is None else candidate.value[0]
    stand_in = view.stand_in_end(start)
    if stand_in is None:
        piece_start, piece_end = candidate.piece
        end = view.stand_in_bound(piece_start, piece_end)
        if end == piece_end:
            return candidate
        if candidate.value is None or candidate.value[0] >= end:
            return Candidate((piece_start, end), None) if piece_start < end else None
        return Candidate((piece_start, end), (candidate.value[0], end))
    if view.overlaps_placeholder(start, stand_in):
        return None
    value = None if candidate.value is None else (start, stand_in)
    return Candidate((candidate.piece[0], stand_in), value)


def token_candidates(
    view: TextView, naming_words: NamingWords, *, closed: ClosedTokens | None = None
) -> Iterator[TokenCandidates]:
    """Yield the candidates of every token of a text, left to right.

    A piece is also cut at a time of day that stands between bars or between a bar and an edge of the
    piece, together with its bars, and with a level name and its bar after a leading time
    (`_after_log_time`). A piece holding a URL is no candidate, because each URL component is judged by its position. A
    piece that opens with an identifier-like name and `=`, `:` or `:=` carries the part after the
    separator as its value, so a rule can score the value and the whole piece separately. A piece
    that is a connection string gives the value of each of its parameters as a piece of its own,
    without the `;` that closes the connection string, and a parameter whose value is a URL gives
    nothing. A `password=` or `pwd=` piece, as in the libpq form or alone, leaves out that `;` too,
    so every rule ends its value where `UrlCredentials` does. A candidate that opens with a stand-in
    that spans tokens, as `<your api key>` does, runs to its closing bracket on the same line
    (`TextView.stand_in_end`), so it is tested whole. The other tokens inside a shell command
    substitution give their candidates up to its closing parenthesis, so a value written in the
    command is still scored, and the rest of the token that holds that parenthesis gives none. The
    tokens inside a stand-in that hides what it holds (`TextView.hiding_stand_in`) give no candidate,
    and the rest of a token that such a stand-in closes inside is read as a token of its own. A token that
    a placeholder borders gives no candidate (`ClosedTokens`), though a parameter name of several
    words that starts in it still carries the connection string to the token after it, and neither
    does a token that would hold the `=` of a parameter name running through a placeholder, whatever
    the token before it carries over.

    Args:
        view: The scanned text.
        naming_words: The naming words that tell a parameter whose name names a secret.
        closed: The closed regions of the same view, when the caller has found them already;
            found here when omitted.

    Yields:
        The candidates of each token that has any.
    """
    text = view.text
    links = link_targets(view)
    closed = ClosedTokens(view) if closed is None else closed
    ambiguous = _equals_through_placeholders(view, closed)
    continued = False
    for token_start, end in view.tokens:
        around = view.hiding_stand_in(token_start)
        start = token_start if around is None or around[0] == token_start else max(token_start, around[1])
        if start >= end or not closed.is_open(start, end) or _holds_any(ambiguous, start, end):
            continued = _continues_a_name(view, start, end, continued=continued)
            continue
        pieces, linked = _pieces(text, start, end, links)
        candidates: list[Candidate] = []
        for index, piece in enumerate(pieces):
            for found in _piece_candidates(view, *piece, naming_words, continued=continued and index == 0):
                candidate = _through_stand_in(view, found)
                if candidate is not None:
                    candidates.append(candidate)
        whole = None
        if not linked and text.find('](', start, end) >= 0 and find_url(text, start, end) is None:
            whole = _whole(view, start + 1 if text[start] in _CLOSERS else start, end, naming_words, continued=continued)
        continued = _continues_a_name(view, start, end, continued=continued)
        if candidates or whole is not None:
            yield TokenCandidates((start, end), tuple(candidates), whole)


def _opener_is_punctuation(text: str, start: int, end: int) -> bool:
    """Tell whether the `[` or `(` a token starts with is punctuation rather than part of a value.

    It is punctuation when the token holds link syntax `](`, or when the closer that matches it ends
    the token, not counting one trailing sentence mark or unbalanced closer before whitespace or the
    end of the text (`strip_trailing_mark`), as in `(value)` or `[value],`. Otherwise, as in a
    generated password that starts with `(`, it belongs to the value.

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

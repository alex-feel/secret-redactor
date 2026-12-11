"""Text scanning that the built-in deterministic stages share.

`TextView` prepares one text for the rule scans in a single linear pass: it finds the placeholders
already in the text, splits the text into tokens, finds the URLs and indexes the positions that
value lookups need, so every later lookup costs a binary search instead of a rescan; the URLs are
read by `urls_in_piece`. The free functions split a token further (Markdown links, assignments),
test a value against the shapes that are no secret, strip a trailing sentence mark and score a
value's Shannon entropy.

Every offset is a code-point offset into the text, and every interval `(start, end)` is half-open.
Recognized placeholders are hard delimiters throughout: no token, URL or value reaches into one.
The one exception is `urls_behind_password_placeholders`, a reading for the allowlist alone that
reads a URL whose userinfo password is a placeholder as the raw URL.
"""

import math
import re
import unicodedata
from bisect import bisect_left
from bisect import bisect_right
from collections import Counter
from collections.abc import Iterator

from secret_redactor._intervals import Interval
from secret_redactor._intervals import union
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor.stages import _connection
from secret_redactor.stages._anchors import in_cut_token
from secret_redactor.stages._inert import find_stand_ins
from secret_redactor.stages._inert import is_inert
from secret_redactor.stages._key_blocks import find_blocks
from secret_redactor.stages._marks import strip_trailing_mark
from secret_redactor.stages._urls import Url
from secret_redactor.stages._urls import placeholders_between_colon_and_at
from secret_redactor.stages._urls import starts_url
from secret_redactor.stages._urls import urls_in_piece
from secret_redactor.stages._urls import write_as_passwords

_TOKEN = re.compile(r'[^\s`"\']+')
"""A token: a maximal run of characters other than whitespace, backticks and quotes."""

_QUOTES = '`"\''
_IDENTIFIER = re.compile(r'[A-Za-z_][A-Za-z0-9_.-]*', re.ASCII)
_FLAG = re.compile(r'--?[A-Za-z](?:[A-Za-z]|-(?=[A-Za-z]))*(?:=|\Z)', re.ASCII)
"""A command-line flag: `-` or `--`, then letters joined by single `-`, then `=` or the end of the value."""
_PATH_START = re.compile(r'\.{0,2}/|~/|[A-Za-z]:[\\/]', re.ASCII)
"""The start of a path: `/`, `./`, `../` or `~/`, or an ASCII drive letter, `:` and `\\` or `/`, as in `C:\\`."""
_OUTSIDE_POSIX_PATH = re.compile(r'[^\w./-]')
"""A character outside a POSIX path's rest, which holds letters and digits of any alphabet, `_`, `.`, `-` and `/`."""
_OUTSIDE_DRIVE_PATH = re.compile(r'[^\w.\\/-]')
"""A character outside a drive path's rest, which holds letters and digits of any alphabet, `_`, `.`, `-`, `\\` and `/`."""
_PATH_PASSWORD_NAME = re.compile(r'(?:password|pwd)=', re.ASCII | re.IGNORECASE)
"""The password parameter names that a path after them turns into no password parameter (`password_name_before_path`)."""
_LETTER_WORDS = re.compile(r'[^\W\d_](?:[^\W\d_]|[-_.](?=[^\W\d_]))*')
"""Letters joined by single `-`, `_` or `.`; Unicode letters, so a word in any alphabet is a word."""

_STAND_IN_OPENERS = frozenset('=:`"\'')
"""The characters a value may follow besides whitespace: quotes, a backtick and the separators `=` and `:`."""


def is_word(text: str, start: int, end: int) -> bool:
    """Tell whether a value is made only of letters joined by `-`, `_` or `.`, as a name is.

    The letters may be of any alphabet, so `app`, `svc-orders` and `админ` are words, while a value
    holding a digit, two marks in a row or a mark at either end is none.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the whole value is such a word.
    """
    return _LETTER_WORDS.fullmatch(text, start, end) is not None


def is_path(text: str, start: int, end: int) -> bool:
    """Tell whether a value is a path, by the path clause of the value-shape test.

    A path starts with `/`, `./`, `../` or `~/` and holds only letters, digits, `.`, `_`, `-` and
    `/`, or it is a Windows drive path: an ASCII letter, `:`, then `\\` or `/`, then only letters,
    digits, `.`, `_`, `-`, `\\` and `/`, as in `C:\\Users\\me\\keys\\sa.json`. The letters and digits
    after that start may be of any alphabet, so `/home/иван/keys/sa.json` is a path, and a letter
    written as a base letter and combining marks, as macOS writes `й` and `ё` in file names, counts
    as that letter. A network share (`\\\\server\\share`) and a relative path (`keys/sa.json`) are
    no paths, because a random secret can have their shape. The clause tests the whole value, never
    its first character alone, because a generated password may start with `/`.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the whole value is such a path.
    """
    head = _PATH_START.match(text, start, end)
    if head is None:
        return False
    other = _OUTSIDE_POSIX_PATH if text[start] in './~' else _OUTSIDE_DRIVE_PATH
    position = head.end()
    while (found := other.search(text, position, end)) is not None:
        position = found.start()
        if not (_is_combining_mark(text[position]) and _ends_a_letter(text, position)):
            return False
        position += 1
    return True


def _is_combining_mark(character: str) -> bool:
    return unicodedata.category(character).startswith('M')


def _ends_a_letter(text: str, position: int) -> bool:
    """Tell whether a letter, with any combining marks after it, ends right before an offset.

    Returns:
        Whether the character before the offset, past any combining marks, is a letter.
    """
    while position > 0 and _is_combining_mark(text[position - 1]):
        position -= 1
    return position > 0 and text[position - 1].isalpha()


def password_name_before_path(text: str, name: Interval, value: Interval) -> bool:
    """Tell whether a `pwd=` or `password=` name stands before a value that is a path, which makes it no password parameter.

    A pasted `env` or `printenv` dump holds the shell's working directory as `PWD=/home/runner/work/app`,
    so a token that starts with such a name, in any letter case, and whose whole value is a path
    (`is_path`) is read as that setting and not as a connection-string password. A caller asks only
    at the start of a token: a `pwd=` or `password=` parameter after a `;` keeps its reading whatever
    its value.

    Args:
        text: The text holding the name and the value.
        name: The name and its `=`, as `PWD=`.
        value: The value, without the quotes around it.

    Returns:
        Whether the name is `pwd=` or `password=` and the whole value is a path.
    """
    return _PATH_PASSWORD_NAME.fullmatch(text, *name) is not None and is_path(text, *value)


def shannon_entropy(value: str) -> float:
    """Return the Shannon entropy of a value in bits per character.

    Args:
        value: The value to score.

    Returns:
        The entropy of the value's character distribution; 0.0 for an empty value.
    """
    if not value:
        return 0.0
    length = len(value)
    return -sum(count / length * math.log2(count / length) for count in Counter(value).values())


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


def split_assignment(text: str, start: int, end: int) -> tuple[Interval, Interval] | None:
    """Split a piece at its first `=` or `:` when an identifier-like name stands before it.

    The name matches `[A-Za-z_][A-Za-z0-9_.-]*` and runs from the start of the piece to the
    separator; `:=` counts as one separator.

    Args:
        text: The text holding the piece.
        start: The offset of the piece's first character.
        end: The offset just past the piece.

    Returns:
        The name and the value, the value possibly empty, or `None` when the piece does not open
        with an identifier-like name followed by a separator.
    """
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


def _positions_of(text: str, character: str) -> list[int]:
    positions: list[int] = []
    found = text.find(character)
    while found >= 0:
        positions.append(found)
        found = text.find(character, found + 1)
    return positions


def _placeholders_as_words(text: str, placeholders: tuple[Interval, ...]) -> str:
    """Return the text with every placeholder written as a run of letters of the same length."""
    if not placeholders:
        return text
    parts: list[str] = []
    position = 0
    for start, end in placeholders:
        parts += (text[position:start], 'x' * (end - start))
        position = end
    parts.append(text[position:])
    return ''.join(parts)


def _may_open_value(text: str, start: int, placeholder_ends: frozenset[int]) -> bool:
    """Tell whether a value can start at an offset.

    Returns:
        Whether the offset is the start of the text or follows whitespace, a quote, a backtick, `=`,
        `:` or a placeholder.
    """
    return start == 0 or text[start - 1].isspace() or text[start - 1] in _STAND_IN_OPENERS or start in placeholder_ends


def _continues(text: str, newline: int) -> bool:
    before = newline - 1 if newline > 0 and text[newline - 1] == '\r' else newline
    return before > 0 and text[before - 1] == '\\'


class TextView:
    """One text prepared for the rule scans.

    Building a view costs one linear pass over the text; every lookup afterwards is a binary search.
    A view is immutable and belongs to one call of one stage.

    Attributes:
        text: The text.
        placeholders: The recognized placeholders, sorted and never overlapping.
        tokens: The tokens: maximal runs of characters other than whitespace, backticks, quotes and
            placeholder characters, sorted.
        urls: The URLs of every token piece (`split_markdown`), sorted, as `urls_in_piece` reads
            them: a URL runs to the end of its item in a list of URLs, which a `;` or `,` that a
            URL start follows ends unless it stands in a query or fragment that a later `&name=` of
            the piece continues, or to the end of the piece, or to a `;` before it at which a
            parameter name of several words starts (`value_end`); a URL that is a connection-string
            parameter value ends where the next parameter starts (`url_value_end`).
        key_blocks: The private key blocks a rule may report, merged and sorted: every block
            (`find_blocks`) whose BEGIN line stands in no token that a placeholder borders
            (`in_cut_token`).
        stand_ins: The stand-ins that span tokens, sorted: every stand-in of a form that may hold
            a character that ends a token (`find_stand_ins`: a name in angle brackets, as in
            `<your api key>`, or a reference in double braces, as in `{{ secrets.token }}`, which
            may hold spaces, or a Python environment lookup, as in `os.environ['DB_PASSWORD']`,
            whose key may hold quotes) that opens where a value can,
            at the start of the text or after whitespace, a quote, a backtick, `=`, `:` or a
            placeholder, and closes on its line past the run of token characters it opens. A
            placeholder counts as a word of a stand-in, so a stand-in whose inner word a first pass
            replaced is the same stand-in on a second pass, and a stand-in that a first pass left
            glued to a placeholder still opens there. A bracket glued to other characters, as inside a
            password that holds `<`, opens none, so a finding that takes it in never takes away a
            stand-in that the first pass read.
    """

    __slots__ = (
        '_boundaries',
        '_command_breaks',
        '_newlines',
        '_placeholder_ends',
        '_placeholder_starts',
        '_quotes',
        '_spaced_names',
        '_stand_in_closers',
        '_stand_in_starts',
        '_stops',
        '_url_starts',
        'key_blocks',
        'placeholders',
        'stand_ins',
        'text',
        'tokens',
        'urls',
    )

    def __init__(self, text: str, placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER) -> None:
        """Scan a text.

        Args:
            text: The text to scan.
            placeholder: The placeholder form whose placeholders are hard delimiters.
        """
        self.text = text
        self.placeholders: tuple[Interval, ...] = tuple((start, end) for start, end, _, _ in placeholder.finditer(text))
        self._placeholder_starts = [start for start, _ in self.placeholders]
        self._placeholder_ends = [end for _, end in self.placeholders]
        self._stops = [match.start() for match in re.finditer(r'[\s`"\']', text)]
        self._newlines = _positions_of(text, '\n')
        self._quotes = {quote: _positions_of(text, quote) for quote in _QUOTES}
        self._boundaries = _connection.parameter_boundaries(text)
        self._spaced_names = [offset for offset in self._boundaries if _connection.starts_spaced_name(text, offset)]
        self.tokens: tuple[Interval, ...] = tuple(self._scan_tokens())
        placeholder_ends = frozenset(self._placeholder_ends)
        stand_ins = [
            (start, end, closer)
            for start, end, closer in find_stand_ins(_placeholders_as_words(text, self.placeholders))
            if end > self.token_end(start) and _may_open_value(text, start, placeholder_ends)
        ]
        self.stand_ins: tuple[Interval, ...] = tuple((start, end) for start, end, _ in stand_ins)
        self._stand_in_starts = [start for start, _, _ in stand_ins]
        self._stand_in_closers = [closer for _, _, closer in stand_ins]
        self.key_blocks: tuple[Interval, ...] = tuple(
            union(block for block in find_blocks(text) if not in_cut_token(self, block[0]))
        )
        self._command_breaks = self._scan_command_breaks()
        self.urls: tuple[Url, ...] = tuple(self._scan_urls())
        self._url_starts = [url.start for url in self.urls]

    def _scan_tokens(self) -> Iterator[Interval]:
        placeholders = self.placeholders
        index = 0
        for match in _TOKEN.finditer(self.text):
            start, end = match.span()
            while index < len(placeholders) and placeholders[index][1] <= start:
                index += 1
            cursor = index
            while cursor < len(placeholders) and placeholders[cursor][0] < end:
                cut_start, cut_end = placeholders[cursor]
                if start < cut_start:
                    yield start, cut_start
                start = max(start, cut_end)
                cursor += 1
            if start < end:
                yield start, end

    def _scan_urls(self) -> Iterator[Url]:
        text = self.text
        for token_start, token_end in self.tokens:
            if text.find('://', token_start, token_end) < 0:
                continue
            for piece_start, piece_end in split_markdown(text, token_start, token_end):
                spaced_name = self.spaced_name_start(piece_start, piece_end)
                yield from urls_in_piece(text, piece_start, piece_end if spaced_name is None else spaced_name)

    def _scan_command_breaks(self) -> list[int]:
        starts = [start for start, _ in self.key_blocks]
        breaks: list[int] = []
        for newline in self._newlines:
            index = bisect_right(starts, newline) - 1
            if (index < 0 or self.key_blocks[index][1] <= newline) and not _continues(self.text, newline):
                breaks.append(newline)
        return breaks

    def _in_placeholder(self, offset: int) -> bool:
        index = bisect_right(self._placeholder_starts, offset) - 1
        return index >= 0 and self._placeholder_ends[index] > offset

    def _next_placeholder_start(self, offset: int) -> int:
        index = bisect_left(self._placeholder_starts, offset)
        return self._placeholder_starts[index] if index < len(self._placeholder_starts) else len(self.text)

    def token_end(self, offset: int) -> int:
        """Return where the run of token characters starting at an offset ends.

        Args:
            offset: Any offset into the text, or its length.

        Returns:
            The offset of the next whitespace, backtick, quote or placeholder character at or after
            `offset`, or the length of the text; `offset` itself when it is such a character.
        """
        if self._in_placeholder(offset):
            return offset
        index = bisect_left(self._stops, offset)
        stop = self._stops[index] if index < len(self._stops) else len(self.text)
        return min(stop, self._next_placeholder_start(offset))

    def spaced_name_start(self, start: int, end: int) -> int | None:
        """Return the first `;` in a range at which a parameter name of several words starts (`starts_spaced_name`).

        Args:
            start: The range's start.
            end: The range's end.

        Returns:
            The offset of the `;`, or `None` when the range holds none.
        """
        index = bisect_left(self._spaced_names, start)
        if index < len(self._spaced_names) and self._spaced_names[index] < end:
            return self._spaced_names[index]
        return None

    def stand_in_end(self, start: int) -> int | None:
        """Return where a stand-in that spans tokens ends, when one opens at an offset (`stand_ins`).

        Args:
            start: The offset where a value starts.

        Returns:
            The offset just past the closing bracket, or `None` when no such stand-in opens at `start`.
        """
        index = bisect_left(self._stand_in_starts, start)
        if index < len(self.stand_ins) and self._stand_in_starts[index] == start:
            return self.stand_ins[index][1]
        return None

    def stand_in_at(self, offset: int) -> Interval | None:
        """Return the stand-in that spans tokens and holds the character at an offset (`stand_ins`).

        Args:
            offset: An offset into the text.

        Returns:
            The stand-in's interval, or `None` when no stand-in holds the character.
        """
        index = bisect_right(self._stand_in_starts, offset) - 1
        if index >= 0 and self.stand_ins[index][1] > offset:
            return self.stand_ins[index]
        return None

    def stand_in_bound(self, start: int, end: int) -> int:
        """Return where a value that does not open with a stand-in that spans tokens must end to keep clear of one.

        Such a value ends before the opening bracket of a stand-in that opens inside it (`stand_ins`),
        and a value that starts inside a stand-in ends before its closing bracket, so no finding takes
        a bracket of a stand-in and a second pass reads the same stand-in as the first.

        Args:
            start: The offset of the value's first character.
            end: The offset just past the value as read so far.

        Returns:
            `end`, or the earlier offset where the value must end.
        """
        index = bisect_right(self._stand_in_starts, start)
        if index < len(self.stand_ins) and self._stand_in_starts[index] < end:
            end = self._stand_in_starts[index]
        around = bisect_right(self._stand_in_starts, start) - 1
        if around >= 0 and self._stand_in_starts[around] < start < self.stand_ins[around][1]:
            end = min(end, max(start, self._stand_in_closers[around]))
        return end

    def value_end(self, offset: int) -> int:
        """Return where an unquoted value that starts at an offset ends.

        The value runs to the end of its run of token characters (`token_end`), or to a `;` before it
        at which a parameter name of several words starts (`starts_spaced_name`), whichever comes
        first. The reading of a connection string carries such a name on to the token that holds its
        `=`, so no value takes the `;` and the first word of the name in, inside a connection string
        or outside one, and a redacted text keeps the name for every later reading. A value that
        opens with a stand-in that spans tokens runs to its closing bracket instead (`stand_in_end`),
        and any other value keeps clear of the brackets of such a stand-in (`stand_in_bound`).

        Args:
            offset: Any offset into the text, or its length.

        Returns:
            The offset just past the value.
        """
        stand_in = self.stand_in_end(offset)
        if stand_in is not None:
            return stand_in
        end = self.token_end(offset)
        spaced_name = self.spaced_name_start(offset, end)
        return self.stand_in_bound(offset, end if spaced_name is None else spaced_name)

    def command_start(self, offset: int) -> int:
        """Return where the shell command holding an offset starts.

        A command is a line together with the lines it continues onto: a line that ends in `\\`
        right before its `\\n` or `\\r\\n` continues onto the next one, as in a pasted multi-line
        shell command. A private key block in `key_blocks` counts as one line, so text after its
        last line belongs to the command its first line is part of, as it does once the block's
        placeholder replaces it.

        Args:
            offset: Any offset into the text, or its length.

        Returns:
            The offset just past the last line break before `offset` that ends a command, or 0.
        """
        index = bisect_left(self._command_breaks, offset)
        return self._command_breaks[index - 1] + 1 if index > 0 else 0

    def touches_placeholder(self, start: int, end: int) -> bool:
        """Tell whether an interval overlaps or directly borders a placeholder.

        Args:
            start: The interval's start.
            end: The interval's end.

        Returns:
            Whether some placeholder overlaps `[start, end)` or ends at `start` or starts at `end`.
        """
        index = bisect_left(self._placeholder_ends, start)
        return index < len(self.placeholders) and self._placeholder_starts[index] <= end

    def overlaps_placeholder(self, start: int, end: int) -> bool:
        """Tell whether an interval shares a character with a placeholder.

        Args:
            start: The interval's start.
            end: The interval's end.

        Returns:
            Whether some placeholder holds a character of `[start, end)`.
        """
        if start >= end:
            return False
        index = bisect_right(self._placeholder_ends, start)
        return index < len(self.placeholders) and self._placeholder_starts[index] < end

    def value_at(self, start: int, *, parameters: bool = False) -> Interval:
        """Return the value that starts at an offset, by the shared value end.

        An unquoted value runs to the next whitespace, backtick, quote, placeholder or the end of
        the text, or to a `;` before it at which a parameter name of several words starts
        (`value_end`), as in `VALUE;Initial Catalog=...` or `VALUE;user id=...`; a `;` before a name
        of one word, as in `VALUE;Name=...`, stays in the value. A value opening with a quote or
        backtick runs to the matching closing character on the same line and excludes both; without
        one, it is read unquoted after the opening quote. With `parameters`, as inside a connection
        string or a URL query, a `;` or `&` also ends the value, but only where it starts the next
        `name=value` parameter, so a password holding `&` or `;` comes back whole. An unquoted value
        that opens with a stand-in that spans tokens, as `<your api key>` does, runs to its closing
        bracket on the same line (`stand_in_end`), whatever stands in it. Any other value never runs
        into a placeholder.

        Args:
            start: The offset where the value starts.
            parameters: Whether the value is a parameter of a connection string or a URL query.

        Returns:
            The value's interval, empty when no value starts at `start`.
        """
        text = self.text
        if start >= len(text) or self._in_placeholder(start):
            return start, start
        quote = text[start]
        if quote in _QUOTES:
            close = self._closing_quote(start)
            if close is not None:
                return start + 1, min(close, self._next_placeholder_start(start + 1))
            start += 1
        end = self.value_end(start)
        if parameters and self.stand_in_end(start) is None:
            index = bisect_left(self._boundaries, start)
            if index < len(self._boundaries):
                end = min(end, self._boundaries[index])
        return start, end

    def _closing_quote(self, start: int) -> int | None:
        positions = self._quotes[self.text[start]]
        index = bisect_right(positions, start)
        if index == len(positions):
            return None
        newline = bisect_right(self._newlines, start)
        line_end = self._newlines[newline] if newline < len(self._newlines) else len(self.text)
        return positions[index] if positions[index] < line_end else None

    def is_value_shaped(self, start: int, end: int, *, min_length: int) -> bool:
        """Tell whether a value has the shape of a secret, by the shared value-shape test.

        A value is rejected when it is shorter than `min_length`, is inert (`is_inert`), touches a
        placeholder, is a CLI flag (`-` or `--`, then letters joined by `-`, with an optional
        `=value`), is a path (`is_path`: a POSIX path that starts with `/`, `./`, `../` or `~/`, or a
        Windows drive path), is a URL, or is made only of letters joined by `-`, `_` or `.`. The
        flag and path clauses test the whole value, never its first character alone, because a
        generated password may start with `-` or `/`. Every clause reads only the given range and
        stops at the first character that settles it.

        Args:
            start: The offset of the value's first character.
            end: The offset just past the value.
            min_length: The shortest value the rule accepts.

        Returns:
            Whether the value passes every clause.
        """
        return not self.touches_placeholder(start, end) and self.has_value_shape(start, end, min_length=min_length)

    def has_value_shape(self, start: int, end: int, *, min_length: int) -> bool:
        """Tell whether a value has the shape of a secret by every clause of `is_value_shaped` but the placeholder one.

        A stage that judges what is harmless reads the values a rule would report beside a
        placeholder too, so it tests the shape of a value apart from where it stands.

        Args:
            start: The offset of the value's first character.
            end: The offset just past the value.
            min_length: The shortest value the rule accepts.

        Returns:
            Whether the value passes every clause but the one about placeholders.
        """
        text = self.text
        return not (
            end - start < min_length
            or is_inert(text, start, end)
            or _FLAG.match(text, start, end) is not None
            or is_path(text, start, end)
            or starts_url(text, start, end)
            or is_word(text, start, end)
        )

    def url_containing(self, offset: int) -> Url | None:
        """Return the URL that holds the character at an offset.

        Args:
            offset: An offset into the text.

        Returns:
            The URL, or `None` when the character is part of no URL.
        """
        index = bisect_right(self._url_starts, offset) - 1
        if index >= 0 and offset < self.urls[index].end:
            return self.urls[index]
        return None

    def parameter_boundary(self, start: int, end: int) -> int | None:
        """Return the first `;`, `&` or Redis `,` in a range that starts the next parameter (`parameter_boundaries`).

        Args:
            start: The range's start.
            end: The range's end.

        Returns:
            The boundary's offset, or `None` when the range holds none.
        """
        index = bisect_left(self._boundaries, start)
        if index < len(self._boundaries) and self._boundaries[index] < end:
            return self._boundaries[index]
        return None


def urls_behind_password_placeholders(view: TextView, placeholder: PlaceholderFormat) -> tuple[TextView, tuple[Url, ...]]:
    """Read the URLs whose userinfo password is a placeholder as their raw form reads.

    A placeholder ends a token, so after a first pass the URL reading sees `scheme://user:` and,
    behind the placeholder, a token `@host:port/path` that is no URL. This reading writes the
    placeholders that stand between a `:` and an `@` as passwords of letters (`write_as_passwords`)
    and reads the text again, so a URL whose password was replaced gets its host, port, path and
    parameters back, with the same offsets. A written placeholder that the new reading does not
    read as the whole password of a URL, as one in a path, is a placeholder again, and the text is
    read once more without it, so every other placeholder still ends a token. The reading is for
    the allowlist alone: the rule stages keep reading such a token as closed and report nothing in it.

    Args:
        view: The view of the text.
        placeholder: The placeholder form of the view.

    Returns:
        The view of the text with the placeholders that are URL passwords written as letters, and
        the URLs whose password is one of them; the view itself and no URL when there is none.
    """
    written = placeholders_between_colon_and_at(view.text, view.placeholders)
    while written:
        raw = TextView(write_as_passwords(view.text, written), placeholder)
        urls = tuple(url for url in raw.urls if url.password in written)
        passwords = tuple(sorted({url.password for url in urls if url.password is not None}))
        if passwords == written:
            return raw, urls
        written = passwords
    return view, ()

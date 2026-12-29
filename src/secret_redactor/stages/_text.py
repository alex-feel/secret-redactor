"""Text scanning that the built-in deterministic stages share.

`TextView` prepares one text for the rule scans in a single linear pass: it finds the placeholders
already in the text, splits the text into tokens, finds the URLs and indexes the positions that
value lookups need, so every later lookup costs a binary search instead of a rescan; the URLs are
read by `urls_in_piece`.

Every offset is a code-point offset into the text, and every interval `(start, end)` is half-open.
Recognized placeholders are hard delimiters throughout: no token, URL or value reaches into one.
"""

import re
from bisect import bisect_left
from bisect import bisect_right
from collections.abc import Iterator
from typing import TYPE_CHECKING

from secret_redactor._intervals import Interval
from secret_redactor._intervals import union
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor.stages import _connection
from secret_redactor.stages._anchors import in_cut_token
from secret_redactor.stages._client_ports import DEFAULT_CLIENT_PORTS
from secret_redactor.stages._inert import find_stand_ins
from secret_redactor.stages._inert import inert_values
from secret_redactor.stages._key_blocks import find_blocks
from secret_redactor.stages._mark_kind_words import DEFAULT_MARK_KIND_WORDS
from secret_redactor.stages._open_brackets import OpenBrackets
from secret_redactor.stages._password_option_clients import DEFAULT_PASSWORD_OPTION_CLIENTS
from secret_redactor.stages._token_splits import split_markdown
from secret_redactor.stages._urls import Url
from secret_redactor.stages._urls import urls_in_piece
from secret_redactor.stages._value_shapes import has_value_shape
from secret_redactor.stages._written_forms import WrittenForms

if TYPE_CHECKING:
    from secret_redactor.stages._field_pairs import FieldPair

_TOKEN = re.compile(r'[^\s`"\']+')
"""A token: a maximal run of characters other than whitespace, backticks and quotes."""

_QUOTES = '`"\''

_STAND_IN_OPENERS = frozenset('=:`"\'')
"""The characters a value may follow besides whitespace: quotes, a backtick and the separators `=` and `:`."""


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


class _StandIns:
    """Stand-ins of one kind, sorted and never overlapping, each with where its closing bracket starts."""

    __slots__ = ('closers', 'ends', 'starts')

    def __init__(self, found: list[tuple[int, int, int, bool]]) -> None:
        self.starts = [start for start, _, _, _ in found]
        self.ends = [end for _, end, _, _ in found]
        self.closers = [closer for _, _, closer, _ in found]

    def end_of(self, start: int) -> int | None:
        index = bisect_left(self.starts, start)
        if index < len(self.starts) and self.starts[index] == start:
            return self.ends[index]
        return None

    def holding(self, offset: int) -> int | None:
        """Return the index of the stand-in that holds the character at an offset, if one does."""
        index = bisect_right(self.starts, offset) - 1
        return index if index >= 0 and self.ends[index] > offset else None

    def bound(self, start: int, end: int) -> int:
        """Return where a value that starts at `start` and runs to `end` must end to keep clear of every bracket."""
        index = bisect_right(self.starts, start)
        if index < len(self.starts) and self.starts[index] < end:
            end = self.starts[index]
        around = index - 1
        if around >= 0 and self.starts[around] < start < self.ends[around]:
            end = min(end, max(start, self.closers[around]))
        return end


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
        open_brackets: The round, square and curly brackets open before each offset on its line
            (`OpenBrackets`), indexed on the first question.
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
        stand_ins: The stand-ins that span tokens, sorted by start, a command substitution before a
            stand-in of another form that it holds: every stand-in of a form that may hold
            a character that ends a token (`find_stand_ins`: a name in angle brackets, as in
            `<your api key>`, or a reference in double braces, as in `{{ secrets.token }}` and,
            with a `$` in front that opens it, `${{ secrets.GITHUB_TOKEN }}`, or a shell command
            substitution, with one `$` or make's `$$`, that holds no parenthesis but those of a
            nested `$(NAME)`, as in `$(gcloud auth print-access-token)`, which may hold spaces, a
            Python environment lookup, as in `os.environ['DB_PASSWORD']`, whose key may hold quotes,
            or an ERB tag that reads an environment variable, as in `<%= ENV['DB_PASSWORD'] %>`,
            which may hold both) that opens where a value can, at the start of the text or after
            whitespace, a quote, a backtick, `=`, `:` or a placeholder, and closes on its line past
            the run of token characters it opens. A match that closes inside that run, as
            `os.environ[NAME]` with an unquoted key does, is none, so it is read as any value of one
            token: alone it is inert, and punctuation glued after its closing bracket, as in
            `os.environ[NAME],`, stays part of the value, except the sentence tail that the inert
            test sets aside after a separator or under a setting name, unless the value is assigned
            with `=` or `:=` (`named_value_ends`), and except the closer and the comma of a bracket
            that opened before a value assigned with `=` or `:=` on its line, as in
            `connect(password=os.environ[name])` (`bracket_closer_end`). A placeholder counts as a word of a stand-in, so
            a stand-in whose inner word a first pass replaced is the same stand-in on a second pass,
            and a stand-in that a first pass left glued to a placeholder still opens there. A
            bracket glued to other characters, as inside a password that holds `<`, opens none, so a
            finding that takes it in never takes away a stand-in that the first pass read.
        field_pairs: The pairs of fields found in the text for each `[fields]` table a reader asked
            for, keyed by the table's items (`field_pairs` of `_field_pairs.py`), so the text is
            scanned for the pairs of one table once; empty until the first such reading.
    """

    __slots__ = (
        '_boundaries',
        '_braced',
        '_command_breaks',
        '_hiding',
        '_newlines',
        '_placeholder_ends',
        '_placeholder_starts',
        '_quotes',
        '_spaced_names',
        '_stops',
        '_substitutions',
        '_url_starts',
        'client_ports',
        'field_pairs',
        'inert',
        'key_blocks',
        'mark_kind_words',
        'open_brackets',
        'password_option_clients',
        'placeholders',
        'stand_ins',
        'text',
        'tokens',
        'urls',
    )

    def __init__(
        self,
        text: str,
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
        *,
        client_ports: frozenset[str] = DEFAULT_CLIENT_PORTS,
        mark_kind_words: frozenset[str] = DEFAULT_MARK_KIND_WORDS,
        password_option_clients: frozenset[str] = DEFAULT_PASSWORD_OPTION_CLIENTS,
    ) -> None:
        """Scan a text.

        Args:
            text: The text to scan.
            placeholder: The placeholder form whose placeholders are hard delimiters.
            client_ports: The values glued to the `-p` of a MySQL or MariaDB client that are a port,
                not a password (`mysql_positions`).
            mark_kind_words: The words a kind in another redaction tool's mark may be made of, as in
                `[REDACTED:password]`, which the inert test of the view reads (`inert`).
            password_option_clients: The clients that take their password as the word after one of
                their options, each entry a client's words and then that option (`option_passwords`).
        """
        self.text = text
        self.client_ports = client_ports
        self.mark_kind_words = mark_kind_words
        self.password_option_clients = password_option_clients
        self.field_pairs: dict[frozenset[tuple[str, frozenset[str]]], list[FieldPair]] = {}
        self.inert = inert_values(mark_kind_words)
        self.placeholders: tuple[Interval, ...] = tuple((start, end) for start, end, _, _ in placeholder.finditer(text))
        self._placeholder_starts = [start for start, _ in self.placeholders]
        self._placeholder_ends = [end for _, end in self.placeholders]
        self._stops = [match.start() for match in re.finditer(r'[\s`"\']', text)]
        self._newlines = _positions_of(text, '\n')
        self._quotes = {quote: _positions_of(text, quote) for quote in _QUOTES}
        self._braced = _connection.braced_values(text, self.placeholders)
        self._boundaries = _connection.parameter_boundaries(text, self._braced)
        self._spaced_names = [offset for offset in self._boundaries if _connection.starts_spaced_name(text, offset)]
        self.tokens: tuple[Interval, ...] = tuple(self._scan_tokens())
        placeholder_ends = frozenset(self._placeholder_ends)
        stand_ins = [
            found
            for found in find_stand_ins(_placeholders_as_words(text, self.placeholders))
            if found[1] > self.token_end(found[0]) and _may_open_value(text, found[0], placeholder_ends)
        ]
        self.stand_ins: tuple[Interval, ...] = tuple((start, end) for start, end, _, _ in stand_ins)
        self._hiding = _StandIns([found for found in stand_ins if not found[3]])
        self._substitutions = _StandIns([found for found in stand_ins if found[3]])
        self.key_blocks: tuple[Interval, ...] = tuple(
            union(block for block in find_blocks(text) if not in_cut_token(self, block[0]))
        )
        self._command_breaks = self._scan_command_breaks()
        self.urls: tuple[Url, ...] = tuple(self._scan_urls())
        self.open_brackets = OpenBrackets(text)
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
        end = self._hiding.end_of(start)
        return self._substitutions.end_of(start) if end is None else end

    def stand_in_at(self, offset: int) -> Interval | None:
        """Return the stand-in that spans tokens and holds the character at an offset (`stand_ins`).

        When a command substitution and a stand-in it holds both hold the character, the answer is
        the command substitution.

        Args:
            offset: An offset into the text.

        Returns:
            The stand-in's interval, or `None` when no stand-in holds the character.
        """
        substitution = self._substitutions.holding(offset)
        if substitution is not None:
            return self._substitutions.starts[substitution], self._substitutions.ends[substitution]
        return self.hiding_stand_in(offset)

    def hiding_stand_in(self, offset: int) -> Interval | None:
        """Return the stand-in that hides its tokens and holds the character at an offset.

        Such a stand-in gives no candidate, holds no naming word or pair word, and is left unmarked
        by the allowlist as one value when it is assigned whole. A command substitution that spans
        tokens is none: its inside is read as any other text, except that its first word gives no
        candidate, and no widened finding takes its closing bracket (`substitution_closer`).

        Args:
            offset: An offset into the text.

        Returns:
            The stand-in's interval, or `None` when no such stand-in holds the character.
        """
        index = self._hiding.holding(offset)
        return None if index is None else (self._hiding.starts[index], self._hiding.ends[index])

    def substitution_closer(self, offset: int) -> int | None:
        """Return where the closing bracket of the command substitution that holds an offset starts.

        The offset counts as held when it stands after the first character of the substitution and
        before its closing bracket.

        Args:
            offset: An offset into the text.

        Returns:
            The offset of the closing bracket, or `None` when no command substitution holds `offset`.
        """
        index = bisect_left(self._substitutions.starts, offset) - 1
        if index >= 0 and offset < self._substitutions.closers[index]:
            return self._substitutions.closers[index]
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
        return self._hiding.bound(start, self._substitutions.bound(start, end))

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
        `name=value` parameter, so a password holding `&` or `;` comes back whole, and a value that
        opens with a brace runs to its closing brace, as the JDBC and ODBC drivers read it
        (`braced_values`), blanks and `;` included; a `{` whose closing brace stands behind a
        placeholder opens no such value. An unquoted value that opens with a stand-in that spans
        tokens, as `<your api key>` does, runs to its closing bracket on the same line
        (`stand_in_end`), whatever stands in it. Any other value never runs into a placeholder.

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
        if parameters and self.stand_in_end(start) is None:
            braced = self._braced.get(start)
            if braced is not None:
                return start, braced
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

    def is_value_shaped(
        self, start: int, end: int, *, min_length: int, forms: WrittenForms, inert_end: int | None = None
    ) -> bool:
        """Tell whether a value has the shape of a secret: it touches no placeholder (`touches_placeholder`) and passes
        every clause of the shared value-shape test (`has_value_shape`).

        Args:
            start: The offset of the value's first character.
            end: The offset just past the value.
            min_length: The shortest value the rule accepts.
            forms: The written forms of the calling stage (`has_value_shape`).
            inert_end: Where the inert clause stops reading, when not at `end` (`has_value_shape`).

        Returns:
            Whether the value passes every clause.
        """
        return not self.touches_placeholder(start, end) and has_value_shape(
            self.text, start, end, min_length=min_length, forms=forms, inert=self.inert, inert_end=inert_end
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

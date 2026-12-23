"""Text scanning that the built-in deterministic stages share.

`TextView` prepares one text for the rule scans in a single linear pass: it finds the placeholders
already in the text, splits the text into tokens, finds the URLs and indexes the positions that
value lookups need, so every later lookup costs a binary search instead of a rescan; the URLs are
read by `urls_in_piece`. The free functions split a token further (Markdown links, assignments),
test a value against the shapes that are no secret, strip a trailing sentence mark and score a
value's Shannon entropy.

Every offset is a code-point offset into the text, and every interval `(start, end)` is half-open.
Recognized placeholders are hard delimiters throughout: no token, URL or value reaches into one.
"""

import math
import re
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
from secret_redactor.stages._code_values import is_code_call
from secret_redactor.stages._code_values import is_query_clause
from secret_redactor.stages._inert import find_stand_ins
from secret_redactor.stages._inert import is_inert
from secret_redactor.stages._key_blocks import find_blocks
from secret_redactor.stages._marks import strip_trailing_mark
from secret_redactor.stages._name_values import is_name
from secret_redactor.stages._paths import is_path
from secret_redactor.stages._paths import is_relative_file_path
from secret_redactor.stages._paths import is_template_path
from secret_redactor.stages._prompts import is_prompt
from secret_redactor.stages._scopes import is_scope
from secret_redactor.stages._technical_values import is_column_definition
from secret_redactor.stages._technical_values import is_http_status
from secret_redactor.stages._urls import Url
from secret_redactor.stages._urls import starts_url
from secret_redactor.stages._urls import urls_in_piece

_TOKEN = re.compile(r'[^\s`"\']+')
"""A token: a maximal run of characters other than whitespace, backticks and quotes."""

_QUOTES = '`"\''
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
_FLAG = re.compile(r'--?[A-Za-z](?:[A-Za-z]|-(?=[A-Za-z]))*(?:=|\Z)', re.ASCII)
"""A command-line flag: `-` or `--`, then letters joined by single `-`, then `=` or the end of the value."""
_METHOD = re.compile(r'(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS) ', re.ASCII)
"""An HTTP method word in capitals and the one space after it, as API documentation writes it before a path."""

_STAND_IN_OPENERS = frozenset('=:`"\'')
"""The characters a value may follow besides whitespace: quotes, a backtick and the separators `=` and `:`."""


_UNSPACED_SCRIPTS = re.compile(
    '[\u0e00-\u0eff\u0f00-\u0fff\u1000-\u109f\u1780-\u17ff\u3040-\u30ff\u31f0-\u31ff\u3400-\u4dbf'
    '\u4e00-\u9fff\uac00-\ud7af\uf900-\ufaff\uff66-\uff9f\U00020000-\U0003134f]'
)
"""The characters of the scripts that write no blank between words or glue a particle to the word before it:
Thai, Lao, Tibetan, Myanmar, Khmer, Japanese kana, Chinese characters and Korean syllables."""


def holds_unspaced_letter(text: str, start: int, end: int) -> bool:
    """Tell whether a stretch of text holds a letter of a script written without blanks between words.

    The scripts are those of `_UNSPACED_SCRIPTS`; a character in their ranges counts only when it is a
    letter, so a digit or a mark of such a script, such as the Japanese middle dot, does not.

    Returns:
        Whether the stretch holds such a letter.
    """
    return any(character.isalpha() for character in _UNSPACED_SCRIPTS.findall(text, start, end))


def _is_method_and_path(text: str, start: int, end: int) -> bool:
    """Tell whether a value is an HTTP method word, one space and a path, as API documentation names an endpoint.

    The method is `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` or `OPTIONS` in capitals, and the
    rest after its one space is a path by `is_path` or a path whose segments may also be template
    parameters in braces by `is_template_path`, so `POST /api/v1/items` and
    `GET /api/{tenantId}/tokens` are such values, while a lowercase method, a second space, a URL
    after the method, a path with a query, a template glued to other characters, such as
    `v{version}`, and braces that hold another mark, such as `{id:int}`, are not.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the whole value is a method word, one space and a path.
    """
    method = _METHOD.match(text, start, end)
    return method is not None and (is_path(text, method.end(), end) or is_template_path(text, method.end(), end))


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
            nested `$(NAME)`, as in `$(gcloud auth print-access-token)`, which
            may hold spaces, or a Python environment lookup, as in `os.environ['DB_PASSWORD']`, whose key
            may hold quotes) that opens where a value can, at the start of the text or after
            whitespace, a quote, a backtick, `=`, `:` or a placeholder, and closes on its line
            past the run of token characters it opens. A
            match that closes inside that run, as `os.environ[NAME]` with an unquoted key does, is
            none, so it is read as any value of one token: alone it is inert, and punctuation glued
            after its closing bracket, as in `os.environ[NAME],`, stays part of the value, except
            the sentence tail that the inert test sets aside after a separator or under a setting
            name, unless the value is assigned with `=` or `:=` (`named_value_ends`). A
            placeholder counts as a word of a stand-in, so a stand-in whose inner word a first pass
            replaced is the same stand-in on a second pass, and a stand-in that a first pass left
            glued to a placeholder still opens there. A bracket glued to other characters, as inside a
            password that holds `<`, opens none, so a finding that takes it in never takes away a
            stand-in that the first pass read.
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

    def is_value_shaped(self, start: int, end: int, *, min_length: int, inert_end: int | None = None) -> bool:
        """Tell whether a value has the shape of a secret, by the shared value-shape test.

        A value is rejected when it is shorter than `min_length`, is inert (`is_inert`), touches a
        placeholder, is a CLI flag (`-` or `--`, then letters joined by `-`, with an optional
        `=value`), is a path (`is_path`: a POSIX path that starts with `/`, `./`, `../` or `~/`, or a
        Windows drive path), is an HTTP method word in capitals, one space and such a path or a path
        whose segments may be template parameters in braces, as in `POST /api/v1/items` or
        `GET /api/{tenantId}/tokens`, is a relative path to a file whose parts are written as words
        (`is_relative_file_path`), as `config/keys/server.pem`, is a query clause (`is_query_clause`),
        as `partition = 3 AND NOT enabled`, is a code call (`is_code_call`), as `get_token()` or the
        piece `uuid_in(md5(random()::text` a value end cuts, is an HTTP status code and the reason
        phrase registered for it or an earlier phrase of the HTTP specifications (`is_http_status`), as
        `401 Unauthorized`, is an SQL column definition (`is_column_definition`), as `api_key
        VARCHAR(255) NOT NULL`, is a URL, is a name (`is_name`): a value made only of letters joined
        by `-`, `_` or `.`; the same with a run of `,`, `;`, `)`, `]` and `}` glued after it, when the
        name holds `-`, `_` or `.`, as `settings.SECRET_KEY,`; or a value whose parts between dots open
        or end with `_` or join letters with `__`, with or without such a run, as `self._token`,
        `__API_KEY__` or `self._password;`, or is a quoted prompt (`is_prompt`): words of letters
        joined by single blanks that end in a colon and a blank, between two equal quotes or backticks,
        as the `Password: ` of `input("Password: ")`. A permission scope with an access word
        (`is_scope`), as `read:org` or `chat:write`, is rejected as well. The flag and path clauses
        test the whole value, never its first character alone, because a generated password may start
        with `-` or `/`. Every clause but the prompt clause reads only the given range, and the prompt
        clause reads the character before the range and the one at its end as well, the quotes a prompt
        stands between; every clause but the method clause when the rest after the method word starts
        with `/` and is no path by `is_path`, the relative-path clause, the query clause, the code
        call, the status line, the column definition, the name clause and the scope, which read the
        whole range, stops at the first character that settles it.

        Args:
            start: The offset of the value's first character.
            end: The offset just past the value.
            min_length: The shortest value the rule accepts.
            inert_end: Where the inert clause stops reading, when not at `end`: a value read after
                a separator or under a setting name is judged inert without its sentence tail,
                unless it is assigned with `=` or `:=` (`named_value_ends`), while every other
                clause reads it to `end`.

        Returns:
            Whether the value passes every clause.
        """
        return not self.touches_placeholder(start, end) and self.has_value_shape(
            start, end, min_length=min_length, inert_end=inert_end
        )

    def has_value_shape(self, start: int, end: int, *, min_length: int, inert_end: int | None = None) -> bool:
        """Tell whether a value has the shape of a secret by every clause of `is_value_shaped` but the placeholder one.

        A stage that judges what is harmless reads the values a rule would report beside a
        placeholder too, so it tests the shape of a value apart from where it stands.

        Args:
            start: The offset of the value's first character.
            end: The offset just past the value.
            min_length: The shortest value the rule accepts.
            inert_end: Where the inert clause stops reading, when not at `end` (`is_value_shaped`).

        Returns:
            Whether the value passes every clause but the one about placeholders.
        """
        text = self.text
        return not (
            end - start < min_length
            or is_inert(text, start, end if inert_end is None else inert_end)
            or _FLAG.match(text, start, end) is not None
            or is_path(text, start, end)
            or is_relative_file_path(text, start, end)
            or _is_method_and_path(text, start, end)
            or is_query_clause(text, start, end)
            or is_code_call(text, start, end)
            or is_http_status(text, start, end)
            or is_column_definition(text, start, end)
            or starts_url(text, start, end)
            or is_name(text, start, end)
            or is_scope(text, start, end)
            or is_prompt(text, start, end)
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

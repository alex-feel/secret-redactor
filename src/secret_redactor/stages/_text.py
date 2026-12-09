"""Text scanning that the built-in deterministic stages share.

`TextView` prepares one text for the rule scans in a single linear pass: it finds the placeholders
already in the text, splits the text into tokens, finds the URLs and indexes the positions that
value lookups need, so every later lookup costs a binary search instead of a rescan. The free
functions split a token further (Markdown links, assignments, URLs), test a value against the
shapes that are no secret, strip a trailing sentence mark and score a value's Shannon entropy.

Every offset is a code-point offset into the text, and every interval `(start, end)` is half-open.
Recognized placeholders are hard delimiters throughout: no token, URL or value reaches into one.
"""

import math
import re
import tomllib
from bisect import bisect_left
from bisect import bisect_right
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from importlib.resources import files
from itertools import pairwise

from secret_redactor._intervals import Interval
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor.stages import _connection

_TOKEN = re.compile(r'[^\s`"\']+')
"""A token: a maximal run of characters other than whitespace, backticks and quotes."""

_QUOTES = '`"\''
_CONNECTION_PARAMETER = re.compile(r';(?=[A-Za-z_][A-Za-z0-9_.-]*=)', re.ASCII)
"""A `;` that opens the `name=value` parameters of a connection URL after its host or path."""

_IDENTIFIER = re.compile(r'[A-Za-z_][A-Za-z0-9_.-]*', re.ASCII)
_SCHEME_CHARACTERS = frozenset('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-')
_LETTERS = frozenset('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ')
_URL_START = re.compile(r'(?:[A-Za-z][A-Za-z0-9+.-]*:)?[A-Za-z][A-Za-z0-9+.-]*:(?:[A-Za-z][A-Za-z0-9+.-]*:)?//', re.ASCII)
"""A URL scheme and `://`, behind at most two `:`-joined scheme prefixes such as `jdbc:` or `jdbc:jtds:`."""
_LIST_SEPARATOR = re.compile(f'[,;](?={_URL_START.pattern})', re.ASCII)
"""A `,` or `;` that a URL start follows right after, which ends an item of a list of URLs."""
_FLAG = re.compile(r'--?[A-Za-z]+(?:-[A-Za-z]+)*(?:=|\Z)', re.ASCII)
_PATH = re.compile(r'(?:/|\./|\.\./|~/)[A-Za-z0-9._/-]*', re.ASCII)
_LETTER_WORDS = re.compile(r'[^\W\d_]+(?:[-_.][^\W\d_]+)*')
"""Letters joined by `-`, `_` or `.`; Unicode letters, so a word in any alphabet is a word."""

_SENTENCE_MARKS = frozenset('.,;:!?')
_OPENERS = {')': '(', ']': '[', '}': '{', '>': '<'}


def _load_inert_values() -> tuple[frozenset[str], int, re.Pattern[str]]:
    source = (files('secret_redactor') / 'data' / 'inert_values.toml').read_text(encoding='utf-8')
    data = tomllib.loads(source)
    words = frozenset(str(word).casefold() for word in data['words'])
    pattern = re.compile('|'.join(f'(?:{pattern})' for pattern in data['patterns']), re.IGNORECASE)
    return words, max(len(word) for word in words), pattern


_INERT_WORDS, _LONGEST_INERT_WORD, _INERT_PATTERN = _load_inert_values()


def is_inert(text: str, start: int = 0, end: int | None = None) -> bool:
    """Tell whether a value stands in for a secret rather than being one.

    The inert values ship as package data in `data/inert_values.toml`: empty and masked values such
    as `***` and `xxxx`, `...`, a name in angle brackets, shell and template references such as
    `${...}`, `$VAR` and `{{...}}`, `%s` and `%(...)s`, `os.environ[...]`, and the words `changeme`,
    `example`, `null`, `none`, `true` and `false`, all without regard to case.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value; the end of the text when omitted.

    Returns:
        Whether `text[start:end]` is an inert value.
    """
    stop = len(text) if end is None else end
    if stop - start <= _LONGEST_INERT_WORD and text[start:stop].casefold() in _INERT_WORDS:
        return True
    return _INERT_PATTERN.fullmatch(text, start, stop) is not None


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
    if last in _SENTENCE_MARKS:
        return end - 1
    if (opener := _OPENERS.get(last)) is not None and text.count(opener, start, end) < text.count(last, start, end):
        return end - 1
    return end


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


def starts_url(text: str, start: int, end: int) -> bool:
    """Tell whether a value opens with a URL scheme followed by `://`.

    The scheme may follow up to two `:`-joined scheme prefixes, as in `jdbc:postgresql://` and
    `jdbc:jtds:sqlserver://`, which `find_url` reads as URLs too.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the value starts like a URL.
    """
    return _URL_START.match(text, start, end) is not None


def find_url(text: str, start: int, end: int) -> int | None:
    """Find where the first URL in a piece starts.

    A URL starts at a scheme, a letter followed by letters, digits, `+`, `.` or `-`, that stands
    right before `://`. The scheme extends left as far as those characters reach, so in
    `jdbc:postgresql://` it is `postgresql`.

    Args:
        text: The text holding the piece.
        start: The offset of the piece's first character.
        end: The offset just past the piece.

    Returns:
        The offset of the first scheme character, or `None` when the piece holds no URL.
    """
    position = start
    while True:
        separator = text.find('://', position, end)
        if separator < 0:
            return None
        scheme = separator
        while scheme > start and text[scheme - 1] in _SCHEME_CHARACTERS:
            scheme -= 1
        while scheme < separator and text[scheme] not in _LETTERS:
            scheme += 1
        if scheme < separator:
            return scheme
        position = separator + 1


def _last_query_continuation(text: str, start: int, end: int) -> int:
    """Return where the last `&` of a piece stands that can only continue a query before a list separator.

    The piece is cut at every `;` or `,` that a URL start follows (`_LIST_SEPARATOR`). A `&` that
    starts a `name=value` parameter in one of the parts after such a separator, before that part's
    own first `?` or `#`, belongs to no query of the URL that opens the part, so it continues the
    query or fragment that the separator before it stands in.

    Args:
        text: The text holding the piece.
        start: The offset of the piece's first character.
        end: The offset just past the piece.

    Returns:
        The offset of the last such `&`, or -1 when the piece holds none.
    """
    last = -1
    separators = [match.start() for match in _LIST_SEPARATOR.finditer(text, start, end)]
    for part_start, part_end in pairwise([*separators, end]):
        for match in _connection.QUERY_PARAMETER.finditer(text, part_start, _first_of(text, '?#', part_start, part_end)):
            last = match.start()
    return last


def _list_item(text: str, url_start: int, end: int, continued_until: int) -> tuple[int, int]:
    """Return where the item of a list of URLs that starts at a URL ends, and its last `@` a host follows.

    A token may hold a list of URLs, as in the broker list
    `amqp://user:...@h1:5672//;amqp://user:...@h2:5672//` or a comma-separated address list. The
    first `;` or `,` that a URL start (`starts_url`) follows right after ends the item, also in a
    query or fragment of the item's URL, as in `redis://:...@h1:6379/0?ssl=true,redis://:...@h2:6379/0`,
    unless that query or fragment continues after it. Whether the separator stands in a query or
    fragment is read after the userinfo that `userinfo_end` reads up to it. The one sign that the
    query or fragment continues is a `&` and a parameter name later in the piece, in a list item
    before that item's own `?` or `#` (`_last_query_continuation`), because such a parameter
    belongs to no query of its own item, as `&token=` in
    `https://example.com/cb?scope=a,https://x.example/y&token=...` does not: the URLs between are
    then a value of the query, and the item runs on to the first separator after the last such `&`,
    or to `end`. A URL after any other character, such as `=`, `/`, `?` or `&` in a redirect
    parameter or an archive path, stays part of the item around it.

    Args:
        text: The text holding the list.
        url_start: The offset of the first scheme character of the item's URL.
        end: The offset just past the piece holding the list.
        continued_until: What `_last_query_continuation` returns for the piece.

    Returns:
        The offset of the `;` or `,` that ends the item, or `end`, and what `last_host_at` returns
        for the item from `url_start` on.
    """
    separator = _LIST_SEPARATOR.search(text, url_start, end)
    if separator is None:
        return end, _connection.last_host_at(text, url_start, end)
    item_end = separator.start()
    host_at = _connection.last_host_at(text, url_start, item_end)
    at = _connection.userinfo_end(text, url_start, item_end, host_at)
    after_userinfo = max(text.index('://', url_start, item_end) + 3, at + 1)
    if item_end > continued_until or _first_of(text, '?#', after_userinfo, item_end) == item_end:
        return item_end, host_at
    separator = _LIST_SEPARATOR.search(text, continued_until, end)
    item_end = end if separator is None else separator.start()
    return item_end, _connection.last_host_at(text, url_start, item_end)


@dataclass(frozen=True, slots=True)
class Parameter:
    """One `name=value` parameter of a URL query or fragment.

    Attributes:
        name: The name, possibly empty.
        value: The value, or `None` when the parameter holds no `=` or nothing after it.
    """

    name: Interval
    value: Interval | None


@dataclass(frozen=True, slots=True)
class Url:
    """A URL and its components, as offsets into the text that holds it.

    An optional component is `None` when it is absent or empty.

    Attributes:
        start: The offset of the scheme's first character.
        end: The offset just past the URL.
        scheme: The scheme, such as `https`.
        user: The user name of the userinfo.
        password: The password of the userinfo, after the first `:` in it.
        host: The host, with its brackets for an IPv6 address.
        port: The port digits.
        path: The non-empty path segments.
        parameters: The `;`-separated `name=value` parameters that follow the authority or the path
            in connection URLs such as `jdbc:sqlserver://host:1433;user=app`.
        query: The parameters of the query.
        fragment: The whole fragment, after `#`.
        fragment_parameters: The fragment read as parameters, for fragments that carry them.
    """

    start: int
    end: int
    scheme: Interval
    user: Interval | None
    password: Interval | None
    host: Interval | None
    port: Interval | None
    path: tuple[Interval, ...]
    parameters: tuple[Parameter, ...]
    query: tuple[Parameter, ...]
    fragment: Interval | None
    fragment_parameters: tuple[Parameter, ...]


def _optional(start: int, end: int) -> Interval | None:
    return (start, end) if start < end else None


def _first_of(text: str, characters: str, start: int, end: int) -> int:
    found = (text.find(character, start, end) for character in characters)
    return min((position for position in found if position >= 0), default=end)


def _parameters(text: str, start: int, end: int) -> tuple[Parameter, ...]:
    if start >= end:
        return ()
    bounds = [start, *(match.start() + 1 for match in _connection.PARAMETER_BOUNDARY.finditer(text, start, end)), end + 1]
    parameters: list[Parameter] = []
    for part_start, next_start in pairwise(bounds):
        part_end = next_start - 1
        equals = text.find('=', part_start, part_end)
        if equals < 0:
            parameters.append(Parameter((part_start, part_end), None))
        else:
            parameters.append(Parameter((part_start, equals), _optional(equals + 1, part_end)))
    return tuple(parameters)


def _host_and_port(text: str, start: int, end: int) -> tuple[Interval | None, Interval | None]:
    colon = text.rfind(':', start, end)
    if colon >= 0 and colon + 1 < end and text[colon + 1 : end].isascii() and text[colon + 1 : end].isdigit():
        return _optional(start, colon), (colon + 1, end)
    return _optional(start, end), None


def parse_url(text: str, start: int, end: int) -> Url:
    """Split a URL into its components.

    The userinfo ends at the `@` that `userinfo_end` reads, which keeps an `@` in a connection
    parameter value out of it and reads a password pasted as typed whole, and splits at its first
    `:` into user and password. The host, with an optional numeric port, runs from there to the
    first `/`, `?` or `#`. After the userinfo, the first `;` that starts a `name=value` parameter
    before the query or fragment ends the host or the path and opens the connection
    parameters, as in `jdbc:sqlserver://host:1433;user=app`. Connection, query and fragment
    parameters split at a `;` or `&` that starts the next `name=value`, so such values stay whole.

    Args:
        text: The text holding the URL.
        start: The offset of the scheme's first character, as `find_url` returns it.
        end: The offset just past the URL.

    Returns:
        The URL's components.
    """
    separator = text.index('://', start, end)
    authority_start = separator + 3
    user: Interval | None = None
    password: Interval | None = None
    host_start = authority_start
    at = _connection.userinfo_end(text, start, end)
    if at >= 0:
        colon = text.find(':', authority_start, at)
        if colon < 0:
            user = _optional(authority_start, at)
        else:
            user = _optional(authority_start, colon)
            password = _optional(colon + 1, at)
        host_start = at + 1
    authority_end = _first_of(text, '/?#', host_start, end)
    query_start = _first_of(text, '?#', authority_end, end)
    boundary = _CONNECTION_PARAMETER.search(text, host_start, query_start)
    path_end = query_start if boundary is None else boundary.start()
    parameters = _parameters(text, path_end + 1, query_start) if boundary is not None else ()
    authority_end = min(authority_end, path_end)
    host, port = _host_and_port(text, host_start, authority_end)
    path: list[Interval] = []
    segment_start = authority_end + 1
    while segment_start <= path_end:
        slash = text.find('/', segment_start, path_end)
        segment_end = path_end if slash < 0 else slash
        if segment_start < segment_end:
            path.append((segment_start, segment_end))
        segment_start = segment_end + 1
    query: tuple[Parameter, ...] = ()
    fragment_start = text.find('#', query_start, end)
    query_end = end if fragment_start < 0 else fragment_start
    if query_start < end and text[query_start] == '?':
        query = _parameters(text, query_start + 1, query_end)
    fragment: Interval | None = None
    fragment_parameters: tuple[Parameter, ...] = ()
    if fragment_start >= 0:
        fragment = _optional(fragment_start + 1, end)
        fragment_parameters = _parameters(text, fragment_start + 1, end)
    return Url(
        start=start,
        end=end,
        scheme=(start, separator),
        user=user,
        password=password,
        host=host,
        port=port,
        path=tuple(path),
        parameters=parameters,
        query=query,
        fragment=fragment,
        fragment_parameters=fragment_parameters,
    )


def _positions_of(text: str, character: str) -> list[int]:
    positions: list[int] = []
    found = text.find(character)
    while found >= 0:
        positions.append(found)
        found = text.find(character, found + 1)
    return positions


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
        urls: The URLs, sorted. A URL starts at its scheme inside a token piece (`split_markdown`)
            and runs to the end of its item in a list of URLs, which a `;` or `,` that a URL start
            follows ends unless it stands in a query or fragment that a later `&name=` of the piece
            continues (`_list_item`), or to the end of the piece; a URL
            that is a connection-string parameter value ends where the next parameter starts
            (`url_value_end`).
    """

    __slots__ = (
        '_boundaries',
        '_command_breaks',
        '_newlines',
        '_placeholder_ends',
        '_placeholder_starts',
        '_quotes',
        '_stops',
        '_url_starts',
        'placeholders',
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
        self._command_breaks = [newline for newline in self._newlines if not _continues(text, newline)]
        self._quotes = {quote: _positions_of(text, quote) for quote in _QUOTES}
        self._boundaries = _connection.parameter_boundaries(text)
        self.tokens: tuple[Interval, ...] = tuple(self._scan_tokens())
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
                url_start = find_url(text, piece_start, piece_end)
                if url_start is None:
                    continue
                continued_until = _last_query_continuation(text, url_start, piece_end)
                list_start = url_start
                item_end = host_at = -1
                while url_start is not None:
                    opens_item = url_start >= item_end
                    if opens_item:
                        item_end, host_at = _list_item(text, url_start, piece_end, continued_until)
                    url_end = _connection.url_value_end(
                        text, piece_start, url_start, item_end, host_at, list_start=list_start if opens_item else None
                    )
                    yield parse_url(text, url_start, url_end)
                    url_start = find_url(text, url_end, piece_end)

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

    def command_start(self, offset: int) -> int:
        """Return where the shell command holding an offset starts.

        A command is a line together with the lines it continues onto: a line that ends in `\\`
        right before its `\\n` or `\\r\\n` continues onto the next one, as in a pasted multi-line
        shell command.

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
        the text. A value opening with a quote or backtick runs to the matching closing character on
        the same line and excludes both; without one, it is read unquoted after the opening quote.
        With `parameters`, as inside a connection string or a URL query, a `;` or `&` also ends the
        value, but only where it starts the next `name=value` parameter, so a password holding `&`
        or `;` comes back whole. A value never runs into a placeholder.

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
        end = self.token_end(start)
        if parameters:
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
        `=value`), is a path (it starts with `/`, `./`, `../` or `~/` and holds only letters, digits,
        `.`, `_`, `-` and `/`), is a URL, or is made only of letters joined by `-`, `_` or `.`. The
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
        text = self.text
        return not (
            end - start < min_length
            or is_inert(text, start, end)
            or self.touches_placeholder(start, end)
            or _FLAG.match(text, start, end) is not None
            or _PATH.fullmatch(text, start, end) is not None
            or _URL_START.match(text, start, end) is not None
            or _LETTER_WORDS.fullmatch(text, start, end) is not None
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

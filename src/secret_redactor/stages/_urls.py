"""Where a URL starts, the items of a list of URLs in one token, and the components of one URL.

A URL starts at a scheme followed by `://`. A token may hold a list of URLs joined by `;` or `,`, and
each URL of such a list is read by itself. `parse_url` splits one URL into its userinfo, host, port,
path, connection parameters, query and fragment.

Every offset is a code-point offset into the text, and every interval `(start, end)` is half-open.
"""

import re
from collections.abc import Iterator
from collections.abc import Sequence
from dataclasses import dataclass
from itertools import pairwise

from secret_redactor._intervals import Interval
from secret_redactor.stages import _connection
from secret_redactor.stages import _url_bounds

_CONNECTION_PARAMETER = re.compile(r';(?=[A-Za-z_][A-Za-z0-9_.-]*=)', re.ASCII)
"""A `;` that opens the `name=value` parameters of a connection URL after its host or path."""

_SCHEME_CHARACTERS = frozenset('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-')
_LETTERS = frozenset('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ')
_URL_START = re.compile(r'(?:[A-Za-z][A-Za-z0-9+.-]*:)?[A-Za-z][A-Za-z0-9+.-]*:(?:[A-Za-z][A-Za-z0-9+.-]*:)?//', re.ASCII)
"""A URL scheme and `://`, behind at most two `:`-joined scheme prefixes such as `jdbc:` or `jdbc:jtds:`."""
_LIST_SEPARATOR = re.compile(f'[,;](?={_URL_START.pattern})', re.ASCII)
"""A `,` or `;` that a URL start follows right after, which ends an item of a list of URLs."""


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
    query or fragment that the separator before it stands in. A `;` and a parameter name are no such
    sign: after a list of URLs they start the next parameter of a connection string, as
    `;SharedAccessKey=` does in `Endpoint=sb://a.example.net/?x=1,sb://b.example.net/;SharedAccessKey=...`.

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
        return end, _url_bounds.last_host_at(text, url_start, end)
    item_end = separator.start()
    host_at = _url_bounds.last_host_at(text, url_start, item_end)
    at = _url_bounds.userinfo_end(text, url_start, item_end, host_at)
    after_userinfo = max(text.index('://', url_start, item_end) + 3, at + 1)
    if item_end > continued_until or _first_of(text, '?#', after_userinfo, item_end) == item_end:
        return item_end, host_at
    separator = _LIST_SEPARATOR.search(text, continued_until, end)
    item_end = end if separator is None else separator.start()
    return item_end, _url_bounds.last_host_at(text, url_start, item_end)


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
    at = _url_bounds.userinfo_end(text, start, end)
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
    fragment_parameters: tuple[Parameter, ...] = ()
    if fragment_start >= 0:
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
        fragment_parameters=fragment_parameters,
    )


PASSWORD_LETTER = 'x'
"""The letter that `write_as_passwords` writes a placeholder as."""


def placeholders_between_colon_and_at(text: str, placeholders: Sequence[Interval]) -> tuple[Interval, ...]:
    """Return the placeholders that stand right after a `:` and right before an `@`.

    After a first pass, a URL whose userinfo password was replaced reads `scheme://user:` before the
    placeholder and `@host...` after it, so only such a placeholder can stand for a URL password.

    Args:
        text: The text.
        placeholders: The placeholders in the text, sorted.

    Returns:
        Those placeholders, sorted.
    """
    return tuple(
        (start, end)
        for start, end in placeholders
        if start > 0 and text[start - 1] == ':' and end < len(text) and text[end] == '@'
    )


def write_as_passwords(text: str, placeholders: Sequence[Interval]) -> str:
    """Write placeholders as passwords of letters, each as long as the placeholder.

    A run of letters is a password as plain as one can be, so the URL reading reads a URL whose
    password was replaced as it reads the raw URL, and every offset stays where it was.

    Args:
        text: The text.
        placeholders: The placeholders to write, sorted.

    Returns:
        The text with those placeholders written as letters.
    """
    parts: list[str] = []
    position = 0
    for start, end in placeholders:
        parts.extend((text[position:start], PASSWORD_LETTER * (end - start)))
        position = end
    parts.append(text[position:])
    return ''.join(parts)


def urls_in_piece(text: str, start: int, end: int) -> Iterator[Url]:
    """Read the URLs of one piece of a token, a list of URLs read item by item.

    A URL starts at its scheme (`find_url`) and runs to the end of its item in a list of URLs, which
    a `;` or `,` that a URL start follows ends unless it stands in a query or fragment that a later
    `&name=` of the piece continues (`_list_item`), or to the end of the piece; a URL that is a
    connection-string parameter value ends where the next parameter starts (`url_value_end`).

    Args:
        text: The text holding the piece.
        start: The offset of the piece's first character.
        end: The offset just past the piece.

    Yields:
        The URLs of the piece, left to right.
    """
    url_start = find_url(text, start, end)
    if url_start is None:
        return
    continued_until = _last_query_continuation(text, url_start, end)
    list_start = url_start
    item_end = host_at = -1
    while url_start is not None:
        opens_item = url_start >= item_end
        if opens_item:
            item_end, host_at = _list_item(text, url_start, end, continued_until)
        url_end = _url_bounds.url_value_end(
            text, start, url_start, item_end, host_at, list_start=list_start if opens_item else None
        )
        yield parse_url(text, url_start, url_end)
        url_start = find_url(text, url_end, end)


_JDBC = re.compile('jdbc:', re.ASCII | re.IGNORECASE)
_JDBC_PREFIX = re.compile(r'jdbc:(?:[A-Za-z][A-Za-z0-9+.-]*:)?', re.ASCII | re.IGNORECASE)
_LONGEST_JDBC_PREFIX = 40
"""How far before a URL's scheme a `jdbc:` prefix is looked for; the prefix and one subprotocol word fit."""


def jdbc_prefixes(text: str, urls: Sequence[Url]) -> list[Interval]:
    """Return the `jdbc:` prefixes right in front of the URLs of a text.

    A prefix is `jdbc:`, the ASCII letters of `jdbc` in any case, optionally followed by one
    subprotocol word, an ASCII letter and then ASCII letters, digits, `+`, `.` and `-`, and its `:`,
    as in `jdbc:jtds:sqlserver://`, that ends where a URL's scheme starts (`Url.start`). The `jdbc:`
    taken is the last one that starts within the 40 characters before the scheme, so in
    `jdbc:h2:mem:test jdbc:mysql://...` only the second is a prefix, and the character before it is
    no letter or digit of any alphabet, `_`, `.` or `-`, or the prefix starts the text. Every offset
    is one of the text itself, whatever letters stand earlier in it. `find_url` starts a URL at the
    scheme right before `://`, so in `jdbc:mysql://host/db` the prefix is no part of the URL. The
    Oracle thin form `jdbc:oracle:thin:@host:1521:sid` holds no `://`, so no URL and no prefix.

    Args:
        text: The text.
        urls: The URLs of the text.

    Returns:
        The prefixes, sorted by start.
    """
    found: set[Interval] = set()
    for url in urls:
        start = -1
        for match in _JDBC.finditer(text, max(0, url.start - _LONGEST_JDBC_PREFIX), url.start):
            start = match.start()
        if start == -1 or _JDBC_PREFIX.fullmatch(text, start, url.start) is None:
            continue
        if start == 0 or not (text[start - 1].isalnum() or text[start - 1] in '_.-'):
            found.add((start, url.start))
    return sorted(found)

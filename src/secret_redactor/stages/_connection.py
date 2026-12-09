"""Where the parameters of connection strings and URL queries start and end.

People paste connection strings in the forms the database and cloud vendors document: parameters
separated by `;` (ADO, ODBC, Npgsql, MySQL, the storage-account and Service Bus forms), by `,` after
a `host:port` (the Redis client form) or by spaces (libpq). A parameter name may hold spaces, as in
`Data Source` or `User ID`, and a parameter value may be a URL. These functions find where one
parameter ends and the next starts, so every rule reads the same value and never runs across a
parameter boundary.

The parameter names the client libraries document ship as package data in
`data/connection_parameters.toml` and are compared without regard to case.

Every function reads plain text and returns offsets into it; none depends on the token scan.
"""

import re
import tomllib
from importlib.resources import files

__all__ = [
    'PARAMETER_BOUNDARY',
    'closing_semicolon_end',
    'parameter_boundaries',
    'starts_documented_parameter',
    'url_value_end',
    'userinfo_end',
]


def _load_documented_names() -> frozenset[str]:
    source = (files('secret_redactor') / 'data' / 'connection_parameters.toml').read_text(encoding='utf-8')
    clients = tomllib.loads(source)['clients']
    return frozenset(str(name).casefold() for client in clients.values() for name in client['names'])


_DOCUMENTED = _load_documented_names()

_NAME = r'[A-Za-z_][A-Za-z0-9_.-]*='
"""A parameter name and its `=`."""
_WORD = r'[A-Za-z0-9_.-]*'
_DOCUMENTED_SPACED = '|'.join(
    re.escape(name) for name in sorted((name for name in _DOCUMENTED if ' ' in name), key=len, reverse=True)
)
_DOCUMENTED_NAME = re.compile(
    '(?i:' + '|'.join(re.escape(name) for name in sorted(_DOCUMENTED, key=len, reverse=True)) + ')=', re.ASCII
)
"""A documented parameter name, in any case, and its `=`."""
_SPACED_NAME = f'(?:(?i:{_DOCUMENTED_SPACED})|[A-Za-z_]{_WORD}(?: [A-Z]{_WORD}(?: [A-Z]{_WORD}(?: [A-Z]{_WORD})?)?)?)='
"""A parameter name and its `=`: one word, a documented name of several words in any case, or up to four
words joined by single spaces with each later word capitalized.

Names of several words are written capitalized in the connection strings that use them, as in
`Initial Catalog` or `Persist Security Info`, and lowercase in the ones generated configuration
writes, as in `initial catalog`. A lowercase word after a space starts a name only when the whole
name is documented, because otherwise it is the next parameter of the space-separated form, as in
`password=...;x dbname=orders`.
"""

_SEMICOLON_PARAMETER = re.compile(f';(?={_SPACED_NAME})', re.ASCII)
PARAMETER_BOUNDARY = re.compile(f'&(?={_NAME})|{_SEMICOLON_PARAMETER.pattern}', re.ASCII)
"""A `&` or `;` that starts the next `name=value` parameter of a URL query or a connection string.

After a `;` the name may hold single spaces (`_SPACED_NAME`), as in `;Initial Catalog=`,
`;User ID=` or `;user id=`, but none at its ends, so `; next=` and `;name =` start no parameter.
"""

_HOST_LIST = re.compile(f'(?<![^\\s`"\'=])[A-Za-z0-9][A-Za-z0-9.:,-]*:[0-9]+(?=,{_NAME})', re.ASCII)
"""The `host:port` list that opens the Redis client form, at the start of a token or after `=`."""

_COMMA_PARAMETER = re.compile(f',(?={_NAME})', re.ASCII)
_HOST_AND_PORT = re.compile(r'(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]+)?', re.ASCII)
"""A host name or a bracketed IPv6 address with an optional numeric port."""
_SCHEME_CHARACTERS = frozenset('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-')
_TOKEN_STOP = re.compile(r'[\s`"\']')
_TOKEN_STOPS = '`"\''


def _token_end(text: str, start: int) -> int:
    stop = _TOKEN_STOP.search(text, start)
    return len(text) if stop is None else stop.start()


def parameter_boundaries(text: str) -> list[int]:
    """Find every `;`, `&` or `,` of a text that starts the next parameter.

    A `;` or `&` is a boundary where `PARAMETER_BOUNDARY` matches. A `,` is one only in the Redis
    client form: after a `host:port` list that opens a token or follows `=`, as in
    `cache.example.net:6380,password=...,ssl=True`, each `,` before a `name=` up to the end of the
    token starts the next parameter. A comma anywhere else, as in `tags=a,b=c`, starts none.

    Args:
        text: The text.

    Returns:
        The offsets of the boundaries, sorted.
    """
    found = [match.start() for match in PARAMETER_BOUNDARY.finditer(text)]
    position = 0
    while (hosts := _HOST_LIST.search(text, position)) is not None:
        end = _token_end(text, hosts.end())
        found += [match.start() for match in _COMMA_PARAMETER.finditer(text, hosts.end(), end)]
        position = max(end, hosts.end() + 1)
    return sorted(found)


def closing_semicolon_end(text: str, start: int, end: int) -> int:
    """Return the end of a parameter value without the `;` that closes the connection string.

    A `;` that ends the token, before whitespace, a quote, a backtick or the end of the text, closes
    the last parameter and is no part of its value, because connection strings usually end in `;`
    and a value that ends in one is quoted there.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        `end - 1` when the value's last character is such a `;`, otherwise `end`.
    """
    if start < end and text[end - 1] == ';' and (end == len(text) or text[end] in _TOKEN_STOPS or text[end].isspace()):
        return end - 1
    return end


def starts_documented_parameter(text: str, start: int) -> bool:
    """Tell whether a parameter name that a client library documents, and its `=`, start at an offset.

    Args:
        text: The text.
        start: The offset where the name would start.

    Returns:
        Whether `data/connection_parameters.toml` lists the name that runs from `start` to the next
        `=`, compared without regard to case.
    """
    return _DOCUMENTED_NAME.match(text, start) is not None


def url_value_end(text: str, piece_start: int, url_start: int, end: int) -> int:
    """Return where a URL that starts inside a piece of a token ends.

    A URL that is the value of a parameter, with a name and `=` right before its scheme, as in
    `Endpoint=sb://ns.example.net/;SharedAccessKey=...`, ends at the first `;` that starts the next
    parameter after its userinfo and before its query or fragment, and a `;` that closes the
    connection string is no part of it either; the parameters after it are read as parameters. The
    userinfo ends where `userinfo_end` reads it, so a password holding `;name=`, as in
    `DATABASE_URL=postgres://app:pa;x=1@db.example.com`, stays in the URL. Any other URL, such as a
    JDBC URL that opens its piece and owns the `;` parameters after its host, runs to the end of the
    piece.

    Args:
        text: The text holding the URL.
        piece_start: The offset of the first character of the piece holding the URL.
        url_start: The offset of the URL's first scheme character.
        end: The offset just past the piece.

    Returns:
        The offset just past the URL.
    """
    if url_start - 1 <= piece_start or text[url_start - 1] != '=' or not _is_name_character(text[url_start - 2]):
        return end
    at = userinfo_end(text, url_start, end)
    after_userinfo = max(url_start, at + 1)
    marks = (text.find(mark, after_userinfo, end) for mark in '?#')
    query = min((found for found in marks if found >= 0), default=end)
    boundary = _SEMICOLON_PARAMETER.search(text, after_userinfo, query)
    return boundary.start() if boundary is not None else closing_semicolon_end(text, url_start, end)


def userinfo_end(text: str, url_start: int, end: int) -> int:
    """Return the offset of the `@` that ends the userinfo of a URL.

    By the standard reading the authority runs from `://` to the first `/`, `?` or `#`, and its
    userinfo to the last `@` in it. In a JDBC URL whose authority opens with a host and an optional
    port followed by a `;` that starts a parameter, as in
    `jdbc:sqlserver://db.example.com:1433;user=app;password=...`, the parameters follow the host and
    an `@` among them belongs to a value, so the userinfo ends before them.

    A password pasted as typed, not percent-encoded, may hold `/`, `?` or `#`, which end the
    authority by that reading, as in `postgresql://app:pa/ss@db.example.com/orders`. So when the
    authority holds no `@` and cannot be a host with an optional numeric port (a bracketed IPv6 host
    counts as a host, and so do an empty authority and the host of such a JDBC URL), the userinfo
    runs to the last `@` of the URL that a host with an optional numeric port follows, up to a `/`,
    `?`, `#`, `;` or the URL's end. The costs: a raw password whose part before its first such mark
    is all digits reads as a port, one that holds an `@` before that mark ends the userinfo there,
    and an authority with an empty port, as in `https://example.com:/a@b.example.org`, reads as
    holding a userinfo.

    Args:
        text: The text holding the URL.
        url_start: The offset of the URL's first scheme character.
        end: The offset just past the URL.

    Returns:
        The offset of the `@`, or -1 when the URL holds no userinfo.
    """
    authority_start = text.find('://', url_start, end) + 3
    authority_end = min((found for mark in '/?#' if (found := text.find(mark, authority_start, end)) >= 0), default=end)
    limit = _jdbc_parameters_start(text, url_start, authority_start, authority_end)
    at = text.rfind('@', authority_start, limit)
    if (
        at >= 0
        or limit < authority_end
        or authority_end == end
        or authority_start == authority_end
        or _HOST_AND_PORT.fullmatch(text, authority_start, authority_end) is not None
    ):
        return at
    at = text.rfind('@', authority_end, end)
    while at >= 0 and not _host_follows(text, at + 1, end):
        at = text.rfind('@', authority_end, at)
    return at


def _host_follows(text: str, start: int, end: int) -> bool:
    host = _HOST_AND_PORT.match(text, start, end)
    return host is not None and (host.end() == end or text[host.end()] in '/?#;')


def _jdbc_parameters_start(text: str, url_start: int, authority_start: int, authority_end: int) -> int:
    """Return where the parameters after the host of a JDBC URL start, or the authority's end.

    Returns:
        The offset of the `;` that opens the parameters when the URL follows a `jdbc:` prefix and its
        authority opens with a host and an optional port before that `;`, otherwise `authority_end`.
    """
    if not _follows_jdbc(text, url_start):
        return authority_end
    parameters = _SEMICOLON_PARAMETER.search(text, authority_start, authority_end)
    if parameters is not None and _HOST_AND_PORT.fullmatch(text, authority_start, parameters.start()) is not None:
        return parameters.start()
    return authority_end


def _follows_jdbc(text: str, url_start: int) -> bool:
    """Tell whether a URL is a JDBC URL.

    Returns:
        Whether the URL starts with `jdbc:`, or its scheme follows `jdbc:` directly or after a
        subprotocol such as `jtds:`.
    """
    if text[url_start : url_start + 5].lower() == 'jdbc:':
        return True
    colon = url_start - 1
    for _ in range(2):
        if colon < 0 or text[colon] != ':':
            return False
        word = colon
        while word > 0 and text[word - 1] in _SCHEME_CHARACTERS:
            word -= 1
        if text[word:colon].lower() == 'jdbc':
            return True
        colon = word - 1
    return False


def _is_name_character(character: str) -> bool:
    return character.isascii() and (character.isalnum() or character in '_.-')

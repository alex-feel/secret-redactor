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
    'QUERY_PARAMETER',
    'closing_semicolon_end',
    'last_host_at',
    'parameter_boundaries',
    'parameter_name_reach',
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
_WORD_CHARACTER = r'[A-Za-z0-9_.-]'
_WORD = f'{_WORD_CHARACTER}*'
_FIRST_WORD = f'[A-Za-z_]{_WORD}'
"""The first word of a parameter name."""
_LATER_WORD = f'[A-Z]{_WORD}'
"""A later word of a parameter name of several words that the data does not list: a capitalized word."""
_MOST_WORDS = 4
"""The most words a parameter name the data does not list may hold."""
_DOCUMENTED_WORDS = tuple(tuple(name.split(' ')) for name in sorted(_DOCUMENTED) if ' ' in name)
_DOCUMENTED_SPACED = '|'.join(
    re.escape(name) for name in sorted((name for name in _DOCUMENTED if ' ' in name), key=len, reverse=True)
)
_DOCUMENTED_NAME = re.compile(
    '(?i:' + '|'.join(re.escape(name) for name in sorted(_DOCUMENTED, key=len, reverse=True)) + ')=', re.ASCII
)
"""A documented parameter name, in any case, and its `=`."""
_SPACED_NAME = f'(?:(?i:{_DOCUMENTED_SPACED})|{_FIRST_WORD}(?: {_LATER_WORD}(?: {_LATER_WORD}(?: {_LATER_WORD})?)?)?)='
"""A parameter name and its `=`: one word, a documented name of several words in any case, or up to four
words joined by single spaces with each later word capitalized.

Names of several words are written capitalized in the connection strings that use them, as in
`Initial Catalog` or `Persist Security Info`, and lowercase in the ones generated configuration
writes, as in `initial catalog`. A lowercase word after a space starts a name only when the whole
name is documented, because otherwise it is the next parameter of the space-separated form, as in
`password=...;x dbname=orders`.
"""

_SEMICOLON_PARAMETER = re.compile(f';(?={_SPACED_NAME})', re.ASCII)
QUERY_PARAMETER = re.compile(f'&(?={_NAME})', re.ASCII)
"""A `&` that starts the next `name=value` parameter of a URL query."""
PARAMETER_BOUNDARY = re.compile(f'{QUERY_PARAMETER.pattern}|{_SEMICOLON_PARAMETER.pattern}', re.ASCII)
"""A `&` or `;` that starts the next `name=value` parameter of a URL query or a connection string.

After a `;` the name may hold single spaces (`_SPACED_NAME`), as in `;Initial Catalog=`,
`;User ID=` or `;user id=`, but none at its ends, so `; next=` and `;name =` start no parameter.
"""

_FIRST_WORD_PATTERN = re.compile(_FIRST_WORD, re.ASCII)
_LATER_WORD_PATTERN = re.compile(_LATER_WORD, re.ASCII)
_MOST_SPACED_WORDS = max(_MOST_WORDS, *(len(words) for words in _DOCUMENTED_WORDS))
_NAME_STRETCH = re.compile(f'(?:{_WORD_CHARACTER}| )*', re.ASCII)
"""The characters of the words of a parameter name and the spaces between them."""
_NAME_WORD = re.compile(f'{_WORD_CHARACTER}+(?=[ =])', re.ASCII)
"""A word of a parameter name before the space that ends it or the `=` that ends the name."""

_HOST_LIST = re.compile(f'(?<![^\\s`"\'=])[A-Za-z0-9][A-Za-z0-9.:,-]*:[0-9]+(?=,{_NAME})', re.ASCII)
"""The `host:port` list that opens the Redis client form, at the start of a token or after `=`."""

_COMMA_PARAMETER = re.compile(f',(?={_NAME})', re.ASCII)
_HOST_AND_PORT = re.compile(r'(?:[\w.-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]+)?')
"""A host name or a bracketed IPv6 address with an optional numeric port.

A host name is made of letters, digits, `_`, `.` and `-`, letters beyond ASCII included, because the
URL standard admits `_` in a host, as in the service names of container networks (`db_primary`),
and internationalized domain names are written in the letters of their own script.
"""
_AUTHORITY_END = re.compile(r'[/?#]')
_QUERY_START = re.compile(r'[?#]')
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


def parameter_name_reach(text: str, start: int, cut: int, resume: int | None) -> int | None:
    """Return how far a parameter name after a `;` could reach when one of its words holds replaced text.

    No reading of the text can tell what the replaced text was, so it may have been any word. The
    name could run into it when the text from `start` to `cut` is the beginning of a name that has
    not reached its `=`: words of the name grammar joined by single spaces, the last of them either
    cut short by the replaced text or ended by a space before it. It could run on past the word that
    holds the replaced text through the words after it, joined by single spaces, up to the one an
    `=` follows, when the words before and after it, with any word in its place, make a name.

    Args:
        text: The text.
        start: The offset just past the `;`.
        cut: The offset where the replaced text starts.
        resume: The offset just past the word that holds the replaced text, or `None` when an `=`
            outside the replaced text stands in that word, which then ends the name.

    Returns:
        `None` when the name cannot run into the replaced text; otherwise the offset just past the
        `=` that the name could reach after the replaced text, or `cut` when it reaches none.
    """
    stretch = _NAME_STRETCH.match(text, start, cut)
    if stretch is None or stretch.end() != cut:
        return None
    words = stretch.group().split(' ', _MOST_SPACED_WORDS)
    before = words[:-1]
    if len(words) > _MOST_SPACED_WORDS or not all(before) or not _could_be_name(before, [], complete=False):
        return None
    after: list[str] = []
    position = resume
    while position is not None and len(after) < _MOST_SPACED_WORDS and text.startswith(' ', position):
        word = _NAME_WORD.match(text, position + 1)
        if word is None:
            break
        position = word.end()
        if text[position] == '=':
            return position + 1 if _could_be_name(before, [*after, word.group()], complete=True) else cut
        after.append(word.group())
    return cut


def _could_be_name(before: list[str], after: list[str], *, complete: bool) -> bool:
    """Tell whether words before and after one unknown word make a parameter name, or the beginning of one.

    Returns:
        Whether, with some word in place of the unknown one, the words are a whole name when
        `complete`, or the beginning of one otherwise.
    """
    count = len(before) + 1 + len(after)
    known = [*enumerate(before), *enumerate(after, len(before) + 1)]
    spaced = count <= _MOST_WORDS and all(
        (_FIRST_WORD_PATTERN if index == 0 else _LATER_WORD_PATTERN).fullmatch(word) is not None for index, word in known
    )
    return spaced or any(
        (len(words) == count if complete else len(words) >= count)
        and all(words[index] == word.casefold() for index, word in known)
        for words in _DOCUMENTED_WORDS
    )


def url_value_end(
    text: str, piece_start: int, url_start: int, end: int, host_at: int | None = None, *, list_start: int | None = None
) -> int:
    """Return where a URL that starts inside a piece of a token ends.

    A URL that is the value of a parameter, with a name and `=` right before its scheme, as in
    `Endpoint=sb://ns.example.net/;SharedAccessKey=...`, or an item of a list of URLs whose first URL
    is such a value, as in `Endpoint=sb://a.example.net/,sb://b.example.net/;SharedAccessKey=...`,
    ends at the first `;` that starts the next
    parameter after its userinfo and before its query or fragment, and a `;` that closes the
    connection string is no part of it either; the parameters after it are read as parameters. The
    userinfo ends where `userinfo_end` reads it, so a password holding `;name=`, as in
    `DATABASE_URL=postgres://app:pa;x=1@db.example.com`, stays in the URL. Any other URL, such as a
    JDBC URL that opens its piece and owns the `;` parameters after its host, runs to `end`.

    Args:
        text: The text holding the URL.
        piece_start: The offset of the first character of the piece holding the URL.
        url_start: The offset of the URL's first scheme character.
        end: The offset just past the URL's item in a list of URLs, or past the piece.
        host_at: What `last_host_at` returns for a stretch that starts at or before the URL and ends at
            `end`, when the caller reads several URLs of it.
        list_start: The offset of the first scheme character of the first URL of the list whose item
            the URL opens; the URL's own start when not given.

    Returns:
        The offset just past the URL.
    """
    value_start = url_start if list_start is None else list_start
    if value_start - 1 <= piece_start or text[value_start - 1] != '=' or not _is_name_character(text[value_start - 2]):
        return end
    after_userinfo = max(url_start, userinfo_end(text, url_start, end, host_at) + 1)
    boundary = _SEMICOLON_PARAMETER.search(text, after_userinfo, end)
    if boundary is not None and _QUERY_START.search(text, after_userinfo, boundary.start()) is None:
        return boundary.start()
    return closing_semicolon_end(text, url_start, end)


def userinfo_end(text: str, url_start: int, end: int, host_at: int | None = None) -> int:
    """Return the offset of the `@` that ends the userinfo of a URL.

    By the standard reading the authority runs from `://` to the first `/`, `?` or `#`, and its
    userinfo to the last `@` in it. When the authority opens with a host and an optional port
    followed by a `;` that starts a parameter, as in
    `jdbc:sqlserver://db.example.com:1433;user=app;password=...` or
    `redis://cache.example.net:6380;password=...`, the parameters follow the host and an `@` among
    them belongs to a value, so the userinfo ends before them.

    A password pasted as typed, not percent-encoded, may hold `/`, `?` or `#`, which end the
    authority by that reading, as in `postgresql://app:pa/ss@db.example.com/orders`, and an `@`
    before them, as in `postgresql://app:p@ss/word@db.example.com/orders`. So the standard host is
    tested: the whole authority when it holds no `@`, and the part after its last `@` when the
    userinfo before that `@` holds a password, which a `:` in it shows. When that host cannot be a
    host with an optional numeric port (a bracketed IPv6 host counts as a host, and so does a host
    and port followed by parameters; an authority with no `@` also counts as one when it is empty),
    the userinfo runs to the last `@` that a host with an optional numeric port follows, the host
    running up to a `/`, `?`, `#`, `;` or `end`. The search for that `@` reaches from the end of the
    standard authority to `end` and no further: `urls_in_piece` passes the end of the URL's item in a list
    of URLs, the next `;` or `,` that a URL start follows, or else the end of the token piece, so the
    search passes a `;` that starts a parameter and stops at the next URL of a list. A separator in
    a query or fragment that a later `&name=` of the piece continues ends no item, so before such
    a parameter, as in `amqp://user:p/w@h1/v?next=https://a.example.com/x,https://b/y&token=...`,
    the search reaches the first separator after it, or the end of the token piece. When no such
    `@` stands after the authority, the standard reading stands. A userinfo without a password always
    keeps the standard reading, because a version or revision follows such URLs after an `@`, as in
    `git+ssh://git@github.com:org/repo.git@v1.2`.

    The costs: a raw password whose part before its first such mark, or before a `;` that starts a
    parameter, is all digits reads as a port; one whose piece between an `@` and that mark can be a
    host ends the userinfo at that `@`; an authority without an `@` that is a list of hosts or has an
    empty or non-numeric port, as in `https://example.com:/a@b.example.org` and
    `mongodb://h1:27017,h2:27017/db?appName=x@y.example`, reads as holding a userinfo up to a later
    `@` that a host follows; a password before a list of
    hosts, an empty host or a host with an empty or non-numeric port takes in everything up to a
    later `@` that a host follows, as in `mongodb://app:pw@h1:27017,h2:27017/db?appName=x@y.example`;
    and after a raw password, a later parameter whose value holds such an `@` is taken in, as in
    `NAME=s://app:p/w@db.example.com;Contact=a@b.example.com`, because stopping at the `;` would cut
    a raw password that holds `@word;name=`, as in `NAME=s://app:p/w@abc;x=1@db.example.com`.

    Args:
        text: The text holding the URL.
        url_start: The offset of the URL's first scheme character.
        end: The offset just past the stretch the search may reach: the end of the URL's list item.
        host_at: What `last_host_at` returns for a stretch that starts at or before the URL and ends at
            `end`, when the caller reads several URLs of one piece; read from the URL when not given.

    Returns:
        The offset of the `@`, or -1 when the URL holds no userinfo.
    """
    authority_start = text.find('://', url_start, end) + 3
    mark = _AUTHORITY_END.search(text, authority_start, end)
    authority_end = end if mark is None else mark.start()
    at = text.rfind('@', authority_start, _parameters_after_host(text, authority_start, authority_end))
    if at >= 0:
        standard = text.find(':', authority_start, at) < 0 or _can_be_host(text, at + 1, authority_end)
    else:
        standard = authority_start == authority_end or _can_be_host(text, authority_start, authority_end)
    if standard:
        return at
    if host_at is None:
        host_at = last_host_at(text, authority_end, end)
    return host_at if host_at >= authority_end else at


def last_host_at(text: str, start: int, end: int) -> int:
    """Return the offset of the last `@` of a stretch that a host with an optional numeric port follows.

    The host runs up to a `/`, `?`, `#`, `;` or the end of the stretch. Reading this once for a piece
    that holds several URLs keeps the scan of the piece linear in its length.

    Args:
        text: The text.
        start: The offset of the stretch's first character.
        end: The offset just past the stretch.

    Returns:
        The offset of the `@`, or -1 when no such `@` stands in the stretch.
    """
    at = text.rfind('@', start, end)
    while at >= 0 and not _host_follows(text, at + 1, end):
        at = text.rfind('@', start, at)
    return at


def _host_follows(text: str, start: int, end: int) -> bool:
    host = _HOST_AND_PORT.match(text, start, end)
    return host is not None and (host.end() == end or text[host.end()] in '/?#;')


def _can_be_host(text: str, start: int, end: int) -> bool:
    """Tell whether a stretch can be a host with an optional numeric port, alone or before parameters.

    Returns:
        Whether the stretch is a host with an optional numeric port, or one followed by a `;` that
        starts a parameter.
    """
    return _HOST_AND_PORT.fullmatch(text, start, end) is not None or _parameters_after_host(text, start, end) < end


def _parameters_after_host(text: str, authority_start: int, authority_end: int) -> int:
    """Return where the parameters after the host of a URL authority start, or the authority's end.

    Returns:
        The offset of the first `;` that starts a parameter when the authority opens with a host and
        an optional port before it, otherwise `authority_end`.
    """
    parameters = _SEMICOLON_PARAMETER.search(text, authority_start, authority_end)
    if parameters is not None and _HOST_AND_PORT.fullmatch(text, authority_start, parameters.start()) is not None:
        return parameters.start()
    return authority_end


def _is_name_character(character: str) -> bool:
    return character.isascii() and (character.isalnum() or character in '_.-')

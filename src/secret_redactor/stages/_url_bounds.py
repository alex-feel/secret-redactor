"""Where a URL that a token holds ends, and where its userinfo ends.

A URL that is the value of a connection-string parameter ends where the next parameter starts (`url_value_end`); the
userinfo of any URL ends at the `@` the standard reading gives, or, for a password pasted as typed, at the last `@` a
host follows (`userinfo_end`, `last_host_at`). Every function reads plain text and returns offsets into it; none
depends on the token scan.
"""

import re

from secret_redactor.stages._connection import SEMICOLON_PARAMETER
from secret_redactor.stages._connection import closing_semicolon_end
from secret_redactor.stages._connection import is_name_character
from secret_redactor.stages._marks import sentence_tail_start

_HOST_AND_PORT = re.compile(r'(?:[\w.-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]+)?')
"""A host name or a bracketed IPv6 address with an optional numeric port.

A host name is made of letters, digits, `_`, `.` and `-`, letters beyond ASCII included, because the
URL standard admits `_` in a host, as in the service names of container networks (`db_primary`),
and internationalized domain names are written in the letters of their own script.
"""
_AUTHORITY_END = re.compile(r'[/?#]')
_QUERY_START = re.compile(r'[?#]')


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
    if value_start - 1 <= piece_start or text[value_start - 1] != '=' or not is_name_character(text[value_start - 2]):
        return end
    after_userinfo = max(url_start, userinfo_end(text, url_start, end, host_at) + 1)
    boundary = SEMICOLON_PARAMETER.search(text, after_userinfo, end)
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
    running up to a `/`, `?`, `#`, `;` or `end`, or up to the sentence tail that ends the stretch
    (`last_host_at`). The search for that `@` reaches from the end of the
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

    The host runs up to a `/`, `?`, `#`, `;` or the end of the stretch, or up to the sentence tail
    that ends the stretch: one sentence mark, one unbalanced closer, or both in either order, read by
    `sentence_tail_start` whatever follows the stretch, a closing quote or backtick included, as in
    `"postgres://app:...@db.example.com:5432."`. Reading this once for a piece that holds several URLs keeps
    the scan of the piece linear in its length.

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
    """Tell whether a host with an optional numeric port starts a stretch.

    The host ends the stretch, or a `/`, `?`, `#` or `;` follows it, or nothing follows it up to the
    end of the stretch but the punctuation a sentence puts after a value: one sentence mark, one
    unbalanced closer, or both in either order (`sentence_tail_start`), as the `)` after the host in
    `(redis://:...@cache.example.com:6379)` and the `).` in `(redis://...:6379).` are. The tail
    counts whatever ends the stretch after it: whitespace, the end of the text, a closing quote or a
    backtick, as in `"postgres://app:...@db.example.com:5432."`. The host pattern takes a final
    dot itself, so the `.)` after `db.example.com` leaves it one closer.

    Returns:
        Whether a host follows.
    """
    host = _HOST_AND_PORT.match(text, start, end)
    if host is None:
        return False
    after = host.end()
    return after == end or text[after] in '/?#;' or sentence_tail_start(text, start, end) <= after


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
    parameters = SEMICOLON_PARAMETER.search(text, authority_start, authority_end)
    if parameters is not None and _HOST_AND_PORT.fullmatch(text, authority_start, parameters.start()) is not None:
        return parameters.start()
    return authority_end

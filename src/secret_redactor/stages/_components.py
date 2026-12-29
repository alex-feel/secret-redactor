"""The components a widened finding may grow to.

`token_components` splits every token into its components, so a grown finding never swallows the
name its value belongs to, nor a sentence written without blanks around a value.
"""

import re
from bisect import bisect_left

from secret_redactor._intervals import Interval
from secret_redactor.stages._assignments import option_inner_name
from secret_redactor.stages._marks import span_tail_start
from secret_redactor.stages._positions import curl_positions
from secret_redactor.stages._positions import mysql_positions
from secret_redactor.stages._text import TextView
from secret_redactor.stages._token_splits import split_assignment
from secret_redactor.stages._token_splits import split_markdown
from secret_redactor.stages._urls import Url
from secret_redactor.stages._urls import find_url
from secret_redactor.stages._value_shapes import holds_unspaced_letter


def token_components(view: TextView) -> list[Interval]:
    """Split every token of a text into the components a widened finding may grow to.

    Each token is split at Markdown link syntax (`split_markdown`). A URL splits into its scheme,
    user, password, host, port, path segments, and the names and values of its connection, query
    and fragment parameters; a URL ends where `TextView.urls` ends it, at the `;` or `,` before the
    next URL of a list or where the next parameter starts after a URL that is a connection-string
    parameter value (`url_value_end`), and the text after it splits as other text does. Other text
    splits at an assignment with an identifier-like name (`split_assignment`) into name and value, a
    command-line option such as `--password=VALUE` at the start of a token into the name after its
    dashes and the value, the dashes in neither, a
    value splits further where a `;`, `&` or `,` starts the next parameter
    (`parameter_boundaries`), text that opens with no such name, as the host list of a Redis
    client string or the end of a braced ODBC value does, splits there too, and the argument of
    `curl -u` splits into user and password, and the `-p` of a MySQL or MariaDB client into the flag and
    its glued password (`mysql_positions`). The separators between components belong to none, so
    growing a finding to the components it shares a character with never swallows the name of the assignment or
    parameter it belongs to. Inside one token, the value of an assignment is split at no further
    `=`: a password may hold one, and a finding on part of such a value has to grow to all of it, so
    in `a=b=c` the components are `a` and `b=c`, except that an inner name that opens the value of a
    command-line option and names a secret, ends in a plain ending or ends in a key word and `key`
    of the built-in naming words starts an assignment of its own (`option_inner_name`), so
    in `--from-literal=password=VALUE` the components are `from-literal`, `password` and `VALUE`.
    A piece that opens with `/` and whose first `?` has no `=` before it and is followed at once by an
    identifier-like name and `=` is a route written without a scheme (`_route_query`): the route before the `?` is one
    component and its first parameter splits into name and value as a later one does, so in
    `/api/items?token=VALUE` the components are `/api/items`, `token` and `VALUE`.
    A value that is a token of its own, as in `NAME = VALUE`
    and `NAME: VALUE`, is split as every token is, so in `conf: a=b` the components are `conf`, `a` and
    `b`, and in `Cookie: session=v` the cookie name stays a component of its own. A component ends
    before a sentence tail when the line goes on after it (`span_tail_start`): a period, `.` or `…`, or a
    closing `»` whose opening `«` stands before the component on its line, or one of each, followed
    by one or more spaces or tabs and another character, unless the character right before the
    component is `=`, so in `see VALUE. next` the component is `VALUE`. A component that holds a
    letter of a script written without blanks between words (`holds_unspaced_letter`) splits into
    its runs of ASCII and of other characters, so a value written straight against a Chinese,
    Japanese or Thai sentence is a component of its own, and a value that itself holds such a letter
    beside ASCII characters is several (`_script_pieces`).

    Args:
        view: The scanned text.

    Returns:
        The non-empty components, sorted and never overlapping.
    """
    text = view.text
    passwords = sorted(
        {(position.start, position.start - 1) for position in curl_positions(view)}
        | {(position.start, position.start) for position in mysql_positions(view)}
    )
    urls = {url.start: url for url in view.urls}
    parts: list[Interval] = []
    for token_start, token_end in view.tokens:
        for piece_start, piece_end in split_markdown(text, token_start, token_end):
            position = piece_start
            url_start = find_url(text, piece_start, piece_end)
            while url_start is not None:
                url = urls[url_start]
                _plain_components(view, passwords, position, url_start, parts)
                parts.extend(_url_components(url))
                position = url.end + 1
                url_start = find_url(text, url.end, piece_end)
            _plain_components(view, passwords, position, piece_end, parts)
    return [piece for start, end in parts if start < end for piece in _script_pieces(text, *_without_tail(text, start, end))]


def _script_pieces(text: str, start: int, end: int) -> list[Interval]:
    """Split a component that holds a letter of a script written without blanks into its runs of ASCII and of other characters.

    Text in such a script, as Chinese, Japanese or Thai is, is one token from blank to blank, so a value
    written straight against it would otherwise share a component with the sentence around it, and a
    finding on the value would grow over the sentence (`holds_unspaced_letter`).

    Returns:
        The runs left to right, or the component alone when it holds no such letter.
    """
    if not holds_unspaced_letter(text, start, end):
        return [(start, end)]
    pieces: list[Interval] = []
    run_start = start
    for offset in range(start + 1, end + 1):
        if offset == end or text[offset].isascii() != text[run_start].isascii():
            pieces.append((run_start, offset))
            run_start = offset
    return pieces


def _without_tail(text: str, start: int, end: int) -> Interval:
    """Return a component without the sentence tail after it (`span_tail_start`), unless the character before it is `=`."""
    if start > 0 and text[start - 1] == '=':
        return start, end
    return start, span_tail_start(text, start, end)


def _url_components(url: Url) -> list[Interval]:
    parts = [url.scheme]
    parts += [part for part in (url.user, url.password, url.host, url.port) if part is not None]
    parts += url.path
    for parameter in (*url.parameters, *url.query, *url.fragment_parameters):
        parts.append(parameter.name)
        if parameter.value is not None:
            parts.append(parameter.value)
    return parts


_QUERY_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_.-]*=', re.ASCII)
"""The name and `=` that open the first parameter of a query."""


def _route_query(text: str, start: int, end: int) -> int | None:
    """Return the `?` that opens the query of a route written without a scheme, or `None`.

    The piece opens with `/`, and its first `?` has no `=` before it and is followed at once by an identifier-like
    name and `=` (`_QUERY_NAME`), as in `/api/items?token=VALUE`; the text before the `?` is the route, one component.
    """
    if not text.startswith('/', start, end):
        return None
    mark = text.find('?', start, end)
    if mark < 0 or '=' in text[start:mark] or _QUERY_NAME.match(text, mark + 1, end) is None:
        return None
    return mark


def _plain_components(view: TextView, passwords: list[Interval], start: int, end: int, parts: list[Interval]) -> None:
    text = view.text
    index = bisect_left(passwords, (start + 1,))
    if index < len(passwords) and passwords[index][0] < end:
        password, flag_end = passwords[index]
        parts.extend(((start, flag_end), (password, end)))
        return
    while start < end:
        split = split_assignment(text, start, end)
        if split is None:
            head_end = view.parameter_boundary(start, end)
            mark = _route_query(text, start, end if head_end is None else head_end)
            if mark is not None:
                parts.append((start, mark))
                start = mark + 1
                continue
            parts.append((start, end if head_end is None else head_end))
            if head_end is None:
                return
            start = head_end + 1
            continue
        name, (value_start, value_end) = split
        parts.append(name)
        inner = option_inner_name(text, name[1]) if value_start == name[1] + 1 else None
        if inner is not None and inner[1] < value_end:
            parts.append(inner)
            value_start = inner[1] + 1
        boundary = view.parameter_boundary(value_start, value_end)
        if boundary is None:
            parts.append((value_start, value_end))
            return
        parts.append((value_start, boundary))
        start = boundary + 1

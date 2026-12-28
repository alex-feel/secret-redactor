"""Recognizers of credential positions.

A credential position is a place whose value is a credential by its position alone, whatever the
value looks like: a URL userinfo password, a credential-named URL query or fragment value, a
connection-string password, the value of a command-line option named `password` or `pwd`, the
password of a `curl -u` argument, the password glued to the `-p` of a MySQL or MariaDB client, the
password written after the password option of a client such as `sqlcmd -P`, the token segment of a
`/bot<id>:<token>` URL path, and an authorization header value. The rule stages report what these
recognizers find, and the allowlist never vetoes a character of them, so both sides see the same
positions. A URL userinfo password or a query or fragment value under a name of
`CREDENTIAL_PARAMETERS` that is a capitals stand-in (`is_url_stand_in`) is the exception: no rule
stage reports it, and the allowlist marks it with its URL unless the URL reading's own value runs
on past it, as up to the `)` that closes a command substitution. A URL userinfo password that shows
the URL is an example (`UrlExamples.leaves`), an example word or the user name at a local or
documentation host, or the template pair, is the second exception, read the same way on both sides.

Every recognizer treats placeholders as hard delimiters: it never anchors inside one, and no value
it reports reaches into one. A credential position names the offsets it anchored at, so the rule
stages can apply the rule that nothing anchors in a token a placeholder borders.
"""

import re
from bisect import bisect_right
from collections.abc import Iterator
from collections.abc import Mapping
from dataclasses import dataclass
from dataclasses import field
from dataclasses import replace
from enum import StrEnum
from itertools import accumulate
from types import MappingProxyType

from secret_redactor._types import Kind
from secret_redactor.stages._assignments import OPTION_NAME
from secret_redactor.stages._assignments import connection_value
from secret_redactor.stages._assignments import list_comma_end
from secret_redactor.stages._assignments import option_inner_name
from secret_redactor.stages._assignments import separates_parameters
from secret_redactor.stages._command_words import COMMAND_ENDS
from secret_redactor.stages._command_words import command_words
from secret_redactor.stages._command_words import escaped_quote_value
from secret_redactor.stages._connection import PASSWORD_PARAMETER
from secret_redactor.stages._list_items import is_option_item
from secret_redactor.stages._list_option_passwords import list_option_passwords
from secret_redactor.stages._marks import bracket_closer_end
from secret_redactor.stages._marks import strip_trailing_marks
from secret_redactor.stages._option_passwords import option_passwords
from secret_redactor.stages._paths import password_name_before_path
from secret_redactor.stages._text import TextView
from secret_redactor.stages._token_splits import option_name_start
from secret_redactor.stages._urls import Url
from secret_redactor.stages._value_shapes import has_value_shape
from secret_redactor.stages._written_forms import builtin_written_forms

CREDENTIAL_PARAMETERS: Mapping[str, Kind] = MappingProxyType(
    {
        'password': Kind.PASSWORD,
        'passwd': Kind.PASSWORD,
        'pwd': Kind.PASSWORD,
        'pass': Kind.PASSWORD,
        'token': Kind.TOKEN,
        'accesstoken': Kind.TOKEN,
        'refreshtoken': Kind.TOKEN,
        'idtoken': Kind.TOKEN,
        'privatetoken': Kind.TOKEN,
        'apitoken': Kind.TOKEN,
        'authtoken': Kind.TOKEN,
        'oauthtoken': Kind.TOKEN,
        'xamzsecuritytoken': Kind.TOKEN,
        'apikey': Kind.API_KEY,
        'key': Kind.API_KEY,
        'subscriptionkey': Kind.API_KEY,
        'auth': Kind.SECRET,
        'secret': Kind.SECRET,
        'clientsecret': Kind.SECRET,
        'signature': Kind.SECRET,
        'sig': Kind.SECRET,
        'xamzsignature': Kind.SECRET,
        'xgoogsignature': Kind.SECRET,
        'oauthsignature': Kind.SECRET,
        'credential': Kind.SECRET,
    }
)
"""The URL query and fragment parameter names whose values are credentials, with the kind each names.

A name is looked up lowercased with `-` and `_` removed, so `access_token` and `Access-Token` both
read as `accesstoken`.
"""

CREDENTIAL_HEADERS: Mapping[str, Kind] = MappingProxyType(
    {
        'x-api-key': Kind.API_KEY,
        'api-key': Kind.API_KEY,
        'x-auth-token': Kind.TOKEN,
        'private-token': Kind.TOKEN,
        'x-access-token': Kind.TOKEN,
    }
)
"""The HTTP header names, besides `Authorization`, whose values are credentials, lowercased, with their kinds."""

_HEADER_START = r'(?<![A-Za-z0-9_-])(?P<quote>["\']?)'

_HEADER_SEPARATOR = r'(?P=quote)[ \t]*:[ \t]*["\']?'

_AUTHORIZATION = re.compile(
    _HEADER_START + r'authorization' + _HEADER_SEPARATOR + r'(?P<scheme>bearer|token|basic)[ \t]+',
    re.ASCII | re.IGNORECASE,
)

VENDOR_SCHEMES: Mapping[str, Kind] = MappingProxyType(
    {
        'splunk': Kind.TOKEN,
        'geniekey': Kind.API_KEY,
        'ssws': Kind.TOKEN,
        'deepl-auth-key': Kind.API_KEY,
        'klaviyo-api-key': Kind.API_KEY,
        'bot': Kind.TOKEN,
        'apikey': Kind.API_KEY,
        'zoho-oauthtoken': Kind.TOKEN,
    }
)
"""The `Authorization` scheme words, besides `Bearer`, `Token` and `Basic`, that vendors document before a credential.

Each word is lowercased and names the kind of the value after it.
"""

_VENDOR_SCHEME_MIN_LENGTH = 8
"""The shortest value read after a vendor scheme word, by the shared value-shape test."""

_VENDOR_AUTHORIZATION = re.compile(
    _HEADER_START
    + r'authorization'
    + _HEADER_SEPARATOR
    + '(?P<scheme>'
    + '|'.join(re.escape(scheme) for scheme in VENDOR_SCHEMES)
    + r')[ \t]+',
    re.ASCII | re.IGNORECASE,
)

_DIGITS = frozenset('0123456789')

_NAMED_HEADER = re.compile(
    _HEADER_START + '(?P<name>' + '|'.join(re.escape(name) for name in CREDENTIAL_HEADERS) + ')' + _HEADER_SEPARATOR,
    re.ASCII | re.IGNORECASE,
)

_SEPARATOR = re.compile('[;,]')

_BRACKET_ANCHOR = re.compile('[([{,]')

_CLOSERS = {')': '(', ']': '[', '}': '{'}

_CURL = re.compile(r'(?<![A-Za-z0-9_-])curl(?![A-Za-z0-9_-])', re.ASCII)

_CURL_USER_FLAG = re.compile(r'(?<![A-Za-z0-9_-])(?:--user[ \t]+|-u[ \t]*)(?=[^\s-])', re.ASCII)

_MYSQL_CLIENT = re.compile(
    r'(?<![A-Za-z0-9_./:-])(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump|mariadb-admin)(?![A-Za-z0-9_./:-])',
    re.ASCII,
)
"""A MySQL or MariaDB client program that takes its password glued to `-p`, named as a word of its own."""

_SHORT_PASSWORD_FLAG = re.compile(r'(?<![^\s`"\'])-p(?=[^\s-])', re.ASCII)
"""The `-p` of a client, at the start of a token, with a value glued to it."""

_GLUED_STAND_IN = re.compile(r'\{\{[^{}\n]*\}\}|<[^<>\n]*>')
"""A reference in double braces or a word in angle brackets that may hold blanks, glued to the `-p` flag."""

_CLIENT_LONG_OPTION = re.compile(
    r'(?:pager|password[123]?|pipe|plugin[-_]dir|plugin[-_]authentication[-_][a-z_-]+|port|print-defaults'
    r'|print-query-on-error|progress-reports|prompt|protocol|parallel)(?=[=\s"\'`]|\Z)',
    re.ASCII,
)
"""A long option name of these clients that begins with `p`, written after one dash where two were meant."""

_ARRAY_ITEM = re.compile(r'[ \t]*,[ \t]*(?:"(?P<double>[^"\n]*)"|\'(?P<single>[^\'\n]*)\')')
"""The next item of an exec array: a comma and a string quoted on its line, with blanks around the comma."""

_BOT_SEGMENT = re.compile(r'bot[0-9]+:', re.ASCII)


class CredentialSource(StrEnum):
    """The recognizer that found a credential position."""

    USERINFO = 'userinfo'
    """The password of a URL userinfo, `scheme://user:PASS@host`."""
    QUERY = 'query'
    """A URL query or fragment value whose parameter name is in `CREDENTIAL_PARAMETERS`."""
    CONNECTION_STRING = 'connection string'
    """A `password=`, `pwd=` or `user password=` value of a connection string, or of an option such as `--password=`."""
    CURL_USER = 'curl user'
    """The password of the `USER:PASS` argument of `curl -u` or `curl --user`."""
    CLIENT_PASSWORD = 'client password'
    """The password glued to the `-p` of a MySQL or MariaDB client, as in `mysql -u app -pPASS`."""
    OPTION_PASSWORD = 'option password'
    """The word after a client's password option, as in `sqlcmd -U app -P PASS`, or the item after it in a list.

    The list form is a bracketed list of quoted items, as in `["sqlcmd", "-P", "PASS"]`.
    """
    BOT_PATH = 'bot path'
    """The `<id>:<token>` part of a `/bot<id>:<token>` URL path segment."""
    HEADER = 'header'
    """The value of an `Authorization` header or of a header named in `CREDENTIAL_HEADERS`."""


@dataclass(frozen=True, slots=True)
class CredentialPosition:
    """A value that is a credential by its position.

    Attributes:
        start: The offset of the value's first character.
        end: The offset just past the value.
        kind: The kind the position names.
        source: The recognizer that found it.
        anchors: The offsets the recognizer anchored at: the start of the URL, of the header name and of
            the quote before it, of the connection-string parameter name, of the dashes of an option, of
            `curl` and of its flag, of a MySQL or MariaDB client's name and of its `-p`, or of a client
            of the password-option table and of its option.
            A rule stage reports no position with an anchor in a token that a placeholder borders.
            Positions are compared without their anchors, so one value two anchors reach is one position.
    """

    start: int
    end: int
    kind: Kind
    source: CredentialSource
    anchors: tuple[int, ...] = field(compare=False)


def is_url_stand_in(text: str, start: int, end: int) -> bool:
    """Tell whether a URL userinfo password or credential-named query or fragment value stands in for a credential.

    Such a value is ASCII capital letters in two or more parts joined by single `_`, as documentation
    writes the place of a key, `?key=YOUR_API_KEY`, or of a password, `https://user:YOUR_PASSWORD@host`.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the whole value, split at every `_`, gives two or more parts that each hold only `A` to `Z`.
    """
    parts = text[start:end].split('_')
    return len(parts) > 1 and all(part.isascii() and part.isalpha() and part.isupper() for part in parts)


URL_STAND_IN_SOURCES = frozenset({CredentialSource.USERINFO, CredentialSource.QUERY})
"""The sources of the credential positions where `is_url_stand_in` applies."""


def credential_parameter_kind(name: str) -> Kind | None:
    """Return the kind a URL parameter name names, when it names a credential.

    Args:
        name: The parameter name as written.

    Returns:
        The kind from `CREDENTIAL_PARAMETERS`, or `None` for any other name.
    """
    return CREDENTIAL_PARAMETERS.get(name.lower().replace('-', '').replace('_', ''))


def _url_positions(view: TextView, url: Url) -> Iterator[CredentialPosition]:
    text = view.text
    if url.password is not None:
        yield CredentialPosition(*url.password, Kind.PASSWORD, CredentialSource.USERINFO, (url.start,))
    for parameter in (*url.query, *url.fragment_parameters):
        if parameter.value is None:
            continue
        kind = credential_parameter_kind(text[parameter.name[0] : parameter.name[1]])
        if kind is not None:
            start, end = parameter.value
            yield CredentialPosition(start, _through_stand_in(view, start, end), kind, CredentialSource.QUERY, (url.start,))
    for start, end in url.path:
        match = _BOT_SEGMENT.match(text, start, end)
        if match is not None and match.end() < end:
            yield CredentialPosition(start + 3, end, Kind.TOKEN, CredentialSource.BOT_PATH, (url.start,))


def _through_stand_in(view: TextView, start: int, end: int) -> int:
    """Return where a value read inside its token ends, or the end of the stand-in that spans tokens it opens with.

    Returns:
        The end of the stand-in (`TextView.stand_in_end`) when one opens at `start`, otherwise `end`.
    """
    stand_in = view.stand_in_end(start)
    return end if stand_in is None else stand_in


def _header_positions(view: TextView) -> Iterator[CredentialPosition]:
    text = view.text
    yield from (position for _, position in authorization_schemes(view))
    for match in _NAMED_HEADER.finditer(text):
        yield from _header_value(view, match, CREDENTIAL_HEADERS[match['name'].lower()])


def authorization_schemes(view: TextView) -> Iterator[tuple[tuple[int, int], CredentialPosition]]:
    """Find the scheme word of every `Authorization` header whose value is a credential position.

    The scheme words are `Bearer`, `Token` and `Basic` and those of `VENDOR_SCHEMES`, read with the
    header reader `credential_positions` uses: after a vendor word only a value of 8 characters or more
    that holds a digit and passes the shared value-shape test counts. The value is the one the header
    reader ends, which can run past the interval `credential_positions` gives, as for a value that opens
    with a command substitution holding another stand-in.

    Yields:
        For each such header, the span from the start of the scheme word to the start of the value,
        the blanks between them included, and the credential position of the value.
    """
    text = view.text
    for match in _AUTHORIZATION.finditer(text):
        kind = Kind.PASSWORD if match['scheme'].lower() == 'basic' else Kind.TOKEN
        for position in _header_value(view, match, kind):
            yield (match.start('scheme'), position.start), position
    for match in _VENDOR_AUTHORIZATION.finditer(text):
        for position in _header_value(view, match, VENDOR_SCHEMES[match['scheme'].lower()]):
            if _holds_digit(text, position.start, position.end) and has_value_shape(
                text,
                position.start,
                position.end,
                min_length=_VENDOR_SCHEME_MIN_LENGTH,
                forms=builtin_written_forms(),
                inert=view.inert,
            ):
                yield (match.start('scheme'), position.start), position


def _holds_digit(text: str, start: int, end: int) -> bool:
    """Tell whether a value holds an ASCII digit, as a generated credential does and a stand-in such as `{token}` does not.

    Returns:
        Whether one of the characters `0` to `9` stands in the value.
    """
    return any(character in _DIGITS for character in text[start:end])


def _header_value(view: TextView, match: re.Match[str], kind: Kind) -> Iterator[CredentialPosition]:
    start = match.end()
    end = view.value_end(start)
    if start < end and not view.overlaps_placeholder(match.start(), start):
        anchors = tuple(sorted({match.start(), match.end('quote')}))
        yield CredentialPosition(start, end, kind, CredentialSource.HEADER, anchors)


def _connection_positions(view: TextView) -> Iterator[CredentialPosition]:
    """Yield the connection-string and option passwords of a text.

    A `password=`, `pwd=` or `user password=` parameter is read at the start of a token, after a
    `;` or a `,` that separates parameters, and inside a bracket: right after a glued `(`, `[` or
    `{`, or after a glued `,` while such a bracket opened before it on its line, as in
    `login(password=...)`, `[password=...]` and `connect(host=db,password=...)`. Inside a bracket
    the parameter is read as at the start of a token, so a value that is a path as a whole is no
    password; a command-line option is read only where it opens a token (`_option_position`). The
    value ends before the closer of a bracket that opened before the name (`bracket_closer_end`),
    so that closer stays outside the password, and a value that is only such a closer, as in
    `login(password=)`, is empty. A bracket that stands inside a password already read gives no
    password of its own: that value holds it.
    """
    text = view.text
    brackets = view.open_brackets
    token_starts = [start for start, _ in view.tokens]
    separator_ends = [match.end() for match in _SEPARATOR.finditer(text) if separates_parameters(view, match.start())]
    read = [
        position
        for anchor, at_token_start in (*((start, True) for start in token_starts), *((end, False) for end in separator_ends))
        for position in _parameter_position(view, anchor, at_token_start=at_token_start)
    ]
    read.extend(position for token_start in token_starts for position in _option_position(view, token_start))
    yield from read
    ordered = sorted((position.start, position.end) for position in read)
    starts = [start for start, _ in ordered]
    reaches = list(accumulate((end for _, end in ordered), max))
    reach = -1
    for match in _BRACKET_ANCHOR.finditer(text):
        anchor = match.end()
        if text[match.start()] == ',' and not brackets.any_open(match.start()):
            continue
        before = bisect_right(starts, anchor)
        if anchor < reach or (before and reaches[before - 1] > anchor):
            continue
        for position in _parameter_position(view, anchor, at_token_start=True):
            reach = max(reach, position.end)
            yield position


def _parameter_position(view: TextView, anchor: int, *, at_token_start: bool) -> Iterator[CredentialPosition]:
    """Yield the password of a `password=`, `pwd=` or `user password=` parameter that starts at an anchor.

    The value takes the connection-string value end (`connection_value`) without the closers and
    the comma of a bracket that opened before the name (`bracket_closer_end`); a value that is only
    such a closer is empty, and at the start of a token a value that is a path as a whole is no
    password (`password_name_before_path`).
    """
    text = view.text
    match = PASSWORD_PARAMETER.match(text, anchor)
    if match is None or view.overlaps_placeholder(*match.span()):
        return
    start, end = connection_value(view, match.end())
    end = _without_bracket_closer(view, start, end)
    if start < end and not (at_token_start and password_name_before_path(text, match.span(), (start, end))):
        yield CredentialPosition(start, end, Kind.PASSWORD, CredentialSource.CONNECTION_STRING, (anchor,))


def _without_bracket_closer(view: TextView, start: int, end: int) -> int:
    """Return the end of a value without the closers and the comma of a bracket opened before its name.

    The end is the one `bracket_closer_end` returns; a value that is only a closer of a bracket open
    before it gives `start`, so it is empty.
    """
    text = view.text
    brackets = view.open_brackets
    end = bracket_closer_end(text, start, end, brackets)
    if end - start == 1 and text[start] in _CLOSERS and brackets.count(start, _CLOSERS[text[start]]) > 0:
        return start
    return end


def _option_position(view: TextView, token_start: int) -> Iterator[CredentialPosition]:
    """Yield the password of a command-line option named `password` or `pwd` that opens a token.

    The option is one or two dashes, the name `password` or `pwd` in any letter case, and a glued
    `=` (`option_name_start`), so `--password=`, `-password=` and `--pwd=` are read as the bare
    `password=` at the start of a token is, while `--pass=`, `--db-password=` and `-Dpassword=` are
    no such option.
    An option whose value opens with an inner `password=` or `pwd=` that starts an assignment of
    its own (`option_inner_name`), as `--from-literal=password=VALUE` does, reads that inner name
    as `--password=` is read.
    Its value follows the shared value end (`TextView.value_at`), without a final
    `,` that separates it from the next assignment of a list (`list_comma_end`), never the
    connection-string one, so neither an `&` nor a `;` before a parameter name of one word ends a
    password, and a value that is a path as a whole is no password (`password_name_before_path`).
    No token starts inside a placeholder, and no value is read from inside one, so an option whose
    dashes or name a placeholder holds gives nothing.
    """
    text = view.text
    name_start = option_name_start(text, token_start, len(text))
    match = PASSWORD_PARAMETER.match(text, name_start) if name_start > token_start else None
    if match is None and name_start > token_start:
        option = OPTION_NAME.match(text, name_start)
        inner = option_inner_name(text, option.end()) if option is not None else None
        if inner is not None:
            match = PASSWORD_PARAMETER.fullmatch(text, inner[0], inner[1] + 1)
    if match is None:
        return
    start, end = view.value_at(match.end())
    end = list_comma_end(text, start, end)
    if start < end and not password_name_before_path(text, match.span(), (start, end)):
        yield CredentialPosition(start, end, Kind.PASSWORD, CredentialSource.CONNECTION_STRING, (token_start,))


def curl_positions(view: TextView) -> Iterator[CredentialPosition]:
    """Yield the password of every `curl -u` or `curl --user` argument of a text, with `curl` earlier in the same command."""
    text = view.text
    curls = [match.start() for match in _CURL.finditer(text) if not view.overlaps_placeholder(*match.span())]
    if not curls:
        return
    for match in _CURL_USER_FLAG.finditer(text):
        flag = match.start()
        index = bisect_right(curls, flag) - 1
        if index < 0 or curls[index] < view.command_start(flag) or view.overlaps_placeholder(*match.span()):
            continue
        start, end = view.value_at(match.end())
        colon = text.find(':', start, end)
        password_end = _through_stand_in(view, colon + 1, end) if colon >= 0 else end
        if 0 <= colon < password_end - 1:
            yield CredentialPosition(colon + 1, password_end, Kind.PASSWORD, CredentialSource.CURL_USER, (curls[index], flag))


def mysql_positions(view: TextView) -> Iterator[CredentialPosition]:
    """Yield the password glued to the `-p` of a MySQL or MariaDB client.

    The clients `mysql`, `mysqldump`, `mysqladmin`, `mariadb`, `mariadb-dump` and `mariadb-admin`
    document `-p` with the password glued to it and no blank between (`_MYSQL_CLIENT`), as in
    `mysql -u app -pPASS shop`. The flag opens a token after the client's name in the same command,
    which continues onto the next line after a line ending in `\\`, and a value is glued to it, so
    `-p` alone and `-p 3306` give nothing, and `-pthread`, `ssh -p2222` or `psql -p5432` after no
    such client give nothing either. The client's name is no argument of an option, as `mysql` is
    in `docker run --name mysql -p3306:3306`, and only options, their arguments and one word right
    after the name, such as a database name, stand between it and the flag (`_reach`), so a sentence
    that names a client before another command's `-p` gives nothing; a bare `--` ends the options of
    the command before it, so a client after it is read, as in
    `kubectl exec -it db-0 -- mysql -uroot -pPASS`. An exec array writes the same command as quoted
    items with commas between them, as a Compose healthcheck does in
    `test: ["CMD", "mysql", "-uroot", "-pPASS"]`: after a name that stands alone in quotes the items
    are the words (`_reach`), and the item before the name tells whether the name is an option's
    argument (`_names_an_argument`). What is glued to the flag is read by
    `_glued_value`: a quoted password, as in `-p'PASS'` or `-p\\"PASS\\"` inside a JSON string, comes
    back without its quotes, and a `;`, `&` or `|` ends an unquoted value, as in `mysql -pPASS; ls`.
    A command substitution glued to the flag, as in `-p$(cat /run/secrets/db)`, reads the password
    from elsewhere and gives nothing, closed or not. A value that is one of the view's client ports
    (`TextView.client_ports`, by default `3306`, the documented default port of a MySQL server) is
    the port typed after `-p` where `-P` was meant, as in `mysql -u root -p3306`, and gives nothing,
    also with the sentence mark or closing bracket a sentence puts after it (`strip_trailing_marks`),
    as in `-p3306,` before a blank.
    A token that the option position reads whole, as
    `-password=PASS` and `-pwd=PASS` (`_option_position`), gives nothing here either, so its name
    stays visible as after any other command, and so does a token that spells one of the clients'
    long option names after one dash, as `-port=3307` or `-protocol=tcp` (`_CLIENT_LONG_OPTION`).
    """
    text = view.text
    clients = [
        match
        for match in _MYSQL_CLIENT.finditer(text)
        if not view.overlaps_placeholder(*match.span()) and not _names_an_argument(text, match)
    ]
    if not clients:
        return
    starts = [client.start() for client in clients]
    reaches = [
        _reach(text, client, starts[index + 1] if index + 1 < len(starts) else len(text))
        for index, client in enumerate(clients)
    ]
    for match in _SHORT_PASSWORD_FLAG.finditer(text):
        flag = match.start()
        index = bisect_right(starts, flag) - 1
        if (
            index < 0
            or starts[index] < view.command_start(flag)
            or view.overlaps_placeholder(*match.span())
            or flag > reaches[index]
        ):
            continue
        if PASSWORD_PARAMETER.match(text, flag + 1) is not None or _CLIENT_LONG_OPTION.match(text, flag + 1):
            continue
        value = _glued_value(view, match.end())
        if value is None:
            continue
        start, end = value
        port = text[start : strip_trailing_marks(text, start, end)]
        if start < end and not text.startswith('$(', start) and port not in view.client_ports:
            yield CredentialPosition(start, end, Kind.PASSWORD, CredentialSource.CLIENT_PASSWORD, (starts[index], flag))


def _glued_value(view: TextView, at: int) -> tuple[int, int] | None:
    """Return the value glued to a client's `-p` flag at an offset, or nothing when no value is glued.

    A backtick, a quote that closes one opened right before the flag, a quote that a blank follows
    and a quote with no closing quote on its line, as the `"` that ends a JSON string in
    `"mysql -p"}`, are no glued value, and a glued `;`, `&` or `|` leaves an empty one. An escaped
    quote opens the value as a quote does, so in `-p\\"PASS\\"` inside a JSON string the value is
    `PASS`, up to the same escaped quote on its line; without one nothing is glued
    (`escaped_quote_value`). Any other value
    follows the shared value end (`TextView.value_at`), runs through a stand-in that spans tokens
    (`_through_stand_in`) and, unquoted, ends before its first `;`, `&` or `|`.

    Returns:
        The value's start and end, or `None`.
    """
    text = view.text
    glued = text[at]
    escaped = escaped_quote_value(text, at)
    if escaped is not None:
        return escaped
    if glued == '`':
        return None
    if glued in '"\'':
        close = text.find(glued, at + 1)
        if text[at - 3 : at - 2] == glued or text[at + 1 : at + 2].isspace() or close < 0 or '\n' in text[at + 1 : close]:
            return None
    stand_in = _GLUED_STAND_IN.match(text, at)
    if stand_in is not None and view.inert.is_inert(text, *stand_in.span()):
        return None
    start, end = view.value_at(at)
    end = _through_stand_in(view, start, end)
    if glued not in '"\'':
        end = next((offset for offset in range(start, end) if text[offset] in COMMAND_ENDS), end)
    return start, end


def _is_option_argument(text: str, start: int) -> bool:
    """Tell whether the word at an offset is the argument of an option, as `mysql` is in `--name mysql`.

    Reads back from the offset over spaces and tabs and the one word before them, never further. A
    bare `--` ends the options of the command before it, so the word after it is the command it
    runs, as `mysql` is in `kubectl exec -it db-0 -- mysql`, and no argument.

    Returns:
        Whether blanks and a word that opens with `-` stand right before the offset, a word that
        ends a command with `;`, `&` or `|` and a bare `--` aside.
    """
    blank = start
    while blank > 0 and text[blank - 1] in ' \t':
        blank -= 1
    if blank == start:
        return False
    word = blank
    while word > 0 and not text[word - 1].isspace():
        word -= 1
    return word < blank and text[word] == '-' and text[blank - 1] not in COMMAND_ENDS and text[word:blank] != '--'


def _options_reach(text: str, start: int, end: int) -> int:
    """Return how far only options, their arguments and one word right after a client's name stand.

    Each word there opens with `-`, or follows a word that does, as `-u root` and `-h db.example.com`
    do, or is the one word right after the name, as `shop` is in `mysql shop -pPASS`, so a sentence
    that names a client before another command's `-p` reads no such flag. A `\\` that ends a line
    continues the command and is no word, and an argument quoted on its line is one word
    (`command_words`), as in `-e 'CREATE DATABASE shop;'`, while a word that ends in `;`, `&` or
    `|` ends it (`COMMAND_ENDS`), so in `mysql -u root -p; ssh -p2222` the second flag is another
    command's. The words are read once, from `start` up to `end`, the next client's name.

    Returns:
        The start of the first word that is neither an option, the argument of one nor the word right
        after the name, or of the first word after one that ends the command, or `end` when there is
        none: a flag at or before it follows only such words.
    """
    previous_option = True
    for first, last in command_words(text, start, end):
        is_option = text[first] == '-'
        if not is_option and not previous_option:
            return first
        if text[last - 1] in COMMAND_ENDS:
            return last
        previous_option = is_option and '=' not in text[first:last]
    return end


def _quoted_name(text: str, client: re.Match[str]) -> bool:
    """Tell whether a client's name stands alone in quotes, as `"mysql"` does in an exec array.

    Returns:
        Whether the same quote stands right before the name and right after it.
    """
    quote = text[client.end() : client.end() + 1]
    return quote in {'"', "'"} and client.start() > 0 and text[client.start() - 1] == quote


def _item_before(text: str, quote: int) -> str | None:
    """Return the item of an exec array that stands right before the item whose quote opens at an offset.

    Reads back over the comma between the two items and the blanks around it, and no further than
    the opening quote of the item before.

    Returns:
        What the quotes of the item before enclose, or `None` when no comma after a string quoted on
        its line stands there.
    """
    at = quote
    while at > 0 and text[at - 1] in ' \t':
        at -= 1
    if at == 0 or text[at - 1] != ',':
        return None
    at -= 1
    while at > 0 and text[at - 1] in ' \t':
        at -= 1
    if at == 0 or text[at - 1] not in {'"', "'"}:
        return None
    opening = text.rfind(text[at - 1], 0, at - 1)
    if opening < 0 or '\n' in text[opening:at]:
        return None
    return text[opening + 1 : at - 1]


def _names_an_argument(text: str, client: re.Match[str]) -> bool:
    """Tell whether a client's name is the argument of an option and so no command of its own.

    For a name that stands alone in quotes the item before it decides, as `"--name"` does in
    `["docker", "run", "--name", "mysql", "-p3306:3306"]`, and with no item there the word before
    its opening quote, as in `--name "mysql"`; a bare name is read by `_is_option_argument`.

    Returns:
        Whether an option stands right before the name, a bare `--` aside.
    """
    if not _quoted_name(text, client):
        return _is_option_argument(text, client.start())
    item = _item_before(text, client.start() - 1)
    if item is None:
        return _is_option_argument(text, client.start() - 1)
    return is_option_item(item)


def _array_reach(text: str, start: int, end: int) -> int:
    """Return how far only options, their arguments and one item right after a client's name stand in an exec array.

    Each item is one word whatever its quotes enclose, blanks included (`_ARRAY_ITEM`): an option
    when it opens with `-`, and the item after an option, or the one item right after the name, may
    stand before the flag, as `_options_reach` reads the words of a shell command. Anything that is
    no comma and quoted item ends the items, as the closing bracket does.

    Returns:
        The start of the first item that is neither an option, the argument of one nor the item right
        after the name, or the end of the last item when there is none: a flag at or before it follows
        only such items.
    """
    previous_option = True
    position = start
    while (item := _ARRAY_ITEM.match(text, position, end)) is not None:
        enclosed = item['double'] if item['double'] is not None else item['single']
        is_option = enclosed.startswith('-')
        if not is_option and not previous_option:
            return item.start()
        previous_option = is_option and '=' not in enclosed
        position = item.end()
    return position


def _reach(text: str, client: re.Match[str], end: int) -> int:
    """Return how far only options, their arguments and one word right after a client's name stand.

    After a name that stands alone in quotes the words start past its closing quote: they are the
    items of an exec array when a comma and a quoted item follow (`_array_reach`), and the words of
    a shell command otherwise (`_options_reach`), as after a bare name.

    Returns:
        The offset that `_array_reach` or `_options_reach` returns for the words after the name.
    """
    after = client.end()
    if not _quoted_name(text, client):
        return _options_reach(text, after, end)
    if _ARRAY_ITEM.match(text, after + 1, end) is None:
        return _options_reach(text, after + 1, end)
    return _array_reach(text, after + 1, end)


def credential_positions(view: TextView) -> list[CredentialPosition]:
    """Find every credential position of a text.

    The positions are URL userinfo passwords; URL query and fragment values whose parameter name is
    in `CREDENTIAL_PARAMETERS` (a value holding `&` or `;` stays whole unless what follows starts
    the next `name=value`); connection-string `password=`, `pwd=` and `user password=` values after
    `;`, after a `,` that starts the next parameter of the Redis client form, at the start of a
    token, or right after a glued `(`, `[` or `{` or a glued `,` inside such a bracket, by the
    connection-string value end (`connection_value`) without the closer and the comma of a bracket
    opened before the name (`bracket_closer_end`); the value of a command-line
    option named `password` or `pwd` at the start of a token, as `--password=`, `-password=` or
    `--pwd=`, by the shared value end, unless that value is a path as a whole (`_option_position`);
    a final `,` that separates a connection-string or option value from the next assignment of a
    list is no part of it (`list_comma_end`); the password after the first
    `:` of the argument of `curl -u` or `curl --user`, with `curl` earlier in the same command,
    which continues onto the next line after a line ending in `\\`; the password glued to the `-p` of a
    MySQL or MariaDB client earlier in the same command (`mysql_positions`); the word after the
    password option of a client of the view's table, as `sqlcmd -P PASS`, `redis-cli -a PASS` or
    `ldapsearch -w PASS` (`option_passwords`), also as the item after that option in a bracketed list,
    as `["redis-cli", "-a", "PASS"]` (`list_option_passwords`); the `<id>:<token>` part of a
    `/bot<id>:<token>` URL path segment; and the values of `Authorization: Bearer|Token|Basic`, of
    `Authorization:` after a scheme word of `VENDOR_SCHEMES` (a value of 8 characters or more that
    holds an ASCII digit and passes the shared value-shape test) and of the headers in
    `CREDENTIAL_HEADERS`, bare, inside `-H "..."` or JSON-like, each running to a
    quote, backtick or whitespace, or to a `;` before it at which a parameter name of several words
    starts (`TextView.value_end`).
    The value after an inner `password=` or `pwd=` that opens the value of another option, as in
    `--from-literal=password=...`, is a position as the value of `--password=` is (`_option_position`).
    A value of any of these positions but the userinfo and the path
    segment that opens with a stand-in that spans tokens runs to its closing bracket
    (`TextView.stand_in_end`), past the end of its token or URL, as `?token=<your token>&page=2`
    does, and every other value keeps clear of the brackets of such a stand-in
    (`TextView.stand_in_bound`). Each position carries the offsets
    its recognizer anchored at, so a rule stage can leave out the positions anchored in a token that
    a placeholder borders, while the allowlist and the widening of findings still see them all.

    Args:
        view: The scanned text.

    Returns:
        The non-empty positions, sorted by start, end and source, without duplicates.
    """
    positions: set[CredentialPosition] = set()
    for url in view.urls:
        positions.update(_url_positions(view, url))
    positions.update(_header_positions(view))
    positions.update(_connection_positions(view))
    positions.update(curl_positions(view))
    positions.update(mysql_positions(view))
    positions.update(
        CredentialPosition(start, end, Kind.PASSWORD, CredentialSource.OPTION_PASSWORD, (client, option))
        for reader in (option_passwords, list_option_passwords)
        for start, end, client, option in reader(view)
    )
    bounded = (replace(position, end=view.stand_in_bound(position.start, position.end)) for position in positions)
    kept = {position for position in bounded if position.start < position.end}
    return sorted(kept, key=lambda position: (position.start, position.end, position.source))

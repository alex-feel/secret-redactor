"""Recognizers of credential positions and assignments, and the components a finding widens to.

A credential position is a place whose value is a credential by its position alone, whatever the
value looks like: a URL userinfo password, a credential-named URL query or fragment value, a
connection-string password, the value of a command-line option named `password` or `pwd`, the
password of a `curl -u` argument, the token segment of a
`/bot<id>:<token>` URL path, and an authorization header value. An assignment is a name and its
value in one of the forms people write configuration in. The rule stages report what these
recognizers find, and the allowlist never vetoes a character of them, so both sides see the same
positions. `token_components` splits every token into the components a widened finding may grow
to, so a grown finding never swallows the name its value belongs to, nor a sentence written
without blanks around a value.

Every recognizer treats placeholders as hard delimiters: it never anchors inside one, and no value
it reports reaches into one. A credential position names the offsets it anchored at, so the rule
stages can apply the rule that nothing anchors in a token a placeholder borders.
"""

import re
from bisect import bisect_left
from bisect import bisect_right
from collections.abc import Iterator
from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import dataclass
from dataclasses import field
from dataclasses import replace
from enum import StrEnum
from types import MappingProxyType

from secret_redactor._intervals import Interval
from secret_redactor._types import Kind
from secret_redactor.stages._connection import HIGHEST_PORT
from secret_redactor.stages._connection import PASSWORD_PARAMETER
from secret_redactor.stages._connection import closing_semicolon_end
from secret_redactor.stages._connection import starts_documented_parameter
from secret_redactor.stages._marks import span_tail_start
from secret_redactor.stages._marks import strip_trailing_marks
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._paths import password_name_before_path
from secret_redactor.stages._setting_names import secret_name_kind
from secret_redactor.stages._text import TextView
from secret_redactor.stages._token_splits import OPTION_DASHES
from secret_redactor.stages._token_splits import follows_option_dashes
from secret_redactor.stages._token_splits import option_name_start
from secret_redactor.stages._token_splits import split_assignment
from secret_redactor.stages._token_splits import split_markdown
from secret_redactor.stages._urls import Url
from secret_redactor.stages._urls import find_url
from secret_redactor.stages._value_shapes import has_value_shape
from secret_redactor.stages._value_shapes import holds_unspaced_letter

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
_CONNECTION_SEPARATORS = ';,'
"""The characters that separate connection-string parameters: `;`, and `,` in the Redis client form."""
_NEXT_ASSIGNMENT = re.compile(r'[ \t]+[A-Za-z_][A-Za-z0-9_.-]*[ \t]*:?=(?!=)', re.ASCII)
"""Blanks and the name and `=` or `:=` of the next assignment of a list, as after `, ` in `a=1, b=2`."""
_CURL = re.compile(r'(?<![A-Za-z0-9_-])curl(?![A-Za-z0-9_-])', re.ASCII)
_CURL_USER_FLAG = re.compile(r'(?<![A-Za-z0-9_-])(?:--user[ \t]+|-u[ \t]*)(?=[^\s-])', re.ASCII)
_BOT_SEGMENT = re.compile(r'bot[0-9]+:', re.ASCII)
_ASSIGNMENT = re.compile(
    f'(?:{OPTION_DASHES}|(?<![A-Za-z0-9_.-]))'
    r'(?P<name>[A-Za-z_][A-Za-z0-9_.-]*)(?:=|[ \t]+=[ \t]+|[ \t]*:=[ \t]*|:[ \t]+)'
)
"""`NAME=VALUE`, `NAME = VALUE`, `NAME := VALUE` and `NAME: VALUE`; `export NAME=VALUE` and `.env` lines are the first form.

`NAME = VALUE` has blanks on both sides of the `=`, as TOML, INI and Python settings write it; a
blank on one side only, as in `NAME =VALUE` or `NAME= VALUE`, makes no assignment. A name that a
letter, digit, `_`, `.` or `-` precedes is no name, with one exception: a command-line option,
one or two dashes at the start of a token before a name and a glued `=` (`OPTION_DASHES`), is the
assignment of the name after its dashes, so `--password=VALUE` and `-Dpassword=VALUE` are the
assignments `password` and `Dpassword`. Every class is spelled out in ASCII; the pattern is
compiled without `re.ASCII` only so that the whitespace before an option is read as the token
scan reads it.
"""

_NAME_CHARACTER = re.compile(r'[\w.-]')
"""A character of the word glued to a separator: a letter or digit of any alphabet, `_`, `.` or `-`."""

_QUOTED_ASSIGNMENT = re.compile(
    r'(?P<quote>["\'])(?P<name>[A-Za-z_][A-Za-z0-9_.-]*)(?P=quote)[ \t]*:[ \t]*',
    re.ASCII,
)
"""JSON-like `"name": value` and `'name': value`."""

_KEY_VALUE_ATTRIBUTES = re.compile(
    r'(?<![A-Za-z0-9_:-])key[ \t]*=[ \t]*(?P<quote>["\'])(?P<name>[A-Za-z_][A-Za-z0-9_.-]*)(?P=quote)'
    r'[ \t\r\n]+value[ \t]*=[ \t]*(?=["\'])',
    re.ASCII,
)
"""The `key="NAME" value="VALUE"` attribute pair of an XML element.

.NET `appSettings` sections and NuGet configuration files write their settings this way.
"""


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
            the quote before it, of the connection-string parameter name, of the dashes of an option, or
            of `curl` and of its flag.
            A rule stage reports no position with an anchor in a token that a placeholder borders.
            Positions are compared without their anchors, so one value two anchors reach is one position.
    """

    start: int
    end: int
    kind: Kind
    source: CredentialSource
    anchors: tuple[int, ...] = field(compare=False)


@dataclass(frozen=True, slots=True)
class Assignment:
    """A name and the value assigned to it.

    Attributes:
        name: The identifier-like name.
        value: The non-empty value, by the shared value end, without a final `,` that separates it
            from the next assignment of a list; without its quotes when quoted.
    """

    name: Interval
    value: Interval


def credential_parameter_kind(name: str) -> Kind | None:
    """Return the kind a URL parameter name names, when it names a credential.

    Args:
        name: The parameter name as written.

    Returns:
        The kind from `CREDENTIAL_PARAMETERS`, or `None` for any other name.
    """
    return CREDENTIAL_PARAMETERS.get(name.lower().replace('-', '').replace('_', ''))


def list_comma_end(text: str, start: int, end: int) -> int:
    """Return where a value ends before the `,` that separates it from the next assignment of a list.

    In `login=L2, password=P2, region=eu1` each `,` that blanks and the next `NAME=` or `NAME :=`
    follow separates two assignments, as a `;` separates connection-string parameters, so it is no
    part of the value before it. A value of that one `,` alone keeps it.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        `end - 1` when the value ends in such a `,`, otherwise `end`.
    """
    if end - start > 1 and text[end - 1] == ',' and _NEXT_ASSIGNMENT.match(text, end):
        return end - 1
    return end


def connection_value(view: TextView, start: int) -> Interval:
    """Return the value of a connection-string parameter that starts at an offset.

    The value follows the shared value end for parameters: a `;` or `&` ends it only where the next
    `name=value` parameter starts, a name that may hold spaces after a `;`, a value that opens with a
    brace right after its `=` runs to its closing brace and ends there whatever follows it
    (`braced_values`), and a `,` ends it where the next parameter of the Redis client form starts
    (`parameter_boundaries`). A `;` that ends the
    token, before whitespace, a quote, a backtick or the end of the text, closes the last parameter
    and is no part of the value (`closing_semicolon_end`). A `,` that ends the value before blanks
    and the next `NAME=` or `NAME :=`, as in `password=..., region=eu1`, separates two assignments of
    a list and is no part of the value (`list_comma_end`). A quoted value runs to its closing quote,
    so a `;` before that quote stays in it.

    Args:
        view: The scanned text.
        start: The offset where the value starts.

    Returns:
        The value's interval, empty when no value starts at `start`.
    """
    text = view.text
    value_start, end = view.value_at(start, parameters=True)
    if value_start > start and text.startswith(text[start], end):
        return value_start, end
    return value_start, list_comma_end(text, value_start, closing_semicolon_end(text, value_start, end))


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
    for match in _AUTHORIZATION.finditer(text):
        kind = Kind.PASSWORD if match['scheme'].lower() == 'basic' else Kind.TOKEN
        yield from _header_value(view, match, kind)
    for match in _VENDOR_AUTHORIZATION.finditer(text):
        for position in _header_value(view, match, VENDOR_SCHEMES[match['scheme'].lower()]):
            if _holds_digit(text, position.start, position.end) and has_value_shape(
                text, position.start, position.end, min_length=_VENDOR_SCHEME_MIN_LENGTH
            ):
                yield position
    for match in _NAMED_HEADER.finditer(text):
        yield from _header_value(view, match, CREDENTIAL_HEADERS[match['name'].lower()])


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
    text = view.text
    token_starts = [start for start, _ in view.tokens]
    separator_ends = [match.end() for match in _SEPARATOR.finditer(text) if _separates_parameters(view, match.start())]
    for anchor, at_token_start in (*((start, True) for start in token_starts), *((end, False) for end in separator_ends)):
        match = PASSWORD_PARAMETER.match(text, anchor)
        if match is None or view.overlaps_placeholder(*match.span()):
            continue
        start, end = connection_value(view, match.end())
        if start < end and not (at_token_start and password_name_before_path(text, match.span(), (start, end))):
            yield CredentialPosition(start, end, Kind.PASSWORD, CredentialSource.CONNECTION_STRING, (anchor,))
    for token_start in token_starts:
        yield from _option_position(view, token_start)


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
        option = _OPTION_NAME.match(text, name_start)
        inner = option_inner_name(text, option.end()) if option is not None else None
        if inner is not None:
            match = PASSWORD_PARAMETER.fullmatch(text, inner[0], inner[1] + 1)
    if match is None:
        return
    start, end = view.value_at(match.end())
    end = list_comma_end(text, start, end)
    if start < end and not password_name_before_path(text, match.span(), (start, end)):
        yield CredentialPosition(start, end, Kind.PASSWORD, CredentialSource.CONNECTION_STRING, (token_start,))


def _separates_parameters(view: TextView, offset: int) -> bool:
    """Tell whether the `;` or `,` at an offset separates connection-string parameters.

    Every `;` does, as connection strings read it; a `,` does only where it starts the next parameter
    of the Redis client form.

    Returns:
        Whether the character separates parameters.
    """
    return view.text[offset] == ';' or view.parameter_boundary(offset, offset + 1) is not None


def _curl_positions(view: TextView) -> Iterator[CredentialPosition]:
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


def credential_positions(view: TextView) -> list[CredentialPosition]:
    """Find every credential position of a text.

    The positions are URL userinfo passwords; URL query and fragment values whose parameter name is
    in `CREDENTIAL_PARAMETERS` (a value holding `&` or `;` stays whole unless what follows starts
    the next `name=value`); connection-string `password=`, `pwd=` and `user password=` values after
    `;`, after a `,` that starts the next parameter of the Redis client form, or at the start of a
    token, by the connection-string value end (`connection_value`); the value of a command-line
    option named `password` or `pwd` at the start of a token, as `--password=`, `-password=` or
    `--pwd=`, by the shared value end, unless that value is a path as a whole (`_option_position`);
    a final `,` that separates a connection-string or option value from the next assignment of a
    list is no part of it (`list_comma_end`); the password after the first
    `:` of the argument of `curl -u` or `curl --user`, with `curl` earlier in the same command,
    which continues onto the next line after a line ending in `\\`; the `<id>:<token>` part of a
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
    positions.update(_curl_positions(view))
    bounded = (replace(position, end=view.stand_in_bound(position.start, position.end)) for position in positions)
    kept = {position for position in bounded if position.start < position.end}
    return sorted(kept, key=lambda position: (position.start, position.end, position.source))


def assignments(view: TextView) -> list[Assignment]:
    """Find every assignment of a text, whatever its name.

    The forms are `NAME=VALUE` (which covers `export NAME=VALUE` and `.env` lines), `NAME = VALUE`
    with spaces or tabs on both sides of the `=`, `NAME: VALUE` with a space or tab after the colon,
    `NAME := VALUE` with or without spaces, JSON-like `"name": value` or `'name': value`, and the
    attribute pair of an XML element, `key="NAME" value="VALUE"`, with the name quoted, one or more
    blanks or line breaks before `value` and a quoted value, in that order. The name matches
    `[A-Za-z_][A-Za-z0-9_.-]*` and is not glued to a preceding name character; in `NAME = VALUE` it is
    the word the blanks and the `=` follow. A command-line option written `--NAME=VALUE`,
    `-NAME=VALUE` or `-DNAME=VALUE` at the start of a token is the assignment of the name after its
    dashes (`OPTION_DASHES`), so `--password=VALUE` reads as `password=VALUE` and
    `-Dpassword=VALUE` as `Dpassword=VALUE`; a dashed name with any other separator, three dashes,
    and dashes after `=` or an opening bracket make no assignment. The value follows the shared value end and may itself be
    a URL; a final `,` before blanks and the next assignment of a list is no part of it
    (`list_comma_end`); a parameter of a connection string takes the connection-string value end
    (`connection_value`), so `;Password=...;` gives the password without the final `;`. An
    assignment whose name lies inside a URL, as a query parameter does, is left to the URL; a URL
    that is itself a connection-string parameter value ends where the next parameter starts, so
    the parameters after it are assignments. In `a=b=c` both `a` and `b` are assignments.

    Args:
        view: The scanned text.

    Returns:
        The assignments with a non-empty value, sorted by the start of the name.
    """
    text = view.text
    found: list[Assignment] = []
    for pattern in (_ASSIGNMENT, _QUOTED_ASSIGNMENT, _KEY_VALUE_ATTRIBUTES):
        for match in pattern.finditer(text):
            name = match.span('name')
            if view.overlaps_placeholder(match.start(), match.end()) or view.url_containing(name[0]) is not None:
                continue
            value = assigned_value(view, name, match.end())
            if value[0] < value[1]:
                found.append(Assignment(name, value))
    return sorted(found, key=lambda item: item.name)


def attribute_names(view: TextView) -> list[Interval]:
    """Return the names of the `key="NAME" value="VALUE"` attribute pairs of a text, whatever value follows them.

    A name is read as `assignments` reads it, a pair that a placeholder touches giving none; the name
    of a pair never lies inside a URL, because a quote ends a token. Unlike `assignments`, it keeps a
    name whose value is empty or a placeholder, as a first pass leaves it.

    Args:
        view: The scanned text.

    Returns:
        The names, sorted.
    """
    return sorted(
        match.span('name')
        for match in _KEY_VALUE_ATTRIBUTES.finditer(view.text)
        if not view.overlaps_placeholder(match.start(), match.end())
    )


_INNER_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_.-]*(?==)', re.ASCII)
"""An identifier-like name with a glued `=` at the start of an option's value."""
_OPTION_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_.-]*', re.ASCII)
_OPTION_CHARACTER = re.compile(r'[A-Za-z0-9_.-]', re.ASCII)
_BUILTIN_WORDS = NamingWords.builtin()
"""The naming words that decide whether an option's inner name names a secret, whatever words a stage was built with."""


def option_inner_name(text: str, separator: int) -> Interval | None:
    """Return the inner name that opens the value of a command-line option, when it names a secret.

    The `=` at `separator` ends the name of a command-line option at the start of a token
    (`OPTION_DASHES`), as in `--from-literal=`, and the option's value opens with an identifier-like
    name and a glued `=`, as in `--from-literal=password=VALUE`. When that inner name names a secret
    by the built-in naming words (`secret_name_kind`), whatever words a stage was built with, it
    starts an assignment of its own: the value is what follows its `=`, and the inner name is a
    component of its own, so neither the option nor the inner name is swallowed by a finding on the
    value. An inner `password=` or `pwd=` is also read as `--password=` is (`_option_position`).
    An inner name that names no secret, as `username=` in `--from-literal=username=admin`, leaves
    the option's value as it was, and a naming word before the option still takes that value whole.

    Args:
        text: The text holding the option.
        separator: The offset of the `=` after the option's name.

    Returns:
        The inner name's interval, or `None` when the `=` ends no option name or the option's value
        opens with no inner name that names a secret.
    """
    if text[separator : separator + 1] != '=':
        return None
    start = separator
    while start > 0 and _OPTION_CHARACTER.match(text, start - 1) is not None:
        start -= 1
    name_start = option_name_start(text, start, separator + 1)
    if name_start == start or _OPTION_NAME.fullmatch(text, name_start, separator) is None:
        return None
    inner = _INNER_NAME.match(text, separator + 1)
    if inner is None or secret_name_kind(_BUILTIN_WORDS, inner.group()) is None:
        return None
    return inner.span()


def glued_name(view: TextView, separator: int) -> Interval:
    """Return the name of an assignment whose separator stands at an offset: the word glued to it.

    The word is the run of letters, digits, `_`, `.` and `-`, in any alphabet, that ends at the
    separator or at the blanks right before it, as `token` does in `access token=` and in
    `access token := `, and `db-token` in `db-token=`. The characters of an assignment name
    (`assignments`) are such characters, so a naming word and an assignment read one name, and the
    word leaves out the dashes of a command-line option as an assignment name does
    (`option_name_start`): in `--password=` the name is `password`. A placeholder ends the word.

    Args:
        view: The scanned text.
        separator: The offset of the separator's first character.

    Returns:
        The name's interval, empty when no such character stands right before the separator or its blanks.
    """
    text = view.text
    end = separator
    while end > 0 and text[end - 1] in ' \t':
        end -= 1
    start = end
    while start > 0 and _NAME_CHARACTER.match(text, start - 1) and not view.overlaps_placeholder(start - 1, start):
        start -= 1
    return option_name_start(text, start, separator + 1), end


def assigned_value(view: TextView, name: Interval, start: int) -> Interval:
    """Return the value assigned to a name, by the shared value end or the connection-string one.

    The name of an assignment is the word glued to its separator, or separated from it by blanks
    only, whatever naming phrase that word ends: in `access token=...` and `access token := ...` the
    name is `token`. The name is a parameter of a connection string when it follows a `;` or a `,` that
    separates parameters (`;` always, `,` in the Redis client form), as every parameter after the
    first does, when such a separator that starts the next parameter lies in the value the shared
    value end gives, as after the first parameter, or when it is a connection-string password
    parameter (`password=`, `pwd=`), which the connection-string recognizer reads as one wherever it
    stands, alone or in the space-separated libpq form, though not after the dashes of a
    command-line option (`follows_option_dashes`): `--password=` is a parameter only as any other
    name is, by a separator before it or one after its value that starts the next parameter, so no
    `&` ends its value and a `;` that starts the next parameter does, while the recognizer of an
    option password reads that value on to the shared value end. A parameter's value then takes the
    connection-string value end (`connection_value`), so every rule ends the value where that
    recognizer does. Only
    the character right before that word decides, never one before an earlier word of the phrase, so
    a finding that replaces the first words of a naming phrase leaves the reading as it was. Either
    value ends before a final `,` that blanks and the next `NAME=` or `NAME :=` follow
    (`list_comma_end`).

    Args:
        view: The scanned text.
        name: The name's interval, the word glued to the separator; empty when no word stands there.
        start: The offset where the value starts.

    Returns:
        The value's interval, empty when no value starts at `start`.
    """
    text = view.text
    name_start, name_end = name
    value = view.value_at(start)
    boundary = view.parameter_boundary(*value)
    if (
        (
            0 < name_start < name_end
            and text[name_start - 1] in _CONNECTION_SEPARATORS
            and _separates_parameters(view, name_start - 1)
        )
        or (boundary is not None and text[boundary] in _CONNECTION_SEPARATORS)
        or (PASSWORD_PARAMETER.match(text, name_start, start) is not None and not follows_option_dashes(text, name_start))
    ):
        return connection_value(view, start)
    return value[0], list_comma_end(text, *value)


_CALL_START = re.compile(r'[A-Za-z_$][A-Za-z0-9_$.]*\(', re.ASCII)
"""A call: a name of ASCII letters, digits, `_`, `$` and `.` that does not open with a digit, glued to its `(`."""

_KEYWORD_ARGUMENT = re.compile(r'[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*', re.ASCII)
"""The name and `=` of a keyword argument, with or without blanks around the `=`, as in `default=` and `key = `."""

_BARE_ARGUMENT = re.compile(r'[A-Za-z0-9_$.]+', re.ASCII)
"""An unquoted argument: a variable, an attribute, a number, or the string prefix glued to the quote after it."""

_QUOTES = '"\'`'


def call_arguments(view: TextView, values: Sequence[Interval]) -> list[Interval]:
    """Return the quoted arguments of the calls that assigned values are.

    A value is a call when `_CALL_START` matches at its start inside the value: a name that does
    not open with a digit, glued to its `(`, as in `encrypt(`, `os.environ.get(` and `f(g(`. A name
    made only of `$`, as the shell command substitution `$(` is, makes no call, and neither does a
    name with `::`, a value that opens with a word and a blank, or one that opens with a bracket.
    A value is not read when it stands inside a quoted span of its line: an odd number of one of
    `"`, `'` or a backtick, each counted on its own, between the start of its line and the value.
    A line ends at `\\n` alone, so a lone `\\r` is a character like any other.

    The argument list is read from the end of the call's `(` to the end of its line, while the
    call is open and the character is not inside a placeholder. At each position the first of these
    that applies decides: a blank, a tab or a comma is passed over; a `)` closes the innermost open
    call, and the reading ends when the outer call closes; a quote opens an argument; a keyword
    `name=` (`_KEYWORD_ARGUMENT`) is passed over; a nested call (`_CALL_START`) opens a call; an
    unquoted argument (`_BARE_ARGUMENT`), a string prefix such as `b` or `rb` among them, is
    passed over; any other character ends the reading, as does a placeholder or the end of the line.

    The argument a quote opens is the interval `TextView.value_at` returns for that quote. When the
    quote closes on the line, that is the text between the quotes, and the reading goes on after
    the closing quote; when it does not, it is the text after the quote, read as an unquoted value
    is read, and the reading ends. An argument with no character is passed over. An argument whose
    end a placeholder cuts short is no whole argument, and the reading ends there without it.

    A value that starts before the offset where the reading of an earlier value ended is not read:
    that reading passed over it, as a nested call whose arguments it returned itself. The end of a
    line is looked up once per line and the quote counts run on from value to value, so each
    character of the text is read once.

    Args:
        view: The scanned text.
        values: Assigned values, sorted by start, as the values of `assignments` come.

    Returns:
        The quoted arguments without their quotes, sorted by start, each of at least one character and each once.
    """
    text = view.text
    found: list[Interval] = []
    read_to = 0
    line_end = -1
    counted_to = 0
    counts = dict.fromkeys(_QUOTES, 0)
    for start, end in values:
        if start < read_to:
            continue
        call = _CALL_START.match(text, start, end)
        if call is None or not call[0].strip('$('):
            continue
        if start > line_end:
            line_start = text.rfind('\n', counted_to, start) + 1
            if line_start > 0:
                counted_to = line_start
                counts = dict.fromkeys(_QUOTES, 0)
            line_end = text.find('\n', start)
            line_end = len(text) if line_end < 0 else line_end
        for quote in _QUOTES:
            counts[quote] += text.count(quote, counted_to, start)
        counted_to = start
        if any(count % 2 for count in counts.values()):
            continue
        depth = 1
        at = call.end()
        while at < line_end and depth and not view.overlaps_placeholder(at, at + 1):
            character = text[at]
            if character in ' \t,':
                at += 1
            elif character == ')':
                depth -= 1
                at += 1
            elif character in _QUOTES:
                argument_start, argument_end = view.value_at(at)
                if view.overlaps_placeholder(argument_end, argument_end + 1):
                    break
                if argument_start < argument_end:
                    found.append((argument_start, argument_end))
                if argument_end >= line_end or text[argument_end] != character:
                    break
                at = argument_end + 1
            elif (match := _KEYWORD_ARGUMENT.match(text, at, line_end)) is not None:
                at = match.end()
            elif (match := _CALL_START.match(text, at, line_end)) is not None:
                depth += 1
                at = match.end()
            elif (match := _BARE_ARGUMENT.match(text, at, line_end)) is not None:
                at = match.end()
            else:
                break
        read_to = at
    return found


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
    `curl -u` splits into user and password. The separators between components belong to none, so
    growing a finding to the components it shares a character with never swallows the name of the assignment or
    parameter it belongs to. Inside one token, the value of an assignment is split at no further
    `=`: a password may hold one, and a finding on part of such a value has to grow to all of it, so
    in `a=b=c` the components are `a` and `b=c`, except that an inner name that opens the value of a
    command-line option and names a secret starts an assignment of its own (`option_inner_name`), so
    in `--from-literal=password=VALUE` the components are `from-literal`, `password` and `VALUE`.
    A value that is a token of its own, as in `NAME = VALUE`
    and `NAME: VALUE`, is split as every token is, so in `conf: a=b` the components are `conf`, `a` and
    `b`, and in `Cookie: session=v` the cookie name stays a component of its own. A component ends
    before a sentence tail when the line goes on after it (`span_tail_start`): a period, or a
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
    curl_passwords = [position.start for position in _curl_positions(view)]
    urls = {url.start: url for url in view.urls}
    parts: list[Interval] = []
    for token_start, token_end in view.tokens:
        for piece_start, piece_end in split_markdown(text, token_start, token_end):
            position = piece_start
            url_start = find_url(text, piece_start, piece_end)
            while url_start is not None:
                url = urls[url_start]
                _plain_components(view, curl_passwords, position, url_start, parts)
                parts.extend(_url_components(url))
                position = url.end + 1
                url_start = find_url(text, url.end, piece_end)
            _plain_components(view, curl_passwords, position, piece_end, parts)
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


def _plain_components(view: TextView, curl_passwords: list[int], start: int, end: int, parts: list[Interval]) -> None:
    text = view.text
    index = bisect_left(curl_passwords, start + 1)
    if index < len(curl_passwords) and curl_passwords[index] < end:
        password = curl_passwords[index]
        parts.extend(((start, password - 1), (password, end)))
        return
    while start < end:
        split = split_assignment(text, start, end)
        if split is None:
            head_end = view.parameter_boundary(start, end)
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


_PORT_VALUE = re.compile(r'[0-9]{1,5}', re.ASCII)
_PORT_NAME = 'port'
_LINE_BREAK = re.compile('\n')


def port_parameters(text: str, found: Sequence[Assignment]) -> list[Interval]:
    """Return the values of the `port` parameters of key-value connection strings.

    A port parameter is an assignment named `port`, compared after `str.lower`, so `PORT` and
    `Port` count while `PGPORT` and `db_port` do not, whose value, without the punctuation a
    sentence puts after it (`strip_trailing_marks`), is one to five ASCII digits whose number is at
    most 65535, leading zeros included, as in libpq's `host=db.example.com port=5432 dbname=app` and
    Npgsql's `Host=...;Port=5432;Database=...`. Another assignment must stand on the same line, from
    the character after the last `\\n` before the port's name to the first `\\n` after its value, its
    name not `port` in any case, and a parameter name that a client library documents, followed
    directly by `=`, must start at its name's first character (`starts_documented_parameter`), as
    `host=`, `Server=` or `--dbname=` do. So a lone `port=5432` in prose, a list of ports such as
    `5432,5433`, a port in a JSON field and a port whose only other parameter on its line has a
    placeholder for its value, which is no assignment, are no port parameters here.

    The assignments of a line are found by bisection over the starts of the names, and whether a
    line holds such a parameter is decided once per line, so a line of many ports is walked once.

    Args:
        text: The text.
        found: The assignments of the text as `assignments` returns them, sorted by the start of the name.

    Returns:
        The port values, without the sentence mark, sorted by start.
    """
    starts = [assignment.name[0] for assignment in found]
    breaks: list[int] | None = None
    documented: dict[Interval, bool] = {}
    ports: list[Interval] = []
    for assignment in found:
        name_start, name_end = assignment.name
        if text[name_start:name_end].lower() != _PORT_NAME:
            continue
        start, end = assignment.value
        end = strip_trailing_marks(text, start, end)
        if _PORT_VALUE.fullmatch(text, start, end) is None or int(text[start:end]) > HIGHEST_PORT:
            continue
        if breaks is None:
            breaks = [match.start() for match in _LINE_BREAK.finditer(text)]
        before = bisect_left(breaks, name_start)
        after = bisect_left(breaks, end)
        line = (breaks[before - 1] + 1 if before else 0, breaks[after] if after < len(breaks) else len(text))
        if line not in documented:
            documented[line] = any(
                text[other.name[0] : other.name[1]].lower() != _PORT_NAME and starts_documented_parameter(text, other.name[0])
                for other in found[bisect_left(starts, line[0]) : bisect_left(starts, line[1])]
            )
        if documented[line]:
            ports.append((start, end))
    return ports

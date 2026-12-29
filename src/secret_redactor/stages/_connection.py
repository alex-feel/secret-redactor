"""Where the parameters of connection strings and URL queries start and end.

People paste connection strings in the forms the database and cloud vendors document: parameters
separated by `;` (ADO, ODBC, Npgsql, MySQL, the storage-account and Service Bus forms), by `,` after
a host (the Redis client form) or by spaces (libpq). A parameter name may hold spaces, as in
`Data Source` or `User ID`, and a parameter value may be a URL. These functions find where one
parameter ends and the next starts, so every rule reads the same value and never runs across a
parameter boundary.

The parameter names the client libraries document ship as package data in
`data/connection_parameters.toml` and are compared without regard to case.

Every function reads plain text and returns offsets into it; none depends on the token scan.
"""

import re
import tomllib
from bisect import bisect_left
from collections.abc import Iterable
from collections.abc import Mapping
from collections.abc import Sequence
from importlib.resources import files

__all__ = [
    'HIGHEST_PORT',
    'PARAMETER_BOUNDARY',
    'PASSWORD_PARAMETER',
    'QUERY_PARAMETER',
    'SEMICOLON_PARAMETER',
    'braced_values',
    'closing_semicolon_end',
    'could_start_parameter_name',
    'endpoint_lists',
    'equals_behind_replaced_text',
    'is_name_character',
    'parameter_boundaries',
    'starts_capitalized_spaced_name',
    'starts_documented_parameter',
    'starts_spaced_name',
]


def _load_clients() -> dict[str, frozenset[str]]:
    source = (files('secret_redactor') / 'data' / 'connection_parameters.toml').read_text(encoding='utf-8')
    clients = tomllib.loads(source)['clients']
    return {key: frozenset(str(name).casefold() for name in client['names']) for key, client in clients.items()}


def _any_of(names: Iterable[str]) -> str:
    """Return a pattern that matches any of the names, the longest first."""
    return '|'.join(re.escape(name) for name in sorted(names, key=len, reverse=True))


_CLIENTS = _load_clients()
_DOCUMENTED = frozenset[str]().union(*_CLIENTS.values())
_REDIS_NAME = f'(?i:{_any_of(_CLIENTS["stackexchange-redis"])})='
"""A configuration option name that StackExchange.Redis documents, in any case, and its `=`."""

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
_DOCUMENTED_SPACED = _any_of(name for name in _DOCUMENTED if ' ' in name)
_DOCUMENTED_NAME = re.compile(f'(?i:{_any_of(_DOCUMENTED)})=', re.ASCII)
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

PASSWORD_PARAMETER = re.compile(r'(?:user password|password|pwd)=', re.ASCII | re.IGNORECASE)
"""A connection-string password parameter name and its `=`.

It names a parameter after `;` (ODBC, ADO, JDBC), at the start of a token (libpq, or a string of
that one parameter) and right after a glued `(`, `[` or `{`, or a glued `,` inside such a bracket,
as in `login(password=...)`, so its value always ends where a connection-string value does.
"""

SEMICOLON_PARAMETER = re.compile(f';(?={_SPACED_NAME})', re.ASCII)
"""A `;` that starts the next parameter of a connection string, whose name may hold single spaces (`_SPACED_NAME`)."""
QUERY_PARAMETER = re.compile(f'&(?={_NAME})', re.ASCII)
"""A `&` that starts the next `name=value` parameter of a URL query."""
PARAMETER_BOUNDARY = re.compile(f'{QUERY_PARAMETER.pattern}|{SEMICOLON_PARAMETER.pattern}', re.ASCII)
"""A `&` or `;` that starts the next `name=value` parameter of a URL query or a connection string.

After a `;` the name may hold single spaces (`_SPACED_NAME`), as in `;Initial Catalog=`,
`;User ID=` or `;user id=`, but none at its ends, so `; next=` and `;name =` start no parameter.
"""

_SPACED_NAME_START = re.compile(f';(?={_FIRST_WORD} )(?={_SPACED_NAME})', re.ASCII)
"""A `;` at which a parameter name of several words starts: a `;` that starts a parameter whose name goes on after a space."""

_FIRST_WORD_PATTERN = re.compile(_FIRST_WORD, re.ASCII)
_LATER_WORD_PATTERN = re.compile(_LATER_WORD, re.ASCII)
_MOST_SPACED_WORDS = max(_MOST_WORDS, *(len(words) for words in _DOCUMENTED_WORDS))
_NAME_STRETCH = re.compile(f'(?:{_WORD_CHARACTER}| )*', re.ASCII)
"""The characters of the words of a parameter name and the spaces between them."""
_PORTED_HOSTS = f'[A-Za-z0-9][A-Za-z0-9.:,-]*:[0-9]+(?=,{_NAME})'
"""A `host:port` list before a `,` and any parameter name."""
_PORTLESS_HOST = f'(?:[A-Za-z0-9][A-Za-z0-9-]*\\.[A-Za-z0-9.-]*[A-Za-z0-9]|localhost)(?=,{_REDIS_NAME})'
"""A dotted host name or `localhost`, without a port, before a `,` and a StackExchange.Redis option name."""
_DOTLESS_HOST = f'(?P<dotless>[A-Za-z0-9][A-Za-z0-9_-]*)(?=,{_REDIS_NAME})'
"""A host name without a dot and without a port, before a `,` and a StackExchange.Redis option name."""
_HOST_LIST = re.compile(f'(?<![^\\s`"\'=])(?:{_PORTED_HOSTS}|{_PORTLESS_HOST}|{_DOTLESS_HOST})', re.ASCII)
"""The host list that opens the Redis client form, at the start of a token or after `=`.

It is a `host:port` list, or a host without a port, as in the form StackExchange.Redis documents,
`contoso5.redis.cache.windows.net,ssl=true,password=...`, or a service name of a container network,
as in `redis,password=...` or `redis_master,ssl=true,...`, where the client takes the default port.
A host without a port opens the form only when the name after its `,` is a StackExchange.Redis
option, so a `,` after a word before another name, as in `tags=a,b=c`, starts no parameter. A host
without a dot other than `localhost` after `=` opens the form only when the name before that `=`
starts its token, as `Redis` does in `Redis=redis,password=...` and `retry` does in
`retry=3,password=...`, so the value of an item inside a comma list, as `3` in `mode=fast,retry=3,password=...` or `True` in
`connect(host,ssl=True,password=...)`, opens none (`_assigned_to_token_start`). Other comma lists of
settings open the form the same way, as mount options such as `username=svc,password=...,uid=1000`
do. The costs: a word without a dot assigned to such a name before such an option in other text, as
in `tags=a,ssl=True` or `secret=foo,name=bar`, opens the form, so the value before the `,` ends there
and is read as it would be read written alone; a dotted host holding `_`, as in
`cache_01.example.net,password=...`, opens none; and a dotted value before such an option, as in
`timeout=1.5,password=...`, opens one.
"""

HIGHEST_PORT = 65535
"""The highest TCP port number."""
_ENDPOINT = r'(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\]):[0-9]{1,5}'
_FIRST_ENDPOINT = re.compile(f'(?<![^\\s`"\'=]){_ENDPOINT}', re.ASCII)
"""A `host:port` endpoint at the start of a token or after `=`."""
_NEXT_ENDPOINT = re.compile(f',{_ENDPOINT}', re.ASCII)
_REDIS_OPTION = re.compile(f',{_REDIS_NAME}', re.ASCII)
"""A `,` and a StackExchange.Redis option name with its `=`."""

_COMMA_PARAMETER = re.compile(f',(?={_NAME})', re.ASCII)
_TOKEN_STOP = re.compile(r'[\s`"\']')
_TOKEN_STOPS = '`"\''


def _token_end(text: str, start: int) -> int:
    stop = _TOKEN_STOP.search(text, start)
    return len(text) if stop is None else stop.start()


_BRACED_VALUE_START = re.compile(r'(?<=[A-Za-z0-9_.-]=)(?=\{(?!\{))', re.ASCII)
"""The offset of a `{` that opens a value right after a name and its `=`, unless a second `{` follows it."""
_BRACED_VALUE_STOP = re.compile(r'[;&\s`"\']|$', re.ASCII)


def braced_values(text: str, placeholders: Sequence[tuple[int, int]] = ()) -> dict[int, int]:
    """Find every value of a text that opens with a brace right after a name and its `=`, and where it ends.

    The JDBC and ODBC drivers document a value enclosed in braces for a value that holds a `;`, as in
    `password={ab;cd}` or `Pwd={ab;Name=cd}`, and write a `}` inside it doubled, as `}}`. So such a
    value runs from its `{` to the first `}` on the same line that is not doubled, when what follows
    that `}` ends a parameter: a `;`, an `&`, whitespace, a quote, a backtick or the end of the text.
    A value that opens with `{{`, as a template stand-in such as `{{ db_password }}` does, opens no
    braced value, and neither does a `{` inside an earlier braced value. A `{` whose closing brace
    stands behind a placeholder opens no braced value either, because the redacted text cannot tell
    whether that brace closed the value or the replaced text held its closer; the text behind such a
    `{` is read as on a text without it. Each character is read at most twice.

    Args:
        text: The text.
        placeholders: The placeholders of the text, sorted.

    Returns:
        The offset of each such value's `{`, with the offset just past its closing brace.
    """
    starts = [start for start, _ in placeholders]
    found: dict[int, int] = {}
    scanned = 0
    line_end = -1
    skipped_close = -1
    for match in _BRACED_VALUE_START.finditer(text):
        start = match.end()
        if start < scanned:
            continue
        if start > line_end:
            line_end = text.find('\n', start)
            line_end = len(text) if line_end < 0 else line_end
        close = skipped_close if start < skipped_close else _closing_brace(text, start, line_end)
        if close < 0:
            scanned = line_end
            continue
        index = bisect_left(starts, start)
        if index < len(starts) and starts[index] < close:
            skipped_close = close
            continue
        scanned = close + 1
        if _BRACED_VALUE_STOP.match(text, scanned) is not None:
            found[start] = scanned
    return found


def _closing_brace(text: str, start: int, line_end: int) -> int:
    """Return the offset of the first `}` after an offset and before the line's end that is not doubled, or -1."""
    position = start + 1
    while (close := text.find('}', position, line_end)) >= 0:
        if not text.startswith('}}', close):
            return close
        position = close + 2
    return -1


def parameter_boundaries(text: str, braced: Mapping[int, int] | None = None) -> list[int]:
    """Find every `;`, `&` or `,` of a text that starts the next parameter.

    A `;` or `&` is a boundary where `PARAMETER_BOUNDARY` matches, unless it stands inside a value
    enclosed in braces after a name and its `=` (`braced_values`). A `,` is one only in the Redis
    client form: after the host list that opens it (`_HOST_LIST`), a `host:port` list as in
    `cache.example.net:6380,password=...,ssl=True` or a host without a port before an option
    StackExchange.Redis documents as in `cache.example.net,ssl=true,password=...` or
    `redis,password=...`, each `,` before a `name=` up to the end of the token starts the next
    parameter. A comma anywhere else, as in `tags=a,b=c`, starts none.

    Args:
        text: The text.
        braced: The braced values of the text, as `braced_values` gives them, when the caller holds them already.
            A caller that holds the placeholders of the text hands in the braced values read with them
            (`braced_values(text, placeholders)`): without `braced`, the text is read as one that holds no
            placeholder, so a `{` whose closer stands behind a placeholder hides the boundaries between the two.

    Returns:
        The offsets of the boundaries, sorted.
    """
    if braced is None:
        braced = braced_values(text)
    braced_starts = list(braced)
    found = []
    for match in PARAMETER_BOUNDARY.finditer(text):
        index = bisect_left(braced_starts, match.start()) - 1
        if index < 0 or match.start() >= braced[braced_starts[index]]:
            found.append(match.start())
    position = 0
    while (hosts := _HOST_LIST.search(text, position)) is not None:
        if hosts['dotless'] is not None and not _assigned_to_token_start(text, hosts.start()):
            position = hosts.end()
            continue
        end = _token_end(text, hosts.end())
        found += [match.start() for match in _COMMA_PARAMETER.finditer(text, hosts.end(), end)]
        position = max(end, hosts.end() + 1)
    return sorted(found)


def _assigned_to_token_start(text: str, start: int) -> bool:
    """Tell whether a host at an offset opens its token or is assigned to a name that opens its token.

    Returns:
        Whether the host starts a token, or a `=` stands right before it and the name before that
        `=` starts a token: at the start of the text, after whitespace, a quote or a backtick.
    """
    if start == 0 or text[start - 1] != '=':
        return True
    name_start = start - 1
    while name_start > 0 and is_name_character(text[name_start - 1]):
        name_start -= 1
    before = text[name_start - 1] if name_start > 0 else ' '
    return name_start < start - 1 and (before.isspace() or before in _TOKEN_STOPS)


def endpoint_lists(text: str) -> list[tuple[int, int]]:
    """Find the endpoint lists that open the Redis client form.

    An endpoint list is one or more `host:port` endpoints joined by single `,` with no blank, as in
    `redis0:6380,redis1:6380,allowAdmin=true` and `cache.example.net:6380,password=...`, the form
    StackExchange.Redis documents. A host is an ASCII letter or digit, optionally followed by ASCII
    letters, digits, `.` and `-` and ending in a letter or digit, or a bracketed IPv6 address; a
    port is one to five ASCII digits whose number is at most 65535, and a run with any larger port
    is no list. The first endpoint starts the text or stands right after ASCII whitespace, a
    backtick, a quote or `=`, where the host list of the Redis form starts (`_HOST_LIST`), and a
    `,` and an option StackExchange.Redis documents, with its `=`, follow the last one. A
    `login:digits` pair in prose, or before a `,` and a name no Redis option has, as in
    `deploy.bot:48213,role=admin`, is no endpoint list. The function reads plain text and knows no
    URL, so a list it returns may stand inside one.

    Args:
        text: The text.

    Returns:
        The lists, from the first host through the last port without the `,` after it, sorted by start.
    """
    found: list[tuple[int, int]] = []
    position = 0
    while (first := _FIRST_ENDPOINT.search(text, position)) is not None:
        endpoints = [first]
        while (more := _NEXT_ENDPOINT.match(text, endpoints[-1].end())) is not None:
            endpoints.append(more)
        end = endpoints[-1].end()
        if _REDIS_OPTION.match(text, end) is not None and all(
            int(endpoint.group().rpartition(':')[2]) <= HIGHEST_PORT for endpoint in endpoints
        ):
            found.append((first.start(), end))
        position = end
    return found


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


def starts_spaced_name(text: str, offset: int) -> bool:
    """Tell whether a parameter name of several words starts at the `;` at an offset.

    Such a `;` starts a parameter (`PARAMETER_BOUNDARY`) whose name goes on after a space, as in
    `;Initial Catalog=`, `;user id=` or `;App Name Info=`. The name's first word ends at the end of
    its token, so the reading of a connection string carries the name on to the token that holds its
    `=`, and every reader ends a value that runs to the end of its token before this `;`, inside a
    connection string or outside one. A `;` before a name of one word, as in `;Name=`, is no such
    `;`, because its `=` stands in the same token.

    Args:
        text: The text.
        offset: The offset of the `;`.

    Returns:
        Whether a parameter name of several words starts there.
    """
    return _SPACED_NAME_START.match(text, offset) is not None


def starts_capitalized_spaced_name(text: str, offset: int) -> bool:
    """Tell whether a parameter name of several words whose second word is capitalized starts at an offset.

    Names written this way, as `;Initial Catalog=` or `;User ID=`, belong to the connection strings
    that use them, so such a name makes the token it starts in a connection string.

    Args:
        text: The text.
        offset: The offset of the `;`.

    Returns:
        Whether `starts_spaced_name` holds there and the word after the first space opens with a
        capital letter.
    """
    return starts_spaced_name(text, offset) and text[text.index(' ', offset) + 1].isupper()


def could_start_parameter_name(text: str, start: int, cut: int) -> bool:
    """Tell whether the text after a `;` is the beginning of a parameter name that runs into replaced text.

    No reading of the text can tell what the replaced text was, so it may have been any word of a
    name. The name could run into it when the text from `start` to `cut` is the beginning of a name
    that has not reached its `=`: words of the name grammar joined by single spaces, the last of
    them either ended by a space before the replaced text or cut short by it, and then the beginning
    of a word that can stand at its place, as `So` begins `Source`. The test reads the text only up
    to where the replaced text begins, and none of the replaced text's own characters, whatever
    stands in its place, is read as part of the name.

    Args:
        text: The text.
        start: The offset just past the `;`.
        cut: The offset where the replaced text starts.

    Returns:
        Whether some word in place of the replaced text could continue the name.
    """
    stretch = _NAME_STRETCH.match(text, start, cut)
    if stretch is None or stretch.end() != cut:
        return False
    words = stretch.group().split(' ', _MOST_SPACED_WORDS)
    before, last = words[:-1], words[-1]
    count = len(words)
    return _spaced_words(words) is not None or any(
        len(names) >= count
        and all(names[index] == word.casefold() for index, word in enumerate(before))
        and names[count - 1].startswith(last.casefold())
        for names in _DOCUMENTED_WORDS
    )


def _spaced_words(words: list[str]) -> int | None:
    """Count the words of a name of capitalized later words that runs into replaced text.

    Args:
        words: The text between the `;` and the replaced text, split at single spaces; the last item
            is the beginning of the word the replaced text stands in, empty when a space ends the
            item before it.

    Returns:
        The number of words up to and including the one the replaced text stands in, when every
        word before it is a word of the name grammar, the first in any case and every later one
        capitalized, the beginning of that word can begin a word at its place, and the count stays
        within `_MOST_WORDS`; otherwise `None`.
    """
    before, last = words[:-1], words[-1]
    count = len(words)
    if count > _MOST_WORDS or not all(
        (_FIRST_WORD_PATTERN if index == 0 else _LATER_WORD_PATTERN).fullmatch(word) is not None
        for index, word in enumerate(before)
    ):
        return None
    if last and (_FIRST_WORD_PATTERN if count == 1 else _LATER_WORD_PATTERN).match(last) is None:
        return None
    return count


def equals_behind_replaced_text(text: str, start: int, cut: int, replaced: Mapping[int, int]) -> int | None:
    """Return where a parameter name that runs into replaced text could reach its `=` behind it.

    No reading of the text can tell what the replaced text was, so the name may have gone on behind
    it, through further words or replaced text, to a word and its `=`, as `Source=` may follow
    `;h <replaced> `. The words follow the grammar of a name of several words that the data does not
    list: at most `_MOST_WORDS` words in all, counted from the `;`, each word after the first
    capitalized and the words joined by single spaces. Replaced text counts as one word whatever its
    own text is, alone or glued to word characters on either side, and none of its characters is read
    as a word character, a space, a capital letter or an `=`; a word that opens with replaced text may
    stand for a capitalized word, while one that opens with any other character than a capital letter
    ends the name. A lowercase name of several words is a name only when the data lists it whole, and
    replaced text stands for no word of such a name, so its words never go on behind replaced text.

    The scan reads at most `_MOST_WORDS` words after the replaced text, each character outside
    replaced text once.

    Args:
        text: The text.
        start: The offset just past the `;`.
        cut: The offset where the first replaced text after the `;` starts.
        replaced: The start of every stretch of replaced text in the text, with its end.

    Returns:
        The offset of the `=` that ends the last word of such a name, or `None` when no word and `=`
        can follow.
    """
    stretch = _NAME_STRETCH.match(text, start, cut)
    if stretch is None or stretch.end() != cut:
        return None
    count = _spaced_words(stretch.group().split(' ', _MOST_WORDS))
    if count is None:
        return None
    position = _word_end(text, cut, replaced)
    while count < _MOST_WORDS and text.startswith(' ', position):
        word_start = position + 1
        position = _word_end(text, word_start, replaced)
        if position == word_start or (word_start not in replaced and not text[word_start].isupper()):
            return None
        count += 1
        if text.startswith('=', position):
            return position
    return None


def _word_end(text: str, start: int, replaced: Mapping[int, int]) -> int:
    """Return where a word that may hold replaced text ends: past its word characters and replaced text.

    Replaced text is read before word characters at every offset and passed whole, so none of its own
    characters, whatever the placeholder form puts there, is read as a word character, a space or an
    `=`.
    """
    position = start
    while True:
        if position in replaced:
            position = replaced[position]
        elif position < len(text) and is_name_character(text[position]):
            position += 1
        else:
            return position


def is_name_character(character: str) -> bool:
    return character.isascii() and (character.isalnum() or character in '_.-')

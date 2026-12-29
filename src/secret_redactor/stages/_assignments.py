"""The assignments of a text and the values assigned to their names.

An assignment is a name and its value in one of the forms people write configuration in
(`assignments`); the value a name is assigned ends at the shared value end or, for a
connection-string parameter, at the connection-string one (`assigned_value`). The readings over
them find the inner name that opens a command-line option's value (`option_inner_name`), the
quoted arguments of assigned calls, with the call each is passed to (`call_arguments`,
`call_argument_records`), and the ports of key-value connection strings (`port_parameters`).
Every reading treats placeholders as hard delimiters.
"""

import re
from bisect import bisect_left
from bisect import bisect_right
from collections.abc import Iterable
from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import dataclass
from encodings.aliases import aliases as codec_aliases

from secret_redactor._intervals import Interval
from secret_redactor.stages._connection import HIGHEST_PORT
from secret_redactor.stages._connection import PASSWORD_PARAMETER
from secret_redactor.stages._connection import closing_semicolon_end
from secret_redactor.stages._connection import starts_documented_parameter
from secret_redactor.stages._field_pairs import field_pairs
from secret_redactor.stages._marks import strip_trailing_marks
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._setting_names import names_value_alone
from secret_redactor.stages._text import TextView
from secret_redactor.stages._token_splits import OPTION_DASHES
from secret_redactor.stages._token_splits import follows_option_dashes
from secret_redactor.stages._token_splits import option_name_start

_CONNECTION_SEPARATORS = ';,'
"""The characters that separate connection-string parameters: `;`, and `,` in the Redis client form."""

_NEXT_NAME = r'[A-Za-z_][A-Za-z0-9_.-]*[ \t]*:?=(?!=)'
"""The name and `=` or `:=` of the next assignment of a list."""

_NEXT_ASSIGNMENT = re.compile(r'[ \t]+' + _NEXT_NAME, re.ASCII)
"""Blanks and the name and `=` or `:=` of the next assignment of a list, as after `, ` in `a=1, b=2`."""

_LIST_COMMA = re.compile(r'(?<=\S),[ \t](?=([ \t]*' + _NEXT_NAME + '))', re.ASCII)
"""A `,` glued to the character before it and the blank after it, with the rest of `_NEXT_ASSIGNMENT` as group 1.

Group 1 holds the blanks after the first one and the name and sign of the next assignment.
"""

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


def list_comma_end(text: str, start: int, end: int) -> int:
    """Return where a value ends before the `,` that separates it from the next assignment of a list.

    In `login=L2, password=P2, region=eu1` each `,` that blanks and the next `NAME=` or `NAME :=`
    follow separates two assignments, as a `;` separates connection-string parameters, so it is no
    part of the value before it. A value of that one `,` alone keeps it. A replacement that takes
    away part of that next assignment changes the reading on the next pass, so the redactor runs
    its steps again on its output (`removes_next_assignment`).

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


def removes_next_assignment(text: str, stretches: Iterable[tuple[int, int]]) -> bool:
    """Tell whether replacing stretches of a text could take away the next assignment a list comma was set aside for.

    `list_comma_end` sets a value's final `,` aside when blanks and the next `NAME=` or `NAME :=`
    follow it. A replacement that starts after the first blank and no later than the sign leaves a
    placeholder where that test read a blank, the name or the sign, so on the next pass the `,`
    stays in the value, and the redactor runs its steps again on its output. A replacement that
    starts earlier, at the first blank, the `,` or inside the value, leaves the value's token glued
    to a placeholder, where no rule stage reports anything on the next pass, and a `,` that a blank
    precedes ends no value, so neither counts.

    Args:
        text: The text holding the stretches.
        stretches: The stretches, each as the offset of its first character and the offset just past it.

    Returns:
        Whether a stretch starts after the first blank and inside the next assignment after a `,`
        glued to the character before it.
    """
    spans: list[tuple[int, int]] | None = None
    ends: list[int] = []
    for start, _ in stretches:
        if spans is None:
            if ',' not in text:
                return False
            spans = [match.span(1) for match in _LIST_COMMA.finditer(text)]
            ends = [span_end for _, span_end in spans]
        index = bisect_right(ends, start)
        if index < len(spans) and spans[index][0] <= start:
            return True
    return False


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


def separates_parameters(view: TextView, offset: int) -> bool:
    """Tell whether the `;` or `,` at an offset separates connection-string parameters.

    Every `;` does, as connection strings read it; a `,` does only where it starts the next parameter
    of the Redis client form.

    Returns:
        Whether the character separates parameters.
    """
    return view.text[offset] == ';' or view.parameter_boundary(offset, offset + 1) is not None


def assignments(view: TextView, fields: Mapping[str, frozenset[str]] | None = None) -> list[Assignment]:
    """Find every assignment of a text, whatever its name.

    The forms are `NAME=VALUE` (which covers `export NAME=VALUE` and `.env` lines), `NAME = VALUE`
    with spaces or tabs on both sides of the `=`, `NAME: VALUE` with a space or tab after the colon,
    `NAME := VALUE` with or without spaces, JSON-like `"name": value` or `'name': value`, and the
    attribute pair of an XML element, `key="NAME" value="VALUE"`, with the name quoted, one or more
    blanks or line breaks before `value` and a quoted value, in that order, and every setting written
    as two fields that a `[fields]` table of naming words makes (`field_pairs`), as
    `Key=DbPassword,Value=VALUE`, which is the assignment of its second value to its first value
    `DbPassword`. The name matches
    `[A-Za-z_][A-Za-z0-9_.-]*` and is not glued to a preceding name character; in `NAME = VALUE` it is
    the word the blanks and the `=` follow. A command-line option written `--NAME=VALUE`,
    `-NAME=VALUE` or `-DNAME=VALUE` at the start of a token is the assignment of the name after its
    dashes (`OPTION_DASHES`), so `--password=VALUE` reads as `password=VALUE` and
    `-Dpassword=VALUE` as `Dpassword=VALUE`; a dashed name with any other separator, three dashes,
    and dashes after `=` or an opening bracket make no assignment. The value follows the shared value end and may itself be
    a URL; a final `,` before blanks and the next assignment of a list is no part of it
    (`list_comma_end`); a parameter of a connection string takes the connection-string value end
    (`connection_value`), so `;Password=...;` gives the password without the final `;`. An
    assignment of the other forms whose name lies inside a URL, as a query parameter does, is left
    to the URL, while a pair of fields is read inside a URL too; a URL
    that is itself a connection-string parameter value ends where the next parameter starts, so
    the parameters after it are assignments. In `a=b=c` both `a` and `b` are assignments.

    Args:
        view: The scanned text.
        fields: The `[fields]` table of the naming words of the stage that reads the assignments
            (`NamingWords.fields`); the built-in table when omitted.

    Returns:
        The assignments with a non-empty value, each once, sorted by the start of the name and then of the value.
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
    for pair in field_pairs(view, _BUILTIN_WORDS.fields if fields is None else fields):
        value = assigned_value(view, pair.first, pair.second)
        if value[0] < value[1]:
            found.append(Assignment(pair.first, value))
    return sorted(set(found), key=lambda item: (item.name, item.value))


def attribute_names(view: TextView) -> list[Interval]:
    """Return the names of the `key="NAME" value="VALUE"` attribute pairs of a text, whatever value follows them.

    A name is read as `assignments` reads it, a pair that shares a character with a placeholder giving none; the name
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

OPTION_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_.-]*', re.ASCII)

_OPTION_CHARACTER = re.compile(r'[A-Za-z0-9_.-]', re.ASCII)

_BUILTIN_WORDS = NamingWords.builtin()
"""The naming words that decide whether an option's inner name names its value alone, whatever words a stage was built with."""


def option_inner_name(text: str, separator: int) -> Interval | None:
    """Return the inner name that opens the value of a command-line option, when it names its value alone.

    The `=` at `separator` ends the name of a command-line option at the start of a token
    (`OPTION_DASHES`), as in `--from-literal=`, and the option's value opens with an identifier-like
    name and a glued `=`, as in `--from-literal=password=VALUE`. When that inner name names a secret,
    ends in a plain ending or ends in a key word and `key` of the built-in naming words
    (`names_value_alone`), as `password`, `nextToken` and `public_key` do, whatever words a stage was built with, it
    starts an assignment of its own: the value is what follows its `=`, and the inner name is a
    component of its own, so neither the option nor the inner name is swallowed by a finding on the
    value. An inner `password=` or `pwd=` is also read as `--password=` is (`_positions._option_position`).
    Any other inner name, as `username=` in `--from-literal=username=Admin7x`, leaves
    the option's value as it was, and a naming word before the option still takes that value whole.

    Args:
        text: The text holding the option.
        separator: The offset of the `=` after the option's name.

    Returns:
        The inner name's interval, or `None` when the `=` ends no option name or the option's value
        opens with no inner name that names its value alone.
    """
    if text[separator : separator + 1] != '=':
        return None
    start = separator
    while start > 0 and _OPTION_CHARACTER.match(text, start - 1) is not None:
        start -= 1
    name_start = option_name_start(text, start, separator + 1)
    if name_start == start or OPTION_NAME.fullmatch(text, name_start, separator) is None:
        return None
    inner = _INNER_NAME.match(text, separator + 1)
    if inner is None or not names_value_alone(_BUILTIN_WORDS, inner.group()):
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
            and separates_parameters(view, name_start - 1)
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

_PROMPT_CALLS = frozenset({'input', 'raw_input', 'getpass', 'askpass', 'prompt', 'question'})
"""The calls whose quoted argument is the prompt a program prints to ask for the value, by the last part of the name."""

_VARIABLE_NAME = re.compile(r'[A-Z][A-Z0-9]*_[A-Z0-9_]*[A-Z0-9]', re.ASCII)
"""The name of an environment variable a lookup reads: capitals, digits and `_` with a `_` inside, as `APP_SECRET_2`."""


def _squeezed(name: str) -> str:
    """Return a name lowercased with its `-` and `_` left out, so `ISO-8859-1` and `iso8859_1` read the same.

    Returns:
        The name in the form the names of `_ENCODING_NAMES` are kept in.
    """
    return name.lower().replace('-', '').replace('_', '')


_DIGEST_NAMES = (
    'md5',
    'sha1',
    'sha224',
    'sha256',
    'sha384',
    'sha512',
    'sha3_224',
    'sha3_256',
    'sha3_384',
    'sha3_512',
    'shake_128',
    'shake_256',
)
"""The names of a digest algorithm, as `hashlib` spells them."""

_ENCODING_NAMES = frozenset(
    _squeezed(name)
    for name in (
        *codec_aliases,
        *codec_aliases.values(),
        'base64url',
        'binary',
        'ucs2',
        *_DIGEST_NAMES,
        *(f'hmac{name}' for name in _DIGEST_NAMES),
        *(f'{family}{bits}' for family in ('hs', 'rs', 'es', 'ps') for bits in (256, 384, 512)),
    )
)
"""The names of a text encoding, a digest, a MAC or a signing algorithm a call takes beside a value, kept squeezed.

The encodings are every name and alias of Python's table of codec aliases, as `latin_1` and `iso_8859_1`, with the
Node.js names it lacks; the MACs are `hmac` glued to a digest name, as `HmacSHA256`; the signing algorithms are the
JSON Web Token ones, as `HS256`.
"""


@dataclass(frozen=True, slots=True)
class CallArgument:
    """A quoted argument of a call that an assigned value is.

    Attributes:
        value: The assigned value whose call the argument stands in.
        call: The name of the innermost call the argument is passed to, as `os.environ.get`.
        argument: The argument without its quotes.
    """

    value: Interval
    call: str
    argument: Interval


def is_named_argument(text: str, argument: CallArgument) -> bool:
    """Tell whether a quoted call argument names something rather than holding a value.

    It does when the call asks for the value and the argument is the prompt it prints, the last
    part of the call's name being `input`, `raw_input`, `getpass`, `askpass`, `prompt` or
    `question` (`_PROMPT_CALLS`), as in `getpass.getpass("Password: ")`; when the argument is the
    name of an environment variable, capitals, digits and `_` that open with a capital, hold a `_`
    and end in a capital or digit (`_VARIABLE_NAME`), as `APP_SECRET_2` in
    `os.environ.get("APP_SECRET_2")`; and when it names a text encoding, a digest, a MAC or a
    signing algorithm in any case and with or without its `-` and `_` (`_ENCODING_NAMES`), as
    `"base64"` in `Buffer.from(value, "base64")` and `"latin-1"` in `password.encode("latin-1")`.

    Args:
        text: The scanned text.
        argument: An argument `call_argument_records` returns.

    Returns:
        Whether the argument is a prompt, a variable name or an encoding or algorithm name.
    """
    start, end = argument.argument
    return (
        argument.call.rsplit('.', 1)[-1] in _PROMPT_CALLS
        or _VARIABLE_NAME.fullmatch(text, start, end) is not None
        or _squeezed(text[start:end]) in _ENCODING_NAMES
    )


def call_arguments(view: TextView, values: Sequence[Interval]) -> list[Interval]:
    """Return the quoted arguments of the calls that assigned values are.

    The arguments are those `call_argument_records` returns, without the value and the call.

    Args:
        view: The scanned text.
        values: Assigned values, sorted by start, as the values of `assignments` come.

    Returns:
        The quoted arguments without their quotes, sorted by start, each of at least one character and each once.
    """
    return [record.argument for record in call_argument_records(view, values)]


def call_argument_records(view: TextView, values: Sequence[Interval]) -> list[CallArgument]:
    """Return the quoted arguments of the calls that assigned values are, each with its value and call.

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
        The quoted arguments without their quotes, sorted by start, each of at least one character and each once,
        each with the value whose reading returned it and the name of the innermost call it is passed to.
    """
    text = view.text
    found: list[CallArgument] = []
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
        calls = [call[0][:-1]]
        at = call.end()
        while at < line_end and calls and not view.overlaps_placeholder(at, at + 1):
            character = text[at]
            if character in ' \t,':
                at += 1
            elif character == ')':
                calls.pop()
                at += 1
            elif character in _QUOTES:
                argument_start, argument_end = view.value_at(at)
                if view.overlaps_placeholder(argument_end, argument_end + 1):
                    break
                if argument_start < argument_end:
                    found.append(CallArgument((start, end), calls[-1], (argument_start, argument_end)))
                if argument_end >= line_end or text[argument_end] != character:
                    break
                at = argument_end + 1
            elif (match := _KEYWORD_ARGUMENT.match(text, at, line_end)) is not None:
                at = match.end()
            elif (match := _CALL_START.match(text, at, line_end)) is not None:
                calls.append(match[0][:-1])
                at = match.end()
            elif (match := _BARE_ARGUMENT.match(text, at, line_end)) is not None:
                at = match.end()
            else:
                break
        read_to = at
    return found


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

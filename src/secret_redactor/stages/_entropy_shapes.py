"""The shapes of value the entropy rule never reports."""

import re
from dataclasses import dataclass

from secret_redactor._intervals import Interval
from secret_redactor.stages._harmless import UUID
from secret_redactor.stages._harmless import image_reference
from secret_redactor.stages._harmless import is_harmless
from secret_redactor.stages._harmless import noreply_address
from secret_redactor.stages._harmless import plain_address
from secret_redactor.stages._host_names import endpoint_host
from secret_redactor.stages._host_names import host_list
from secret_redactor.stages._host_names import host_start
from secret_redactor.stages._host_names import sql_server_value
from secret_redactor.stages._inert import InertValues

__all__ = [
    'DEFAULT_GLUED_MIN_MEAN_PART_LENGTH',
    'DEFAULT_GLUED_MIN_WORDED_SHARE',
    'DEFAULT_UUID_JOINED_LONG_PART_LENGTH',
    'DEFAULT_UUID_JOINED_MIN_MEAN_WORD_LENGTH',
    'GluedBounds',
    'UuidJoinBounds',
    'excluded',
    'glued_from_plain_parts',
    'hashed_path',
    'identifier_like_segment',
    'uuid_joined',
]

DEFAULT_GLUED_MIN_WORDED_SHARE = 0.9
"""The default least share of a glued value's letters that stand in words.

The letters of glued code, markup and lists stand in words but for a few single letters, while a
random value of 32 or more printable characters keeps far fewer of its letters in runs that read
as words.
"""
DEFAULT_GLUED_MIN_MEAN_PART_LENGTH = 5
"""The default least mean length, in characters, of the parts between a glued value's structural marks.

The parts between the marks of glued code, markup and lists are names, six characters or more on
average in all but the shortest, while the marks of a random value cut it into parts of two to four
characters.
"""
DEFAULT_UUID_JOINED_LONG_PART_LENGTH = 8
"""The default number of letters from which a part beside a uuid must read as words.

A random run of mixed-case letters that long rarely does, while names written in camel or Pascal case do.
"""
DEFAULT_UUID_JOINED_MIN_MEAN_WORD_LENGTH = 4
"""The default least average length, in letters, of the words of such a part.

The words of a name average four or more, the pieces a random mixed-case run splits into one to two.
"""

_HEX_DIGITS = frozenset('0123456789abcdefABCDEF')
_PART_SEPARATORS = re.compile(r'[-_./\\:@]+')
_IDENTIFIER_PART = re.compile(r'[^\W\d_]+\d*|\d+')
"""A part of an identifier-like value: letters, letters followed by digits, or digits."""


@dataclass(frozen=True, slots=True)
class GluedBounds:
    """The two bounds of the reading of a value glued from plain parts.

    Attributes:
        min_worded_share: The least share of the value's letters that stand in words.
        min_mean_part_length: The least mean length, in characters, of the parts between its marks.
    """

    min_worded_share: float = DEFAULT_GLUED_MIN_WORDED_SHARE
    min_mean_part_length: int = DEFAULT_GLUED_MIN_MEAN_PART_LENGTH


@dataclass(frozen=True, slots=True)
class UuidJoinBounds:
    """The two bounds of the reading of a uuid joined to plain parts.

    Attributes:
        long_part_length: The number of letters from which a part beside a uuid must read as words.
        min_mean_word_length: The least average length, in letters, of the words of such a part.
    """

    long_part_length: int = DEFAULT_UUID_JOINED_LONG_PART_LENGTH
    min_mean_word_length: int = DEFAULT_UUID_JOINED_MIN_MEAN_WORD_LENGTH


def _identifier_like(value: str) -> bool:
    """Tell whether a value is made of at least three parts joined by `_`, `-`, `.`, `/`, `\\`, `:` or `@`.

    Every part must be letters, digits, or letters followed by digits, as in a file name with a
    version, a branch name, a POSIX or Windows path, an image reference or a constant name with a
    digit. One join may hold several separators, as in `a/-/b`, `a::b`, `a__b` or the `\\\\` that
    opens a network share, and separators at either end of the value, as in an absolute path,
    start or end no part.

    Returns:
        Whether the value reads as an identifier.
    """
    parts = [part for part in _PART_SEPARATORS.split(value) if part]
    return len(parts) >= 3 and all(_IDENTIFIER_PART.fullmatch(part) for part in parts)


_FILE_EXTENSION = re.compile(r'\.[A-Za-z]{1,5}\Z')
"""The end of a file name: a dot and one to five ASCII letters, in either case."""
_LOWERCASE_PART = re.compile(r'[a-z0-9]+')
"""A part of lowercase ASCII letters and digits."""


def _short_lowercase_part(part: str, min_length: int) -> bool:
    """Tell whether a part is lowercase ASCII letters and digits and shorter than `min_length`.

    Returns:
        Whether the part is such a short lowercase part.
    """
    return len(part) < min_length and _LOWERCASE_PART.fullmatch(part) is not None


def _file_path_like(value: str, min_length: int) -> bool:
    """Tell whether a value is a file path whose parts read as an identifier's, but for one short lowercase part.

    The value holds `/` or `\\`, ends in a dot and one to five ASCII letters, and splits as
    `_identifier_like` splits it into at least three parts. Every part but at most one is made as
    `_identifier_like` requires, and that one is lowercase ASCII letters and digits in any order,
    shorter than `min_length`, the shortest value the entropy rule scores, as the `e2e` of
    `deploy/e2e-suites/smoke-run.yaml` is. A value with such a part that `image_reference` reads
    as a container image reference is no such file path: the image reading judges it.

    Returns:
        Whether the value reads as such a file path.
    """
    if ('/' not in value and '\\' not in value) or _FILE_EXTENSION.search(value) is None:
        return False
    parts = [part for part in _PART_SEPARATORS.split(value) if part]
    others = [part for part in parts if not _IDENTIFIER_PART.fullmatch(part)]
    return (
        len(parts) >= 3
        and len(others) <= 1
        and all(_short_lowercase_part(part, min_length) for part in others)
        and (not others or image_reference(value, 0, len(value)) is None)
    )


_LOWERCASE_HEX = re.compile(r'[0-9a-f]+')
"""A run of lowercase hexadecimal digits."""
_REFERENCE_NAME = re.compile(r'[A-Za-z0-9._-]+')
"""A name of a reference pinned to a commit: ASCII letters, digits, `.`, `_` and `-`."""
_FULL_OBJECT_NAME = re.compile(r'[0-9a-f]{40}')
"""A full SHA-1 object name: 40 lowercase hexadecimal digits."""
_PATH_OPENING = re.compile(r'[/\\~.]|[A-Za-z]:')
"""The opening of a path that names where it starts: `/`, `\\`, `~`, `.` or a drive letter and `:`."""


def _pinned_reference(value: str) -> bool:
    """Tell whether a value is a reference pinned to a commit.

    The value is two or more names (`_REFERENCE_NAME`) joined by `/`, then `@` and a full SHA-1
    object name (`_FULL_OBJECT_NAME`), as in `owner/repo@<commit>` and
    `owner/repo/.github/workflows/build.yml@<commit>`.

    Returns:
        Whether the value is such a reference.
    """
    names, at, commit = value.rpartition('@')
    parts = names.split('/')
    return (
        bool(at)
        and _FULL_OBJECT_NAME.fullmatch(commit) is not None
        and len(parts) >= 2
        and all(_REFERENCE_NAME.fullmatch(part) for part in parts)
    )


def _hex_run(part: str) -> bool:
    """Tell whether a part is a run of lowercase hexadecimal digits, as a content address writes it.

    It is asked only of parts outside the identifier grammar, and a run of `a` to `f` alone is inside
    it, so a run it finds holds a digit.

    Returns:
        Whether the part is such a run.
    """
    return _LOWERCASE_HEX.fullmatch(part) is not None


def _content_address_parts(value: str, bounds: UuidJoinBounds, min_length: int) -> int | None:
    """Return how many content addresses a path holds when its parts read as an identifier's but for them.

    The value holds `/` or `\\`, holds no uuid, and splits as `_identifier_like` splits it into at
    least three parts, the leading `~` of a home path set aside. Every part outside the identifier
    grammar is a run of lowercase hexadecimal digits with a digit (`_hex_run`), of any length, or, at
    most once, a part of lowercase ASCII letters and digits shorter than `min_length`
    (`_short_lowercase_part`), and at least one part is outside the grammar. A path that holds such a
    hexadecimal run names where it starts or what it is: it opens with `/`, `\\`, `~`, `.` or a
    drive letter and `:`, ends in a file extension, or is a reference pinned to a commit
    (`_pinned_reference`); and every other part of it passes the word test of a part beside a uuid
    with the bounds given (`_worded_part`). A value that `image_reference` reads as a container
    image reference is no such path: the image reading judges it.

    Returns:
        The number of hexadecimal runs outside the grammar, or `None` when the value reads as no such path.
    """
    if ('/' not in value and '\\' not in value) or _BOUNDED_UUID.search(value) is not None:
        return None
    parts = [part for part in _PART_SEPARATORS.split(value) if part]
    if value.startswith(_HOME_PATH):
        parts = parts[1:]
    if len(parts) < 3:
        return None
    plain = [part for part in parts if _IDENTIFIER_PART.fullmatch(part)]
    others = [part for part in parts if not _IDENTIFIER_PART.fullmatch(part)]
    hexes = sum(map(_hex_run, others))
    rest = [part for part in others if not _hex_run(part)]
    if not others or len(rest) > 1 or not all(_short_lowercase_part(part, min_length) for part in rest):
        return None
    if hexes and (
        (_PATH_OPENING.match(value) is None and _FILE_EXTENSION.search(value) is None and not _pinned_reference(value))
        or not all(_worded_part(part, bounds) for part in plain)
    ):
        return None
    return None if image_reference(value, 0, len(value)) is not None else hexes


_LINE_REFERENCE = re.compile(r':[0-9]+(?:[:-][0-9]+)?\Z')
"""A line reference that ends a value: `:` and a line, a line and a column, or a first and a last line joined by `-`."""


def _path_with_line_reference(value: str, bounds: UuidJoinBounds, min_length: int) -> bool:
    """Tell whether a value is a file path that the path shapes leave, with a line reference glued to it.

    A browser, a bundler or a test runner prints the place of an error as the file and a line
    reference glued to it, as in `static/js/main.<hex>.chunk.js:1:20345`. The value ends in a line
    reference (`_LINE_REFERENCE`), and the part before it ends in a dot and one to five ASCII letters
    and is a file path of plain parts with at most one short lowercase part (`_file_path_like`) or a
    path of plain parts and content addresses (`_content_address_parts`).

    Returns:
        Whether the value is such a file path and line reference.
    """
    reference = _LINE_REFERENCE.search(value)
    if reference is None:
        return False
    path = value[: reference.start()]
    return _FILE_EXTENSION.search(path) is not None and (
        _file_path_like(path, min_length) or _content_address_parts(path, bounds, min_length) is not None
    )


def hashed_path(value: str, bounds: UuidJoinBounds, min_length: int) -> bool:
    """Tell whether a value is a path that the entropy rule leaves because of a content address it holds.

    The value reads as a content-addressed path with the bounds given (`_content_address_parts`) and
    holds at least one run of lowercase hexadecimal digits outside the identifier grammar, as in
    `/var/lib/docker/overlay2/<64 digits>/merged`, `~/.cache/bazel/_bazel_dev/<32 digits>/execroot` and
    `actions/checkout@<40 digits>`.

    Returns:
        Whether the value is such a path.
    """
    return bool(_content_address_parts(value, bounds, min_length))


def identifier_like_segment(segment: str) -> bool:
    """Tell whether a segment of a route is identifier-like: one or more parts, each as `_identifier_like` reads one.

    The parts are split at the separators `_identifier_like` splits at. One part is enough: the floor
    of three parts belongs to a whole value, never to one segment.

    Returns:
        Whether the segment reads as an identifier.
    """
    parts = [part for part in _PART_SEPARATORS.split(segment) if part]
    return bool(parts) and all(_IDENTIFIER_PART.fullmatch(part) for part in parts)


_GLUE_MARK = re.compile(r'%[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{2}|[!#$%&()*+,;<=>?\[\]^{|}~]')
"""A structural mark: a percent escape, a backslash escape of a code point or a byte, or a mark that joins
no part of an identifier (any ASCII mark but `_`, `-`, `.`, `/`, `\\`, `:`, `@` and the quotes and the
backtick that end a token)."""
_WORD = re.compile(r'[A-Z]?[a-z]{2,}|[A-Z]{2,}')
"""A word inside a value: two or more lowercase letters after an optional capital, or two or more capitals."""


def _glue_parts(text: str, start: int, end: int) -> list[Interval] | None:
    """Return the parts of a value between its structural marks, or `None` when it holds none.

    Returns:
        The parts left to right, empty parts left out, or `None` when the value holds no structural mark.
    """
    parts: list[Interval] = []
    position = start
    marked = False
    for mark in _GLUE_MARK.finditer(text, start, end):
        marked = True
        if position < mark.start():
            parts.append((position, mark.start()))
        position = mark.end()
    if not marked:
        return None
    if position < end:
        parts.append((position, end))
    return parts


def _plain_part(part: str) -> bool:
    """Tell whether a part between structural marks reads as a name.

    Returns:
        Whether the part holds no piece, or every piece reads as `_identifier_like` reads one.
    """
    pieces = [piece for piece in _PART_SEPARATORS.split(part) if piece]
    return all(_IDENTIFIER_PART.fullmatch(piece) for piece in pieces)


def glued_from_plain_parts(text: str, start: int, end: int, bounds: GluedBounds) -> bool:
    """Tell whether a value is glued from plain parts, as code, markup and lists written without blanks are.

    The value holds a structural mark (`_GLUE_MARK`), every part between such marks reads as a name
    (`_plain_part`), it holds a letter and at least `bounds.min_worded_share` of its letters stand in
    words (`_WORD`), and its parts are at least `bounds.min_mean_part_length` characters long on
    average.

    Returns:
        Whether the value is glued from plain parts.
    """
    parts = _glue_parts(text, start, end)
    if not parts or not all(_plain_part(text[part_start:part_end]) for part_start, part_end in parts):
        return False
    value = text[start:end]
    letters = sum(character.isalpha() for character in value)
    worded = sum(len(word) for word in _WORD.findall(value))
    total = sum(part_end - part_start for part_start, part_end in parts)
    return letters >= 1 and worded / letters >= bounds.min_worded_share and total >= bounds.min_mean_part_length * len(parts)


_BOUNDED_UUID = re.compile(r'(?<![0-9A-Za-z])' + UUID.pattern + r'(?![0-9A-Za-z])', re.ASCII)
"""A uuid that no ASCII letter or digit touches on either side."""
_UUID_JOINS = re.compile(r'[-_./\\:@=]+')
"""A join beside a uuid: one or more of `-`, `_`, `.`, `/`, `\\`, `:`, `@` and `=`."""
_CREDENTIAL_JOIN = re.compile(r'[:@]')
"""A join that a credential pair writes between its two halves."""
_CODE_JOIN = '.'
"""A join that a credential of several uuids writes between them, as an authorization code of uuids does."""
_LETTER_WORD = re.compile(r'[A-Z]?[a-z]+|[A-Z]+(?![a-z])')
"""A word of a part: lowercase ASCII letters after an optional capital, or a run of capitals."""
_HOME_PATH = ('~/', '~\\')
"""The openings of a path in a home directory, whose leading `~` is a plain part."""


def _worded_part(part: str, bounds: UuidJoinBounds) -> bool:
    """Tell whether a part beside a uuid is plain and, when long, reads as words.

    The part is letters, letters followed by digits, or digits (`_IDENTIFIER_PART`), and when the letters
    of its words (`_LETTER_WORD`) number `bounds.long_part_length` or more, they average
    `bounds.min_mean_word_length` letters per word or more, as `resourceGroups` does and a random run of
    mixed-case letters does not.

    Returns:
        Whether the part is plain.
    """
    if not _IDENTIFIER_PART.fullmatch(part):
        return False
    words = _LETTER_WORD.findall(part)
    letters = sum(map(len, words))
    return letters < bounds.long_part_length or letters >= bounds.min_mean_word_length * len(words)


def uuid_joined(value: str, bounds: UuidJoinBounds) -> bool:
    """Tell whether a value is a uuid joined to plain parts, as a name, a path, a suffix or a list of uuids writes it.

    The value holds at least one uuid that no letter or digit touches. Cut at each such uuid and at runs
    of the joins `-`, `_`, `.`, `/`, `\\`, `:`, `@` and `=`, every other part is letters, letters followed
    by digits, or digits, and a part of `bounds.long_part_length` letters or more averages
    `bounds.min_mean_word_length` letters per word or more (`_worded_part`), as in `session-<uuid>.log`,
    `id=<uuid>`, `<uuid>_1` and `<uuid>/<uuid>`. Each uuid counts as one plain part and is never under
    the word test, and the leading `~` of a path that opens with `~/` or `~\\` is a plain part, as in
    `~/cache/<uuid>.bin`. A value made of uuids alone is none when a `:` or `@` stands among its joins,
    as a credential pair writes them, or a `.` joins two of its uuids, as an authorization code of
    uuids joined by dots does.

    Returns:
        Whether the value reads as a uuid joined to plain parts.
    """
    pieces = _BOUNDED_UUID.split(value)
    if len(pieces) == 1:
        return False
    parts = [part for piece in pieces for part in _UUID_JOINS.split(piece) if part]
    if value.startswith(_HOME_PATH):
        parts = parts[1:]
    if not parts:
        return not any(_CREDENTIAL_JOIN.search(piece) for piece in pieces) and not any(
            _CODE_JOIN in piece for piece in pieces[1:-1]
        )
    return all(_worded_part(part, bounds) for part in parts)


def excluded(
    text: str,
    start: int,
    end: int,
    bounds: GluedBounds,
    uuid_joins: UuidJoinBounds,
    inert: InertValues,
    endpoints: re.Pattern[str] | None,
    min_length: int,
) -> bool:
    """Tell whether a value's shape excludes it from the entropy rule.

    The shapes: hexadecimal digits alone, inert by the stage's own test (`inert`), harmless,
    identifier-like, an account's no-reply or a plain mail address, a file path of plain parts or a
    path of plain parts and content addresses, each with at most one odd lowercase part shorter than
    `min_length` and, where a part is odd, no image reference (`_file_path_like`,
    `_content_address_parts`), either of those paths ending in a file extension with a line
    reference glued to it (`_path_with_line_reference`, which judges the path without its
    reference, so an image reference whose tag is a line or a range of lines after such a path is
    left too), a value glued from plain parts by
    structural marks with the bounds given (`glued_from_plain_parts`), a uuid joined to plain
    parts with the bounds given (`uuid_joined`), one host name with an optional port that ends in
    an ending of `endpoints` (`endpoint_host`), a host list, read with the host and `:` that a
    name-value split took off before it put back (`host_list`, `host_start`), or a SQL Server
    server value (`sql_server_value`).

    Returns:
        Whether the value is excluded.
    """
    value = text[start:end]
    return (
        all(character in _HEX_DIGITS for character in value)
        or inert.is_inert(text, start, end)
        or is_harmless(text, start, end)
        or _identifier_like(value)
        or noreply_address(value)
        or plain_address(value)
        or _file_path_like(value, min_length)
        or _content_address_parts(value, uuid_joins, min_length) is not None
        or _path_with_line_reference(value, uuid_joins, min_length)
        or glued_from_plain_parts(text, start, end, bounds)
        or uuid_joined(value, uuid_joins)
        or endpoint_host(value, endpoints)
        or host_list(text[host_start(text, start) : end])
        or sql_server_value(value)
    )

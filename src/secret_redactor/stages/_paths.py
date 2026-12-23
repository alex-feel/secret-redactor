"""The path test that the built-in deterministic stages share.

`is_path` is the path clause of the value-shape test: it tells a whole value that is a POSIX path
or a Windows drive path from a value that only starts like one. `is_relative_file_path` is the
relative-path clause of the same test: it tells a relative path to a file whose directory parts and
file name are written as words, as people name them, from a generated value of that shape. The
same test also judges a relative path by the store-location form of its written forms
(`_written_forms.is_store_location`), which takes lowercase parts, with or without a dotted
ending, so the two clauses overlap on a lowercase path to a file such as `keys/deploy.pem`.
`password_name_before_path` uses `is_path` to read a token such as `PWD=/home/runner/work/app` as
the shell's working directory rather than as a connection-string password.
`is_drive_path_before_line_reference` tells a drive path that a line reference ends, as in
`C:\\src\\App\\Auth.cs:line 57`, which the reading after a naming word keeps whole while `is_path`
rejects it for its second `:`. `is_bracketed_path` tells a value in one pair of brackets whose
inside is a path, such a drive path or such a relative path to a file, which the readings after a
naming word and under a setting name leave. `is_template_path` tells a POSIX path whose segments
may also be template parameters in braces, which the method clause of the value-shape test takes
after an HTTP method word.
"""

import re
import unicodedata

from secret_redactor._intervals import Interval
from secret_redactor.stages._marks import bracketed_core

_PATH_START = re.compile(r'\.{0,2}/|~/|[A-Za-z]:[\\/]', re.ASCII)
"""The start of a path: `/`, `./`, `../` or `~/`, or an ASCII drive letter, `:` and `\\` or `/`, as in `C:\\`."""
_OUTSIDE_POSIX_PATH = re.compile(r'[^\w./-]')
"""A character outside a POSIX path's rest, which holds letters and digits of any alphabet, `_`, `.`, `-` and `/`."""
_OUTSIDE_DRIVE_PATH = re.compile(r'[^\w.\\/-]')
"""A character outside a drive path's rest, which holds letters and digits of any alphabet, `_`, `.`, `-`, `\\` and `/`."""
_DRIVE_START = re.compile(r'[A-Za-z]:[\\/]', re.ASCII)
"""The start of a Windows drive path: an ASCII drive letter, `:` and `\\` or `/`."""
_LINE_REFERENCE = re.compile(r':(?:[0-9]+(?::[0-9]+)?|[^\W\d_]+)')
"""A line reference: `:` and a line number, `:` and a line and a column, or `:` and one word of letters in any alphabet."""
_PATH_PASSWORD_NAME = re.compile(r'(?:password|pwd)=', re.ASCII | re.IGNORECASE)
"""The password parameter names that a path after them turns into no password parameter (`password_name_before_path`)."""
_RELATIVE_PATH = re.compile(r'\w[\w./\\-]*')
"""The characters of a relative path: letters, digits, `_`, `.`, `-`, `/` and `\\`, opening with a letter, digit or `_`."""
_SEPARATOR = re.compile(r'[\\/]')
"""The separator of the parts of a path: `/` or `\\`."""
_FILE_EXTENSION = re.compile(r'\.(?:[a-z]|(?=[0-9]*[a-z])[a-z0-9]{2,5})\Z', re.ASCII)
"""The extension a file name ends in.

It is `.` and one lowercase ASCII letter, or `.` and two to five lowercase ASCII letters and digits with a letter among them.
"""
_CASE_RUN = re.compile(r'[A-Z]+|[a-z]+|[0-9]+', re.ASCII)
"""A run of capitals, of lowercase letters or of digits."""
_PIECE_MARK = re.compile(r'[_.-]')
"""The marks that split a part of a path into the pieces of a name."""
_TEMPLATE_SEGMENT = re.compile(r'\{[A-Za-z_][A-Za-z0-9_.-]*\}', re.ASCII)
"""A path segment that is a template parameter in braces, as `{tenantId}` in `GET /api/{tenantId}/tokens`."""


def _is_word_piece(piece: str) -> bool:
    """Tell whether a piece of a name is written as words, as people name files and directories.

    The piece is cut into runs of ASCII capitals, lowercase letters and digits, and a piece with any
    other character is none. A final run of digits is set aside in every form, so `server2`,
    `ed25519` and digits alone (`2024`) pass. What is left is either a numeronym, lowercase letters,
    digits and lowercase letters, as `k8s` and `i18n` are written, or words with no digits: every
    run is lowercase, or all capitals as the first run of the piece, or a single capital that is
    never the last run. So a capitalized word is one capital and the lowercase letters after it, and
    camel case passes (`Token`, `TLS`, `AppSettings`, `HTTPServer`), single capitals between
    lowercase runs included, while `iOS`, `userID`, `3rdparty` and a generated value that mixes
    cases and digits in other orders do not.

    Args:
        piece: A non-empty piece of a name, between `_`, `-` and `.`.

    Returns:
        Whether the piece is written as words.
    """
    runs = _CASE_RUN.findall(piece)
    if ''.join(runs) != piece:
        return False
    if runs[-1].isdigit():
        runs = runs[:-1]
    if not runs:
        return True
    if any(run.isdigit() for run in runs):
        return len(runs) == 3 and runs[0].islower() and runs[2].islower()
    return all(not run.isupper() or index == 0 or (len(run) == 1 and index + 1 < len(runs)) for index, run in enumerate(runs))


def _is_word_part(part: str) -> bool:
    """Tell whether a part of a path is written as words.

    The part is only dots, as an elided `...` is, or it holds a piece, and every piece between
    `_`, `-` and `.` is written as words (`_is_word_piece`).

    Args:
        part: A non-empty directory part, or the file name before its extension.

    Returns:
        Whether the part is written as words.
    """
    if part.strip('.') == '':
        return True
    pieces = [piece for piece in _PIECE_MARK.split(part) if piece]
    return bool(pieces) and all(_is_word_piece(piece) for piece in pieces)


def is_relative_file_path(text: str, start: int, end: int) -> bool:
    """Tell whether a value is a relative path to a file whose parts are written as words, as in `config/keys/server.pem`.

    The value opens with a letter, a digit or `_` and holds only letters, digits, `_`, `.`, `-`,
    `/` and `\\`, with at least one `/` or `\\` and never two in a row. It ends in `.` and an
    extension of one lowercase ASCII letter, or of two to five lowercase ASCII letters and digits
    with a letter among them. Every directory part and the file name before its extension is written
    as words: each piece between `_`, `-` and `.` is a word as people name files (`_is_word_piece`),
    such as `k8s` or `AppSettings`, and a part may also be only dots, as an elided `...` is. A
    generated value of that shape, such as one that mixes cases and digits inside a piece, stays a
    value.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the whole value is such a path.
    """
    if _RELATIVE_PATH.fullmatch(text, start, end) is None:
        return False
    parts = _SEPARATOR.split(text[start:end])
    if len(parts) < 2:
        return False
    found = _FILE_EXTENSION.search(parts[-1])
    if found is None:
        return False
    names = [*parts[:-1], parts[-1][: found.start()]]
    return all(name and _is_word_part(name) for name in names)


def is_path(text: str, start: int, end: int) -> bool:
    """Tell whether a value is a path, by the path clause of the value-shape test.

    A path starts with `/`, `./`, `../` or `~/` and holds only letters, digits, `.`, `_`, `-` and
    `/`, or it is a Windows drive path: an ASCII letter, `:`, then `\\` or `/`, then only letters,
    digits, `.`, `_`, `-`, `\\` and `/`, as in `C:\\Users\\me\\keys\\sa.json`. The letters and digits
    after that start may be of any alphabet, so `/home/иван/keys/sa.json` is a path, and a letter
    written as a base letter and combining marks, as macOS writes `й` and `ё` in file names, counts
    as that letter. A network share (`\\\\server\\share`) is no path, because a random secret can
    have its shape, and a relative path is no path either: the value-shape test judges it by
    `is_relative_file_path`, which takes it only when its parts are written as words, and by the
    store-location form (`_written_forms.is_store_location`). The clause
    tests the whole value, never its first character alone, because a generated password may start
    with `/`.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the whole value is such a path.
    """
    head = _PATH_START.match(text, start, end)
    if head is None:
        return False
    other = _OUTSIDE_POSIX_PATH if text[start] in './~' else _OUTSIDE_DRIVE_PATH
    position = head.end()
    while (found := other.search(text, position, end)) is not None:
        position = found.start()
        if not (_is_combining_mark(text[position]) and _ends_a_letter(text, position)):
            return False
        position += 1
    return True


def is_template_path(text: str, start: int, end: int) -> bool:
    """Tell whether a value is a POSIX path whose segments may also be template parameters in braces.

    The value starts with `/`, and each segment between two `/` or after the last one is either a
    template parameter, a whole segment of `{`, an ASCII letter or `_`, then any number of ASCII
    letters, digits, `_`, `.` and `-`, and `}`, or a segment that `is_path` takes with the `/` in
    front of it, which holds only letters and digits of any alphabet, `_`, `.` and `-`, or nothing.
    So `/api/{tenantId}/tokens/{tokenId}` and `/api/{tenantId}/`, whose last segment is empty, are
    such values, while `/api/{id:int}`, `/api/v{version}` and `/api/{id}?limit=10` are not. A path
    with templates is read only after an HTTP method word, because a value of that shape after a
    secret name alone keeps its reading.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the whole value is a path from `/` whose every segment is a template or a path segment.
    """
    if not text.startswith('/', start, end):
        return False
    position = start + 1
    for segment in text[start + 1 : end].split('/'):
        segment_end = position + len(segment)
        if _TEMPLATE_SEGMENT.fullmatch(segment) is None and not is_path(text, position - 1, segment_end):
            return False
        position = segment_end + 1
    return True


def is_drive_path_before_line_reference(text: str, start: int, end: int) -> bool:
    """Tell whether a value is a Windows drive path that one line reference ends, as a stack frame prints it.

    Compilers and runtimes print the place of an error as a path and a line reference glued to it:
    `C:\\src\\app\\auth.js:57`, `C:\\src\\app\\auth.js:57:12` with a column, or, in a .NET stack
    frame, `C:\\src\\App\\Auth.cs:line 57`, with the word for `line` in the language of the runtime,
    as in `C:\\src\\App\\Auth.cs:строка 57`. The reference is one of three forms, and it ends the
    value: `:` and digits, `:` and digits, `:` and digits again, or `:` and one word of letters in
    any alphabet, whose number is then the next token. The part before it is a Windows drive path by
    `is_path`. A value that is a path as a whole is no such value, and neither is a POSIX path with a
    line reference, which `is_path` already rejects for its `:`.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the value is a drive path followed by one line reference that ends it.
    """
    if _DRIVE_START.match(text, start, end) is None:
        return False
    reference = text.find(':', start + 2, end)
    return reference >= 0 and _LINE_REFERENCE.fullmatch(text, reference, end) is not None and is_path(text, start, reference)


def _is_combining_mark(character: str) -> bool:
    return unicodedata.category(character).startswith('M')


def _ends_a_letter(text: str, position: int) -> bool:
    """Tell whether a letter, with any combining marks after it, ends right before an offset.

    Returns:
        Whether the character before the offset, past any combining marks, is a letter.
    """
    while position > 0 and _is_combining_mark(text[position - 1]):
        position -= 1
    return position > 0 and text[position - 1].isalpha()


def password_name_before_path(text: str, name: Interval, value: Interval) -> bool:
    """Tell whether a `pwd=` or `password=` name stands before a value that is a path, which makes it no password parameter.

    A pasted `env` or `printenv` dump holds the shell's working directory as `PWD=/home/runner/work/app`,
    so a token that starts with such a name, in any letter case, and whose whole value is a path
    (`is_path`) is read as that setting and not as a connection-string password. A caller asks only
    at the start of a token, for the bare name or for a command-line option such as `--pwd=`: a
    `pwd=` or `password=` parameter after a `;` keeps its reading whatever its value.

    Args:
        text: The text holding the name and the value.
        name: The name and its `=`, as `PWD=`.
        value: The value, without the quotes around it.

    Returns:
        Whether the name is `pwd=` or `password=` and the whole value is a path.
    """
    return _PATH_PASSWORD_NAME.fullmatch(text, *name) is not None and is_path(text, *value)


def is_bracketed_path(text: str, start: int, end: int) -> bool:
    """Tell whether a value is written in brackets around a path.

    The value opens with `(` or `[` and ends with the matching closer, or with that closer and one
    sentence mark after it, and the inside holds neither bracket of the pair and at least one
    character (`bracketed_core`). The inside is a path by `is_path`, a Windows drive path that one
    line reference ends (`is_drive_path_before_line_reference`) or a relative path to a file whose
    parts are written as words (`is_relative_file_path`), so `(/home/me/.ssh/id_ed25519):`,
    `[C:\\src\\app\\auth.js:57:12]` and `(keys/dev.pem)` are such values, while a relative path whose
    parts are not written as words, as in `(dir/.env)`, and a path in two pairs of brackets, as in
    `((/etc/app/token.txt))`, are not.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the value is a path written in one pair of brackets.
    """
    core = bracketed_core(text, start, end)
    return core is not None and (
        is_path(text, *core) or is_drive_path_before_line_reference(text, *core) or is_relative_file_path(text, *core)
    )

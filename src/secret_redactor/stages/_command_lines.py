"""Shell command lines, which the value-shape test reads as no secret.

`is_command_line` tells whether a value is a command line as people write one in a code span or in
quotes: a command word and then options and paths separated by single blanks. `HTTP_METHODS` holds
the HTTP method words, which the method clause of the value-shape test reads in capitals and which,
in lowercase before paths alone, make a method and a route rather than a command. Every function
reads plain text and offsets into it.
"""

import re

from secret_redactor.stages._paths import is_path

__all__ = ['HTTP_METHODS', 'is_command_line']

HTTP_METHODS = ('GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS')
"""The HTTP method words in capitals, as API documentation writes them before a path."""

_COMMAND = re.compile(r'[a-z][a-z0-9_.+-]*', re.ASCII)
"""A command word: an ASCII lowercase letter, then lowercase letters, digits, `_`, `.`, `+` and `-`."""
_OPTION = re.compile(r'-[A-Za-z]+|--[A-Za-z](?:[A-Za-z0-9]|-(?=[A-Za-z0-9]))*(?:=[A-Za-z0-9_./-]+)?', re.ASCII)
"""An option: `-` and ASCII letters, or `--` and a name that opens with an ASCII letter and goes on with
ASCII letters and digits joined by single `-`, with an optional `=` and a value of ASCII letters,
digits, `_`, `.`, `/` and `-`."""
_NUMBER = re.compile(r'[0-9]+', re.ASCII)
"""A number: ASCII digits alone, as the count after `-n`."""
_LOWERCASE_METHODS = frozenset(method.lower() for method in HTTP_METHODS)
"""The HTTP method words in lowercase, which with paths alone are a method and a route, not a command."""


def is_command_line(text: str, start: int, end: int) -> bool:
    """Tell whether a value is a shell command line: a command word, then options and paths.

    The value is parts separated by single blanks: the first a command word (`_COMMAND`), as `du`,
    `ls` or `tail`; each later part an option (`_OPTION`), as `-sh`, `-la` or `--max-depth=1`, a path
    by the path clause (`is_path`), as `/data`, `./build` or `~/.bashrc`, a lone `.`, `..` or `~`,
    as in `ls -la .` or `du -sh . /tmp`, when the value also holds an option or such a path, or a
    number right after an option, as `50` in `tail -n 50 /var/log/app.log`; at least one later
    part. A value with no option is a command line unless its command word is an HTTP method word
    in lowercase. So `du -sh /data /backup`, `ls -la /var/log /opt`, `df -h / /tmp`,
    `cat ~/.bashrc`, `cd ../build`, `ls -la .` and `get -v /api/v1/widgets` are command lines,
    while a passphrase of words, as `correct horse battery staple`, the lowercase method and route
    `get /api/v1/widgets`, a value with an option that holds a digit glued to its letters, as
    `-pS3cret9`, a value whose later parts are lone parts alone, as `cd ..` or `nautilus .`, and a
    value with any other part are not.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the whole value is such a command line.
    """
    parts = text[start:end].split(' ')
    if len(parts) < 2 or _COMMAND.fullmatch(parts[0]) is None:
        return False
    after_option = has_option = has_path = has_lone = False
    for part in parts[1:]:
        if _OPTION.fullmatch(part) is not None:
            after_option = has_option = True
        elif part in ('.', '..', '~'):
            after_option = False
            has_lone = True
        elif part and is_path(part, 0, len(part)):
            after_option = False
            has_path = True
        elif after_option and _NUMBER.fullmatch(part) is not None:
            after_option = False
        else:
            return False
    if has_lone and not (has_option or has_path):
        return False
    return has_option or parts[0] not in _LOWERCASE_METHODS

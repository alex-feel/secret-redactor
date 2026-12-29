"""The password written as the word after a client's password option, as in `sqlcmd -U app -P PASS`."""

import re
from bisect import bisect_right
from collections.abc import Iterator
from functools import cache

from secret_redactor.stages._command_words import COMMAND_ENDS
from secret_redactor.stages._command_words import command_words
from secret_redactor.stages._command_words import escaped_quote_value
from secret_redactor.stages._text import TextView

__all__ = ['SSHPASS', 'SSHPASS_ARGUMENT_OPTIONS', 'option_passwords']

_LINE_CONTINUATION = re.compile(r'\\\r?\n')
"""A `\\` that ends a line and continues a shell command onto the next one."""

_WORD = re.compile(r'(?:\\(?!\r?\n)|[^\s\\])+')
"""A run of characters other than whitespace, without a `\\` that continues the line."""

SSHPASS = 'sshpass'
"""The client that takes its own options first and then the command it runs."""

SSHPASS_ARGUMENT_OPTIONS = frozenset({'-f', '-d', '-p', '-P'})
"""The options of `sshpass` that its manual page documents with an argument, the word after them.

`-e`, `-v`, `-h` and `-V` take none: `-e` reads the password from `SSHPASS`, or from the variable
whose name is glued to it, as in `-eDEPLOY_PW`.
"""

_STAND_IN_CLOSERS = ')'
"""Characters that close a subshell or a command substitution after an unquoted value, as in `(docker login -p $PASS)`."""


@cache
def _readers(clients: frozenset[str]) -> tuple[re.Pattern[str], re.Pattern[str], dict[str, frozenset[str]]]:
    """Return the client pattern, the option pattern and each client's options for a table of entries.

    A client is named as a word of its own, also after the directory it is run from and with `.exe`
    glued after it, as `/opt/mssql-tools18/bin/sqlcmd` and `sqlcmd.exe` are, with spaces or tabs
    between the words of a client of several. An option stands at the start of a token and blanks
    follow it on the same line. The patterns are compiled once for each distinct table.

    Returns:
        The two patterns and the options of each client, by its words joined with single spaces.
    """
    options: dict[str, set[str]] = {}
    for entry in clients:
        *words, last = entry.split()
        options.setdefault(' '.join(words), set()).add(last)
    names = sorted(options, key=len, reverse=True)
    client_pattern = re.compile(
        r'(?<![A-Za-z0-9_.:-])(?P<client>'
        + '|'.join(r'[ \t]+'.join(re.escape(word) for word in name.split()) for name in names)
        + r')(?:\.exe)?(?![A-Za-z0-9_./:\\-])',
        re.ASCII,
    )
    every = sorted({option for found in options.values() for option in found}, key=len, reverse=True)
    option_pattern = re.compile(
        r'(?<![^\s`"\'])(?P<option>' + '|'.join(re.escape(option) for option in every) + r')[ \t]+', re.ASCII
    )
    return client_pattern, option_pattern, {name: frozenset(found) for name, found in options.items()}


def option_passwords(view: TextView) -> Iterator[tuple[int, int, int, int]]:
    """Yield the password written as the word after a client's password option.

    The clients of the view's table (`TextView.password_option_clients`) document their password as
    the next word after one option each, as in `sqlcmd -S db01 -U app -P PASS`, `redis-cli -a PASS`,
    `docker login -u ci -p PASS registry.example.com`, `sshpass -p PASS ssh host`,
    `mongosh -u admin -p PASS` and `ldapsearch -D cn=admin -w PASS`. The option opens a token after
    the client's name in the same command, which continues onto the next line after a line ending
    in `\\`, it is the client's own, so `redis-cli -p 6379`, `docker run -p 8080:80`, `ssh -p 22`
    and `mysql -p` give nothing, and it stands before the client's reach (`_reach`), read up to the
    next client or the first placeholder after the client's name, whichever comes first, so a text
    redacted once reads no option behind a placeholder on a second pass. The value is
    the next word or quoted string on the same line by the shared value end (`TextView.value_at`),
    so a quoted password comes back without its quotes. A next word that opens with `-` is the next
    option, as the clients that prompt read it when the password is left out; a `;`, `&`, `|` or
    backtick right after the blanks ends the command or the code span, and an unquoted value ends
    at one of the first three. A command substitution, as in `-P $(cat /run/secrets/db)`, reads the
    password from elsewhere and gives nothing; a stand-in such as `$PASS` is left by the stage that
    reports the position, also before a `)` or a `\\` line continuation glued to it
    (`_stand_in_before_closer`).

    Yields:
        The start and end of each value, the start of its client and the start of its option.
    """
    if not view.password_option_clients:
        return
    text = view.text
    client_pattern, option_pattern, options = _readers(view.password_option_clients)
    clients = [match for match in client_pattern.finditer(text) if not view.overlaps_placeholder(*match.span())]
    if not clients:
        return
    starts = [client.start() for client in clients]
    holes = [start for start, _ in view.placeholders]
    reaches = []
    for index, client in enumerate(clients):
        end = starts[index + 1] if index + 1 < len(starts) else len(text)
        hole = bisect_right(holes, client.end() - 1)
        if hole < len(holes) and holes[hole] < end:
            end = holes[hole]
        reaches.append(_reach(text, client, end))
    for match in option_pattern.finditer(text):
        flag = match.start()
        index = bisect_right(starts, flag) - 1
        if (
            index < 0
            or match['option'] not in options[' '.join(clients[index]['client'].split())]
            or starts[index] < view.command_start(flag)
            or view.overlaps_placeholder(*match.span())
            or flag >= reaches[index]
        ):
            continue
        start, end = _value(view, match.end())
        if start < end:
            yield start, end, starts[index], flag


def _value(view: TextView, at: int) -> tuple[int, int]:
    """Return the value that follows the blanks after an option, an empty one when nothing is read there.

    Nothing is read at the end of the text, at a `-`, a backtick, a `;`, `&` or `|`, at `$(` and at
    a `\\` that continues the line. An escaped quote opens the value as a quote does, as inside a
    JSON string (`escaped_quote_value`). Any other value follows the shared value end
    (`TextView.value_at`), runs through a stand-in that spans tokens (`TextView.stand_in_end`) and,
    unquoted, ends before its first `;`, `&` or `|` and before a closer glued to a stand-in
    (`_stand_in_before_closer`).

    Returns:
        The start and end of the value.
    """
    text = view.text
    if at >= len(text) or text[at] in '-`' + COMMAND_ENDS or text.startswith('$(', at) or _LINE_CONTINUATION.match(text, at):
        return at, at
    escaped = escaped_quote_value(text, at)
    if escaped is not None:
        return escaped
    quoted = text[at] in '"\''
    start, end = view.value_at(at)
    stand_in = view.stand_in_end(start)
    end = end if stand_in is None else stand_in
    if not quoted:
        end = next((offset for offset in range(start, end) if text[offset] in COMMAND_ENDS), end)
        end = _stand_in_before_closer(view, start, end)
    return start, end


def _reach(text: str, client: re.Match[str], end: int) -> int:
    """Return how far the command of a client runs after its name, read once up to `end`.

    The command ends at a backtick, at the last character of a word that ends in `;`, `&` or `|`
    (`_WORD`, so a `;` inside a quoted argument ends it too), and at a word that is exactly `--`,
    read with a string quoted on its line as part of its word (`command_words`), so the `--` of
    `-Q "SELECT 1 -- note"` ends nothing. `sshpass` takes its own options first and then the
    command it runs, so after it the command also ends at the first word that neither opens with
    `-` nor follows one of `SSHPASS_ARGUMENT_OPTIONS`: in `sshpass -f FILE ssh -p 2222 host` and
    `sshpass -e ssh -p 2222 host` the `-p` is the port of `ssh`. Each scan is bounded by the reach
    found before it, so the stretch is read a fixed number of times whatever it holds.

    Returns:
        The first offset that is no part of the client's command, or `end`: an option at or after it
        is another command's.
    """
    start = client.end()
    reach = end
    backtick = text.find('`', start, reach)
    if backtick >= 0:
        reach = backtick
    for word in _WORD.finditer(text, start, reach):
        if text[word.end() - 1] in COMMAND_ENDS:
            reach = word.end() - 1
            break
    for first, last in command_words(text, start, reach):
        if text[first:last] == '--':
            reach = first
            break
    if client['client'] == SSHPASS:
        takes_argument = False
        for word in _WORD.finditer(text, start, reach):
            if not word[0].startswith('-') and not takes_argument:
                return word.start()
            takes_argument = word[0] in SSHPASS_ARGUMENT_OPTIONS
    return reach


def _stand_in_before_closer(view: TextView, start: int, end: int) -> int:
    """Return where an unquoted option value ends when a stand-in stands before a closer glued to it.

    A `)` that closes a subshell, as in `(docker login -u ci -p $PASS)`, or a `\\` that continues the
    command onto the next line, as in `-P <password>\\`, belongs to the shell, not to the value: when
    the value without them is a stand-in by the view's inert test, the value ends before them, so the
    stage that reports the position leaves the stand-in as it leaves `-P <password>`. Any other value
    keeps them, so a password that holds or ends in `)` is replaced whole.

    Returns:
        The offset just past the stand-in, or `end`.
    """
    text = view.text
    bare = end
    if bare > start and text[bare - 1] == '\\' and _LINE_CONTINUATION.match(text, bare - 1):
        bare -= 1
    while bare > start and text[bare - 1] in _STAND_IN_CLOSERS:
        bare -= 1
    if start < bare < end and view.inert.is_inert(text, start, bare):
        return bare
    return end

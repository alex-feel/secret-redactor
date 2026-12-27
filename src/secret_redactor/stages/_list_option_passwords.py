"""The password written as the item after a client's password option in a list, as in `["redis-cli", "-a", "PASS"]`."""

import re
from collections.abc import Iterator
from functools import cache

from secret_redactor.stages._list_items import ListItem
from secret_redactor.stages._list_items import is_option_item
from secret_redactor.stages._list_items import list_items
from secret_redactor.stages._option_passwords import SSHPASS
from secret_redactor.stages._option_passwords import SSHPASS_ARGUMENT_OPTIONS
from secret_redactor.stages._text import TextView

__all__ = ['list_option_passwords']

_OPENER = re.compile(r'\[\s*')
"""The `[` that opens a list, with the blanks or line breaks before its first item."""

_Clients = dict[str, list[tuple[list[str], frozenset[str]]]]


@cache
def _clients(clients: frozenset[str]) -> tuple[re.Pattern[str], re.Pattern[str], _Clients]:
    """Return the client item pattern, the same item in its quotes and, per first word, each client's other words and options.

    A client item is the client's first word, also after the directory it is run from and with
    `.exe` glued after it, as `"/usr/local/bin/redis-cli"` and `"sqlcmd.exe"` are. A text in which
    no such item stands in quotes holds no list this reader reads.
    """
    options: dict[str, set[str]] = {}
    for entry in clients:
        *words, last = entry.split()
        options.setdefault(' '.join(words), set()).add(last)
    by_first: _Clients = {}
    for name, found in options.items():
        first, *rest = name.split()
        by_first.setdefault(first, []).append((rest, frozenset(found)))
    firsts = '|'.join(re.escape(first) for first in sorted(by_first, key=len, reverse=True))
    item = r'(?:[^"\'\s]*[/\\])?(' + firsts + r')(?:\.exe)?'
    return re.compile(item, re.ASCII), re.compile(r'(["\'])' + item + r'\1', re.ASCII), by_first


def list_option_passwords(view: TextView) -> Iterator[tuple[int, int, int, int]]:
    """Yield the password written as the item after a client's password option in a bracketed list of items.

    The clients and options are the view's table (`TextView.password_option_clients`), as for the
    word after the option on a command line (`option_passwords`). The items are quoted strings with
    commas between them, inside the brackets of a list on one line or across lines, as the exec form of a Dockerfile's `CMD`
    writes `["redis-cli", "-a", "PASS", "ping"]`; the client is one item, also after a directory or
    with `.exe`, the other words of a client of several are the items after it, and the items before
    it may be any, as the `"CMD"` of a health check is. A bare name between the client and the option
    is an item too, as a host variable is. A client item right after an option item is that option's
    argument and no client, as `"sshpass"` is after `"--name"`. The option is an item of its own that is one of the
    client's options, and the value is the next item when it is a quoted string that ends the item,
    so `password`, `os.environ["PW"]` and `"pass_" + suffix` give nothing. An empty string, a string
    that opens with `-` or `$(` gives nothing either, and a stand-in is left by the stage that reports
    the position. A client's items end at the next client item, at an item that is exactly `--` and,
    after `sshpass`, at the first item that is no option and no argument of one, as the command line
    does. Each list is read once, and a text with no client item in quotes is not read.

    Yields:
        The start and end of each value, the start of its client and the start of its option.
    """
    if not view.password_option_clients:
        return
    text = view.text
    client_item, quoted_client, by_first = _clients(view.password_option_clients)
    if quoted_client.search(text) is None:
        return
    position = 0
    for opener in _OPENER.finditer(text):
        if opener.start() < position or view.overlaps_placeholder(*opener.span()):
            continue
        items, position = list_items(text, opener.end())
        yield from _values(items, client_item, by_first)


def _values(items: list[ListItem], client_item: re.Pattern[str], by_first: _Clients) -> Iterator[tuple[int, int, int, int]]:
    """Yield the value after a client's option for each client item of a list."""
    clients = [
        index
        for index, (content, _, _, string) in enumerate(items)
        if string and client_item.fullmatch(content) and not _names_an_argument(items, index)
    ]
    for number, index in enumerate(clients):
        end = clients[number + 1] if number + 1 < len(clients) else len(items)
        first = client_item.fullmatch(items[index][0])
        if first is None:
            continue
        for rest, options in by_first[first[1]]:
            words = items[index + 1 : index + 1 + len(rest)]
            if [content for content, _, _, string in words if string] != rest:
                continue
            found = _option_value(items[index + 1 + len(rest) : end], options, first[1] == SSHPASS)
            if found is not None:
                yield found[0], found[1], items[index][1], found[2]
                break


def _names_an_argument(items: list[ListItem], index: int) -> bool:
    """Tell whether the item before a client item is an option, whose argument the client's name then is.

    As `"--name"` makes `"sshpass"` an argument in `["docker", "run", "--name", "sshpass", "-p", "8080:80"]`,
    the reading the glued `-p` of a MySQL client gives an exec array (`_names_an_argument` of `_positions`);
    a bare `--` ends the options before it, so a client after it is a command.

    Returns:
        Whether a whole quoted item that is an option (`is_option_item`) stands right before the client item.
    """
    if index == 0:
        return False
    content, _, _, string = items[index - 1]
    return string and is_option_item(content)


def _option_value(tail: list[ListItem], options: frozenset[str], sshpass: bool) -> tuple[int, int, int] | None:
    """Return the value item after the first of the options in the items after a client, with the option's start."""
    takes_argument = False
    for index, (content, start, _end, string) in enumerate(tail):
        if content == '--' or (sshpass and not content.startswith('-') and not takes_argument):
            return None
        if string and content in options:
            if index + 1 >= len(tail):
                return None
            value, value_start, value_end, value_string = tail[index + 1]
            if not value_string or not value or value.startswith(('-', '$(')):
                return None
            return value_start, value_end, start
        takes_argument = content in SSHPASS_ARGUMENT_OPTIONS
    return None

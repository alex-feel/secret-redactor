"""The items of a command written as a list of quoted strings with commas between them, as `["redis-cli", "-a", "PASS"]`."""

import re
from typing import NamedTuple

__all__ = ['ListItem', 'is_option_item', 'list_items']

_QUOTED = r'"((?:[^"\\\r\n]|\\.)*)"|\'((?:[^\'\\\r\n]|\\.)*)\''
"""A string quoted on its line, a quote escaped with `\\` inside it, its text in the first or the second group."""

_ITEM = re.compile(_QUOTED + r'|([A-Za-z_][A-Za-z0-9_.]*)', re.ASCII)
"""A quoted string, its text in group 1 or 2, or a bare name or attribute in group 3."""

_SEPARATOR = re.compile(r'\s*,\s*')
"""A comma between two items, with blanks or line breaks on either side."""

_ITEM_END = re.compile(r'[ \t]*(?:[,\])]|\r?$)', re.M)
"""What may follow a quoted string that is an item of its own: a comma, a closing bracket or the end of its line."""


class ListItem(NamedTuple):
    """An item of a list: its text, where that text starts and ends, and whether it is a string that ends its item."""

    text: str
    start: int
    end: int
    whole: bool


def list_items(text: str, at: int) -> tuple[list[ListItem], int]:
    """Read the items of a list whose first item may start at an offset, across line breaks.

    An item is a quoted string, a `\\` escaping a quote inside it, or a bare name or attribute, as
    a variable of the code is; a comma, with blanks or line breaks around it, stands between two
    items. A quoted string is whole when a comma, a closing bracket or the end of its line follows
    it, so the `"pass_"` of `"pass_" + suffix` is not.

    Returns:
        The items and the offset where the reading stopped, the end of the last item or `at`.
    """
    items: list[ListItem] = []
    position = at
    item = _ITEM.match(text, position)
    while item is not None:
        items.append(_list_item(text, item))
        position = item.end()
        separator = _SEPARATOR.match(text, position)
        if separator is None:
            break
        item = _ITEM.match(text, separator.end())
    return items, position


def _list_item(text: str, item: re.Match[str]) -> ListItem:
    """Return the item a match of `_ITEM` found."""
    for group in (1, 2):
        if item[group] is not None:
            whole = _ITEM_END.match(text, item.end()) is not None
            return ListItem(item[group], item.start(group), item.end(group), whole)
    return ListItem(item[3], item.start(3), item.end(3), whole=False)


def is_option_item(item: str) -> bool:
    """Tell whether an item is an option, whose argument the next item is.

    Returns:
        Whether the item opens with `-` and is no bare `--`, which ends the options before it.
    """
    return item.startswith('-') and item != '--'

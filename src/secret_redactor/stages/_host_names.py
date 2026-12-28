"""Recognizers of host names, hosts with a port, host lists and SQL Server server values.

A host label follows the preferred name syntax of RFC 1035 (section 2.3.1) as RFC 1123 (section 2.1)
relaxes it: 1 to 63 letters, digits and `-`, starting and ending with a letter or a digit. A host name here
is written in lowercase ASCII, its last label of 2 to 63 letters, so a top-level name is never all digits
(RFC 3696, section 2). A host with a port and an endpoint host have three or more labels, while a host list
item may have two or be an IPv4 address, and the host of a SQL Server server value may have two, one after
`tcp:`, or be an IPv4 address. A port is 1 to 5 digits whose number is at most 65535.

An endpoint host is such a host name that ends in one of the endings a deployment lists
(`_endpoint_suffixes`): the name a cloud service gives an endpoint that admits no caller by itself.
"""

import re

__all__ = ['endpoint_host', 'host_list', 'host_start', 'host_with_port', 'sql_server_value']

_LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
_HOST = re.compile(rf'{_LABEL}(?:\.{_LABEL})+\.[a-z]{{2,63}}', re.ASCII)
"""A host name of three or more lowercase labels whose last label is 2 to 63 letters."""
_SHORT_HOST = re.compile(rf'(?:{_LABEL}\.)+[a-z]{{2,63}}', re.ASCII)
"""A host name of two or more lowercase labels whose last label is 2 to 63 letters, as a list item may be."""
_SUFFIX = re.compile(rf'\*?\.(?:{_LABEL}\.)*[a-z]{{2,63}}', re.ASCII)
"""A domain suffix as a proxy exclusion list writes one, `.svc.cluster.local` or `*.corp.internal`."""
_IPV4 = re.compile(r'(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]{1,2})?|(?:[0-9]{1,3}\.){1,3}\*', re.ASCII)
"""An IPv4 address, optionally with a prefix length, or an address pattern ending in `*` (`10.*`)."""
_PORT = re.compile(r'[0-9]{1,5}', re.ASCII)
_INSTANCE = re.compile(r'[A-Za-z](?:[A-Za-z0-9_$]{0,14}[A-Za-z0-9$])?', re.ASCII)
"""A SQL Server instance name after `\\`, in the form SQL Server Setup accepts, read in ASCII.

SQL Server limits an instance name to 16 characters: a letter, then letters, digits, `$` and `_`,
and no `_` at the end.
"""
_LIST_SEPARATORS = re.compile(r'[,;|]')
_HIGHEST_PORT = 65535


def host_start(text: str, start: int) -> int:
    """Return where a value starts once a host and `:` that a name-value reading split off before it are put back.

    A value read after a `name:` split may be the port and the rest of a host list, as in
    `broker1.corp.internal:9092,broker2.corp.internal:9092`; the host before that `:` (letters, digits,
    `.` and `-`) is put back so the list is judged whole.

    Returns:
        The start of the host before the `:`, or `start` when no `:` stands right before the value.
    """
    if start == 0 or text[start - 1] != ':':
        return start
    position = start - 1
    while position > 0 and (text[position - 1].isascii() and (text[position - 1].isalnum() or text[position - 1] in '.-')):
        position -= 1
    return position if position < start - 1 else start


def _port(value: str) -> bool:
    return _PORT.fullmatch(value) is not None and int(value) <= _HIGHEST_PORT


def host_with_port(value: str) -> bool:
    """Tell whether a value is one host name, optionally followed by `:` and a port.

    Returns:
        Whether the value reads as such a host.
    """
    host, colon, port = value.partition(':')
    return _HOST.fullmatch(host) is not None and (not colon or _port(port))


def _item(value: str) -> bool:
    host, colon, port = value.partition(':')
    if colon and not _port(port):
        return False
    return (
        _SHORT_HOST.fullmatch(host) is not None
        or _IPV4.fullmatch(host) is not None
        or host == 'localhost'
        or (not colon and _SUFFIX.fullmatch(host) is not None)
    )


def host_list(value: str) -> bool:
    """Tell whether a value is two or more hosts joined by `,`, `;` or `|`, each as a list item may be written.

    An item is a host name of two or more labels or an IPv4 address, either with an optional port,
    `localhost` with an optional port, a domain suffix (`.svc.cluster.local`, `*.corp.internal`), an
    address with a prefix length or an address pattern ending in `*`; when the last item holds a port, one
    `/` and a path of lowercase letters, digits, `_` and `-` may close it, as a ZooKeeper connect string
    names its root.

    Returns:
        Whether the value reads as a host list.
    """
    if not _LIST_SEPARATORS.search(value):
        return False
    items = _LIST_SEPARATORS.split(value)
    last, slash, root = items[-1].partition('/')
    if slash and re.fullmatch(r'[a-z0-9_-]+', root, re.ASCII) and ':' in last:
        items[-1] = last
    return len(items) >= 2 and all(_item(item) for item in items)


def sql_server_value(value: str) -> bool:
    """Tell whether a value is the server of a SQL Server connection: a host with a protocol, instance or port.

    The form is the one the SQL Server client documents for its `Server` and `Data Source`
    parameters and for `sqlcmd -S`: an optional `tcp:` prefix, a host name or an IPv4 address (or a
    single lowercase label after the prefix), an optional `\\` and instance name, and an optional `,`
    and port; the prefix or the port is present, and an instance only before a port, so a value glued
    to an escaped line break (`name.json\\n`) or two parts joined by `\\` are no server.

    Returns:
        Whether the value reads as such a server.
    """
    rest = value.removeprefix('tcp:')
    prefixed = rest != value
    rest, comma, port = rest.partition(',')
    if comma and not _port(port):
        return False
    host, backslash, instance = rest.partition('\\')
    if backslash and (not comma or _INSTANCE.fullmatch(instance) is None):
        return False
    if not (prefixed or comma):
        return False
    return (
        _SHORT_HOST.fullmatch(host) is not None
        or _IPV4.fullmatch(host) is not None
        or (prefixed and re.fullmatch(_LABEL, host, re.ASCII) is not None)
    )


def endpoint_host(value: str, endpoints: re.Pattern[str] | None) -> bool:
    """Tell whether a value is one host name, optionally with a port, that ends in a listed endpoint suffix.

    Args:
        value: The value.
        endpoints: The pattern of the listed endings (`endpoint_pattern`), or None when none is listed.

    Returns:
        Whether the value reads as such an endpoint host.
    """
    if endpoints is None or not host_with_port(value):
        return False
    return endpoints.search(value.partition(':')[0]) is not None

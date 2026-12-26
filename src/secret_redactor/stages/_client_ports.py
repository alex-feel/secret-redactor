"""The values glued to the `-p` of a MySQL or MariaDB client that are a port, not a password."""

from collections.abc import Collection
from collections.abc import Iterable

from secret_redactor.errors import ConfigurationError

__all__ = ['DEFAULT_CLIENT_PORTS', 'client_ports_setting']

DEFAULT_CLIENT_PORTS: frozenset[str] = frozenset({'3306'})
"""The documented default port of a MySQL server, which people type after `-p` when they mean `-P`."""


def client_ports_setting(ports: Collection[str]) -> frozenset[str]:
    """Check a client-port setting.

    The setting is a collection of digit strings, as in `['3306', '3307']`. A single string is
    refused rather than read as its characters, which would make `3`, `0` and `6` ports.

    Returns:
        The ports as a frozen set.

    Raises:
        ConfigurationError: When the setting is a single string or a value that cannot be iterated,
            or an entry is not a string made of ASCII digits.
    """
    if isinstance(ports, str) or not isinstance(ports, Iterable):
        raise ConfigurationError('client_ports must be a collection of digit strings, such as a list')
    checked = frozenset(ports)
    if any(not isinstance(port, str) or not (port.isascii() and port.isdigit()) for port in checked):
        raise ConfigurationError('client_ports must hold ASCII digit strings')
    return checked

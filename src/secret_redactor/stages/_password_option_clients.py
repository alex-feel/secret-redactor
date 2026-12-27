"""The clients that take their password as the word after one of their options, as `sqlcmd -P PASS` does."""

import re
from collections.abc import Collection
from collections.abc import Iterable
from functools import cache

from secret_redactor.errors import ConfigurationError

__all__ = ['DEFAULT_PASSWORD_OPTION_CLIENTS', 'password_option_clients_setting', 'password_options']

DEFAULT_PASSWORD_OPTION_CLIENTS: frozenset[str] = frozenset(
    {
        'sqlcmd -P',
        'bcp -P',
        'osql -P',
        'mosquitto_pub -P',
        'mosquitto_sub -P',
        'redis-cli -a',
        'redis-cli --pass',
        'sshpass -p',
        'mongosh -p',
        'mongodump -p',
        'mongorestore -p',
        'mongoexport -p',
        'mongoimport -p',
        'cqlsh -p',
        'docker login -p',
        'podman login -p',
        'nerdctl login -p',
        'cf login -p',
        'helm registry login -p',
        'ldapsearch -w',
        'ldapmodify -w',
        'ldapadd -w',
        'ldapdelete -w',
        'ldapwhoami -w',
    }
)
"""The clients whose documentation prints the password as the word after the option each entry ends with.

The spaced form of the MySQL and MariaDB clients is no such entry: their documentation reads the word
after a spaced `-p` as a database name.
"""

_CLIENT_WORD = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]*', re.ASCII)
"""A word of a client's name: an ASCII letter, digit or `_`, then letters, digits, `_`, `.` or `-`."""

_OPTION = re.compile(r'--?[A-Za-z][A-Za-z0-9_-]*', re.ASCII)
"""An option: one or two `-`, an ASCII letter, then letters, digits, `_` or `-`, as `-P`, `--pass` or `-pw`."""


def password_option_clients_setting(clients: Collection[str]) -> frozenset[str]:
    """Check a password-option-client setting.

    The setting is a collection of entries, each the words of a client and then the option after
    which it takes its password, separated by blanks, as in `['sqlcmd -P', 'helm registry login -p']`.
    A single string is refused rather than read as its characters.

    Returns:
        The entries with single spaces between their words, as a frozen set.

    Raises:
        ConfigurationError: When the setting is a single string or a value that cannot be iterated,
            or an entry is not a string of one or more client words followed by one option.
    """
    if isinstance(clients, str) or not isinstance(clients, Iterable):
        raise ConfigurationError('password_option_clients must be a collection of strings, such as a list')
    checked: set[str] = set()
    for entry in clients:
        words = entry.split() if isinstance(entry, str) else []
        if (
            len(words) < 2
            or _OPTION.fullmatch(words[-1]) is None
            or any(_CLIENT_WORD.fullmatch(word) is None for word in words[:-1])
        ):
            raise ConfigurationError('password_option_clients entries must be client words followed by one option')
        checked.add(' '.join(words))
    return frozenset(checked)


@cache
def password_options(clients: frozenset[str]) -> frozenset[str]:
    """Return the options of a checked table, the last word of each entry, as `-P` of `'sqlcmd -P'`.

    Returns:
        The options the entries end with.
    """
    return frozenset(entry.rsplit(' ', 1)[-1] for entry in clients)

"""The URL userinfo passwords that show the URL is an example rather than a credential.

Documentation and examples write a password into a URL that reaches no one else's system, such as
`postgres://app:password@localhost/app` or `postgresql://scott:tiger@db.example.com/app`, or into the
generic form a URL is documented in, `postgres://user:password@host/db`. The reading leaves a userinfo
password that is one of the example words, or repeats the user name in lowercase ASCII letters, at a
local or documentation host, and the template pair of a user name and a password at any host. The
word lists are settings a caller can extend; the example hosts are fixed by RFC 2606 and RFC 6761.
"""

import re
from collections.abc import Collection
from collections.abc import Iterable

from secret_redactor.errors import ConfigurationError

__all__ = [
    'DEFAULT_URL_EXAMPLE_WORDS',
    'DEFAULT_URL_TEMPLATE_PASSWORDS',
    'DEFAULT_URL_TEMPLATE_USERS',
    'UrlExamples',
    'url_examples_setting',
]

DEFAULT_URL_EXAMPLE_WORDS: frozenset[str] = frozenset(
    {
        'password',
        'pass',
        'passwd',
        'pwd',
        'mypassword',
        'secret',
        'postgres',
        'root',
        'admin',
        'test',
        'guest',
        'user',
        'tiger',
        'mysecretpassword',
        'my-secret-pw',
    }
)
"""The words documentation and examples write as the password of a URL to a local or documentation host."""

DEFAULT_URL_TEMPLATE_USERS: frozenset[str] = frozenset({'user', 'username', 'myuser'})
"""The user names of the template pair, the generic form a URL is documented in."""

DEFAULT_URL_TEMPLATE_PASSWORDS: frozenset[str] = frozenset({'password', 'pass', 'passwd', 'mypassword'})
"""The passwords of the template pair."""

_SCHEME_CHARACTERS = frozenset('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-')
_USER_ENDS = frozenset(':/@')
_HOST = re.compile(r'\[[0-9A-Fa-f:.]*\]|[A-Za-z0-9._-]*')
"""A host after the `@`: a bracketed IPv6 address, or letters, digits, `.`, `_` and `-`."""

_LOOPBACK = re.compile(r'127(?:\.[0-9]{1,3}){3}')
"""An IPv4 loopback address, `127.0.0.0/8`, written as four decimal octets."""

_EXAMPLE_NAMES = frozenset({'localhost', '0.0.0.0', '[::1]', 'example.com', 'example.net', 'example.org'})
_EXAMPLE_SUFFIXES = ('.example.com', '.example.net', '.example.org', '.example', '.test', '.invalid', '.localhost')
"""The documentation and reserved names of RFC 2606 and RFC 6761, as suffixes."""

_REFUSED = frozenset('/?#@')


def url_examples_setting(name: str, entries: Collection[str], *, user: bool = False) -> frozenset[str]:
    """Check one list of the URL example reading.

    The setting is a collection of strings compared as written, as in `['password', 'changeit']`. A
    single string is refused rather than read as its characters, and so is an entry that is empty or
    holds whitespace, `/`, `?`, `#` or `@`, which end a URL's userinfo or authority (RFC 3986,
    section 3.2), or, in a list of user names, `:`, which ends the user.

    Args:
        name: The setting's name, for the error message.
        entries: The setting's value.
        user: Whether the list holds user names.

    Returns:
        The entries as a frozen set.

    Raises:
        ConfigurationError: When the setting is a single string or a value that cannot be iterated, or
            an entry is not a non-empty string free of those characters.
    """
    if isinstance(entries, str) or not isinstance(entries, Iterable):
        raise ConfigurationError(f'{name} must be a collection of strings, such as a list')
    checked = frozenset(entries)
    refused = _REFUSED | {':'} if user else _REFUSED
    for entry in checked:
        if not isinstance(entry, str) or not entry or any(c.isspace() or c in refused for c in entry):
            raise ConfigurationError(f'{name} entries must be non-empty strings that a URL userinfo can hold')
    return checked


def _example_host(host: str) -> bool:
    """Tell whether a host keeps the URL from reaching a system of someone else.

    Such a host is `localhost`, a loopback address (`127.x.x.x`, `[::1]`), the any-address `0.0.0.0`,
    or a name RFC 2606 or RFC 6761 reserves for documentation and testing: `example.com`,
    `example.net`, `example.org` and their subdomains, and names under `.example`, `.test`,
    `.invalid` or `.localhost`. A host without a dot other than `localhost`, such as a service
    name, is none.

    Returns:
        Whether the host is such an example host.
    """
    return host in _EXAMPLE_NAMES or host.endswith(_EXAMPLE_SUFFIXES) or _LOOPBACK.fullmatch(host) is not None


class UrlExamples:
    """The reading that leaves a URL userinfo password that shows the URL is an example.

    Attributes:
        words: The example words left at an example host.
        template_users: The user names of the template pair.
        template_passwords: The passwords of the template pair.
    """

    __slots__ = ('template_passwords', 'template_users', 'words')

    def __init__(self, words: frozenset[str], template_users: frozenset[str], template_passwords: frozenset[str]) -> None:
        """Take the three checked lists."""
        self.words = words
        self.template_users = template_users
        self.template_passwords = template_passwords

    def leaves(self, text: str, start: int, end: int) -> bool:
        """Tell whether a URL userinfo password is an example rather than a credential.

        The value must stand between `scheme://user:` and `@`. It is an example when the user is one
        of `template_users` and the value one of `template_passwords`, at any host, or when the host
        is an example host and the value is one of `words` or repeats the user name as ASCII
        lowercase letters. Every comparison is exact, so `PASSWORD` and `ADMIN:ADMIN` stay
        credentials. The user and the scheme are read backwards from the value, so the work is the
        length of the user, the scheme and the host.

        Args:
            text: The text holding the value.
            start: The offset of the value's first character.
            end: The offset just past the value.

        Returns:
            Whether the value is such an example.
        """
        user = self._user(text, start, end)
        if user is None:
            return False
        value = text[start:end]
        if user in self.template_users and value in self.template_passwords:
            return True
        found = _HOST.match(text, end + 1)
        host = found.group().lower().rstrip('.') if found is not None else ''
        if not _example_host(host):
            return False
        return value in self.words or (value == user and value.isascii() and value.isalpha() and value.islower())

    @staticmethod
    def _user(text: str, start: int, end: int) -> str | None:
        """Return the user of `scheme://user:` before the value, or None when the value stands elsewhere."""
        if start < 1 or text[start - 1] != ':' or not text.startswith('@', end):
            return None
        at = start - 1
        while at > 0 and text[at - 1] not in _USER_ENDS and not text[at - 1].isspace():
            at -= 1
        if at < 3 or not text.startswith('://', at - 3):
            return None
        scheme_end = at - 3
        cursor = scheme_end
        while cursor > 0 and text[cursor - 1] in _SCHEME_CHARACTERS:
            cursor -= 1
            if text[cursor].isalpha():
                return text[at : start - 1]
        return None

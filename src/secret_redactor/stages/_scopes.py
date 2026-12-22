"""Permission scopes that a token or an API key is granted, as their providers write them.

Providers name a scope as lowercase words joined by `:`, one of them the access it grants, as
`read:org`, `write:packages` or `chat:write` do, and a text that tells which scopes a token needs
writes the scope right after the naming word, so the readers of a named value meet it. Such a scope
names a permission, and it is no secret.
"""

import re

__all__ = ['is_scope']

_PART = re.compile(r'[a-z][a-z_]*[a-z]')
"""A part of a scope: lowercase ASCII letters and `_`, opening and ending with a letter."""
_ACCESS = frozenset(('read', 'write', 'manage', 'create', 'delete', 'update', 'view', 'edit', 'history'))
"""The access words of a scope; `admin` is none, because it is also the commonest user name."""
_SECRET_PART = re.compile(r'pass|pwd|secret|token|key|auth|cred|login')
"""A fragment that makes a part name a secret rather than a resource."""


def is_scope(text: str, start: int, end: int) -> bool:
    """Tell whether a value is a permission scope: two or three lowercase parts joined by `:`, one an access word.

    Each part holds lowercase ASCII letters and `_`, opens and ends with a letter and has two
    characters at least, no two parts are the same, one part is an access word (`read`, `write`,
    `manage`, `create`, `delete`, `update`, `view`, `edit`, `history`), no part holds a fragment
    that names a secret (`pass`, `pwd`, `secret`, `token`, `key`, `auth`, `cred`, `login`), and one
    `,` may end the value. So `read:org`, `chat:write` and `read:org,` are scopes, while
    `repo:status` and `admin:org` (no access word), `read:read` (a repeated part),
    `read:sunshine1` (a digit) and `root:toor` are none.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the value is such a scope.
    """
    value = text[start:end].removesuffix(',')
    parts = value.split(':')
    return (
        2 <= len(parts) <= 3
        and all(_PART.fullmatch(part) for part in parts)
        and len(set(parts)) == len(parts)
        and any(part in _ACCESS for part in parts)
        and not any(_SECRET_PART.search(part) for part in parts)
    )

"""The endings of the host names that cloud services give endpoints which admit no caller by the host alone."""

import re
from collections.abc import Collection
from collections.abc import Iterable
from functools import cache

from secret_redactor.errors import ConfigurationError

__all__ = ['DEFAULT_ENDPOINT_SUFFIXES', 'REGION_LABEL', 'endpoint_pattern', 'endpoint_suffixes_setting']

REGION_LABEL = '<region>'
"""The label of an entry that stands for one AWS Region label, such as `us-east-1`."""

DEFAULT_ENDPOINT_SUFFIXES: frozenset[str] = frozenset(
    {
        '.rds.amazonaws.com',
        '.cache.amazonaws.com',
        '.aoss.amazonaws.com',
        '.redshift.amazonaws.com',
        '.docdb.amazonaws.com',
        '.neptune.amazonaws.com',
        '.kafka.<region>.amazonaws.com',
        '.iot.<region>.amazonaws.com',
        '.database.windows.net',
        '.servicebus.windows.net',
        '.postgres.database.azure.com',
        '.mysql.database.azure.com',
        '.mongodb.net',
        '.cluster.local',
    }
)
"""The endings of the endpoint hosts of database, cache, search, broker, device and queue services.

Each service documents its endpoint host in this form and asks every client for a credential, or
answers only inside a private network, so the host alone lets no caller in. Hosts of services whose
endpoint can admit an anonymous caller, such as an API gateway stage, a load balancer, a storage
bucket or a static website, are not listed.
"""

_LABEL = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
_ENTRY = re.compile(rf'(?:\.(?:{_LABEL}|{re.escape(REGION_LABEL)}))*\.[a-z]{{2,63}}', re.ASCII)
_AWS_REGION = r'[a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-[0-9]'


def endpoint_suffixes_setting(suffixes: Collection[str]) -> frozenset[str]:
    """Check an endpoint-suffix setting.

    The setting is a collection of host endings, each a `.` and then lowercase labels joined by `.`,
    the last of 2 to 63 letters, as in `['.rds.amazonaws.com', '.kafka.<region>.amazonaws.com']`; a
    label written `<region>` stands for one AWS Region label. A single string is refused rather than
    read as its characters.

    Returns:
        The endings as a frozen set.

    Raises:
        ConfigurationError: When the setting is a single string or a value that cannot be iterated,
            or an entry is not a string of that form.
    """
    if isinstance(suffixes, str) or not isinstance(suffixes, Iterable):
        raise ConfigurationError('endpoint_suffixes must be a collection of host endings, such as a list')
    checked = frozenset(suffixes)
    if any(not isinstance(suffix, str) or _ENTRY.fullmatch(suffix) is None for suffix in checked):
        raise ConfigurationError("endpoint_suffixes entries must be a '.' and lowercase labels, as '.rds.amazonaws.com'")
    return checked


@cache
def endpoint_pattern(suffixes: frozenset[str]) -> re.Pattern[str] | None:
    """Return the pattern that finds a listed ending at the end of a host name.

    Returns:
        The pattern, searched in a host name, or None when no ending is listed.
    """
    if not suffixes:
        return None
    endings = sorted(re.escape(suffix).replace(re.escape(REGION_LABEL), _AWS_REGION) for suffix in suffixes)
    return re.compile(rf'(?:{"|".join(endings)})\Z', re.ASCII)

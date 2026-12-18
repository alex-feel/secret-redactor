"""How a setting name, such as `DB_PASSWORD` or `dbPassword`, names a secret or a public verification record.

`KeyValues` reports the value of an assignment whose name names a secret, and the whole-value rules
keep such a name out of their findings; both read the name the same way, through the naming words
they are given (`secret_name_kind`). `Entropy` and the `Allowlist` read the name of a public
verification record, such as `example-site-verification`, the same way, through the record endings
of those words (`record_minimum`).
"""

import re

from secret_redactor._types import Kind
from secret_redactor.stages._naming_words import NamingWords

__all__ = ['name_components', 'record_minimum', 'secret_name_kind']

_COMPONENT = re.compile(r'[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+', re.ASCII)
"""One component of a name: a run of lowercase letters with an optional capital before it, a run of
capitals that is not the capital of the next component, or a run of digits."""

_TRAILING_WORD = 'key'
"""The word that names a secret only as the last component of a name, after another one, with the kind `secret`."""

_GLUED_WORD = 'password'
"""The identifier word that names a secret also at the end of a longer component, as in `PGPASSWORD` or `dbpassword`.

No other identifier word is read this way, because `pass`, `key` and `auth` end ordinary words such
as `bypass`, `monkey` and `oauth`, and `passwd` ends `NOPASSWD` of a sudoers line.
"""


def name_components(name: str) -> list[str]:
    """Split a setting name into its lowercase components.

    The name splits at `_`, `-` and `.` and between camelCase words, so `db.password`,
    `DB_PASSWORD`, `dbPassword` and `APIKey` split into `db password`, `db password`, `db password`
    and `api key`.

    Args:
        name: The name.

    Returns:
        The components, lowercased, left to right.
    """
    return [match.group().lower() for match in _COMPONENT.finditer(name)]


def secret_name_kind(naming_words: NamingWords, name: str) -> str | None:
    """Return the kind a setting name names, when it names a secret.

    A name names a secret when one of its components is an identifier word, when two adjacent
    components form a naming-word form or join into an identifier word, when `key` is its last
    component after another one, or when a longer component ends in `password` and the naming
    words list `password` as an identifier word, as `PGPASSWORD` and `dbpassword` do; such a
    component takes the kind of the identifier word `password`, and the bare word `password` is
    read as the identifier word it is. The kind is
    the kind of the last naming word in the name, the longer match first.

    Args:
        naming_words: The naming words whose identifier words and forms qualify a name.
        name: The name, such as `DB_PASSWORD`.

    Returns:
        The kind of the last naming word in the name, or `None` when the name names no secret.
    """
    components = name_components(name)
    last = len(components) - 1
    found: str | None = None
    for index, component in enumerate(components):
        if index > 0:
            pair = components[index - 1 : index + 1]
            if pair[1] != _TRAILING_WORD or index == last:
                if ' '.join(pair) in naming_words.kinds:
                    found = naming_words.kinds[' '.join(pair)]
                    continue
                if ''.join(pair) in naming_words.identifiers:
                    found = naming_words.identifiers[''.join(pair)]
                    continue
        if component == _TRAILING_WORD:
            if index == last and index > 0:
                found = Kind.SECRET
        elif component in naming_words.identifiers:
            found = naming_words.identifiers[component]
        elif _GLUED_WORD in naming_words.identifiers and component.endswith(_GLUED_WORD):
            found = naming_words.identifiers[_GLUED_WORD]
    return found


def record_minimum(naming_words: NamingWords, name: str) -> int | None:
    """Return the fewest characters of the value of a public verification record a setting name names.

    A name names such a record when it names no secret (`secret_name_kind`) and its last components
    (`name_components`) are the words of a record ending of the naming words, compared one for one,
    so the ending `site verification` matches `site-verification`, `EXAMPLE_SITE_VERIFICATION` and
    `exampleSiteVerification`, and neither `site-verification-id` nor `siteverification`. When two
    endings match, the longer one decides; two endings of one length cannot both end one name.

    Args:
        naming_words: The naming words whose record endings, identifier words and forms qualify a name.
        name: The name, such as `example-site-verification`.

    Returns:
        The minimum of the longest matching ending, or `None` when the name names a secret or matches
        no ending.
    """
    if not naming_words.records:
        return None
    components = name_components(name)
    best: tuple[int, int] | None = None
    for ending, minimum in naming_words.records.items():
        words = ending.split(' ')
        if len(words) <= len(components) and components[-len(words) :] == words and (best is None or len(words) > best[0]):
            best = (len(words), minimum)
    if best is None or secret_name_kind(naming_words, name) is not None:
        return None
    return best[1]

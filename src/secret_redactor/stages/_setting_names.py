"""How a setting name, such as `DB_PASSWORD` or `dbPassword`, names a secret or a public verification record.

`KeyValues` reports the value of an assignment whose name names a secret, and the whole-value rules
keep such a name out of their findings; both read the name the same way, through the naming words
they are given (`secret_name_kind`). `Entropy` and the `Allowlist` read the name of a public
verification record, such as `example-site-verification`, the same way, through the record endings
of those words (`record_minimum`). A name that ends in a plain ending of those words, such as
`nextPageToken`, names no secret whatever naming word it holds (`plain_ending`), and under it, as
under a name that names a secret, a finding is the value alone (`names_value_alone`,
`parameter_names_secret`); so it is under a name whose last two components are a word of those
words' `keys` and `key`, such as `public_key` or `AUTH_PUBLIC_KEY`, which names no secret either,
whatever naming word it holds.
"""

import re

from secret_redactor._types import Kind
from secret_redactor.stages._naming_words import NamingWords

__all__ = [
    'ends_in_key_word',
    'name_components',
    'names_value_alone',
    'parameter_names_secret',
    'plain_ending',
    'record_minimum',
    'secret_name_kind',
]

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

_PARAMETER_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_.-]*(?==)', re.ASCII)
"""The name of a connection-string parameter: a letter or `_`, then letters, digits, `_`, `.` and `-`, before a glued `=`."""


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
    the kind of the last naming word in the name, the longer match first. A name whose last
    components are the words of a plain ending of the naming words (`plain_ending`), or whose last
    two components are a word of the naming words' `keys` and `key`, names no secret, whatever
    naming word it holds, so `PublicKeyToken`, `nextPageToken`, `foreign_key` and
    `AUTH_PUBLIC_KEY` name none.

    Args:
        naming_words: The naming words whose identifier words and forms qualify a name.
        name: The name, such as `DB_PASSWORD`.

    Returns:
        The kind of the last naming word in the name, or `None` when the name names no secret.
    """
    components = name_components(name)
    if _ends_in_key_word(naming_words, components) or _plain_ending(naming_words, components) is not None:
        return None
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


def _ends_in_key_word(naming_words: NamingWords, components: list[str]) -> bool:
    """Tell whether the last two components of a name are a word of the naming words' `keys` and `key`, as in `foreign_key`.

    Returns:
        Whether the name ends in such a pair.
    """
    return len(components) > 1 and components[-1] == _TRAILING_WORD and components[-2] in naming_words.keys


def _plain_ending(naming_words: NamingWords, components: list[str]) -> str | None:
    """Return the longest plain ending of the naming words whose words are the last components of a name.

    Returns:
        The ending, or `None` when no plain ending ends the name.
    """
    best: str | None = None
    for ending in naming_words.plain:
        words = ending.split(' ')
        if len(words) <= len(components) and components[-len(words) :] == words and (best is None or len(ending) > len(best)):
            best = ending
    return best


def plain_ending(naming_words: NamingWords, name: str) -> str | None:
    """Return the plain ending of the naming words that ends a setting name.

    The last components of the name (`name_components`) are compared one for one with the words of
    each plain ending, so the ending `next page token` matches `nextPageToken`, `next_page_token`
    and `NEXT-PAGE-TOKEN`, and neither `nextPageTokenTtl` nor `nextpagetoken`. When two endings
    match, the longer one is returned.

    Args:
        naming_words: The naming words whose plain endings are compared.
        name: The name, such as `nextPageToken`.

    Returns:
        The matching ending, or `None` when none ends the name.
    """
    return _plain_ending(naming_words, name_components(name))


def ends_in_key_word(naming_words: NamingWords, name: str) -> bool:
    """Tell whether a setting name ends in a word of the naming words' `keys` and `key`.

    The last two components of the name (`name_components`) are compared with the key words and
    with `key`, so `public_key`, `publicKey` and `AUTH_PUBLIC_KEY` end in such a pair, and neither
    `publicKeyId` nor `primary_key` does.

    Args:
        naming_words: The naming words whose key words are compared.
        name: The name, such as `public_key`.

    Returns:
        Whether the name ends in such a pair.
    """
    return _ends_in_key_word(naming_words, name_components(name))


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


def names_value_alone(naming_words: NamingWords, name: str) -> bool:
    """Tell whether a setting name names a secret, ends in a plain ending or ends in a key word and `key`.

    Under such a name a finding is the value alone and the name stays outside it: `Entropy` reports
    the value of a passing whole candidate, an option's inner name starts an assignment of its own
    (`_assignments.option_inner_name`), and a connection string splits at a `;` before it
    (`parameter_names_secret`). A name whose last two components are a word of the naming words'
    `keys` and `key`, such as `public_key`, `PARTITION_KEY` or `TOKEN_PUBLIC_KEY`, names no secret,
    whatever naming word it holds (`secret_name_kind`), so `KeyValues` leaves its value, but it
    still names that value alone, so where another stage reports the value, as `Entropy` does a
    random one, the name stays visible.

    Args:
        naming_words: The naming words whose identifier words, forms, plain endings and key words qualify a name.
        name: The name, such as `DB_PASSWORD`, `nextPageToken` or `public_key`.

    Returns:
        Whether the name names a secret (`secret_name_kind`), ends in a plain ending (`plain_ending`)
        or ends in a word of the naming words' `keys` and `key`.
    """
    components = name_components(name)
    return (
        _ends_in_key_word(naming_words, components)
        or secret_name_kind(naming_words, name) is not None
        or _plain_ending(naming_words, components) is not None
    )


def parameter_names_secret(naming_words: NamingWords, text: str, start: int) -> bool:
    """Tell whether the connection-string parameter whose name starts at an offset names a secret, a plain value or a key.

    The name is the run that `_PARAMETER_NAME` matches before a glued `=`, as `Password` in
    `Password=...` and `NextToken` in `NextToken=...`.

    Args:
        naming_words: The naming words whose identifier words, forms, plain endings and key words qualify a name.
        text: The text.
        start: The offset where the parameter name starts.

    Returns:
        Whether a name stands there and names its value alone (`names_value_alone`).
    """
    name = _PARAMETER_NAME.match(text, start)
    return name is not None and names_value_alone(naming_words, name.group())

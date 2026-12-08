"""The stage that finds values assigned to names that name a secret, such as `DB_PASSWORD=...`."""

import re

from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages._anchors import in_cut_token
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._positions import assignments
from secret_redactor.stages._text import TextView

__all__ = ['KeyValues', 'name_components', 'secret_name_kind']

_COMPONENT = re.compile(r'[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+', re.ASCII)
"""One component of a name: a run of lowercase letters with an optional capital before it, a run of
capitals that is not the capital of the next component, or a run of digits."""

_TRAILING_WORD = 'key'
"""The word that names a secret only as the last component of a name, after another one, with the kind `secret`."""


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
    components form a naming-word form or join into an identifier word, or when `key` is its last
    component after another one. The kind is the kind of the last naming word in the name, the
    longer match first.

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
    return found


class KeyValues:
    """Finds values assigned to names that name a secret.

    The forms are `NAME=VALUE` (which covers `export NAME=VALUE` and `.env` lines), `NAME: VALUE`,
    `NAME := VALUE` and JSON-like `"name": "value"`. A name names a secret when one of its components
    is an identifier word of the naming words (`password`, `pass`, `token`, `secret`, ...), when two
    adjacent components form a naming-word form (`API_KEY`, `SECRET_ACCESS_KEY`) or join into an
    identifier word (`api_key` as `apikey`), and `key` counts only as the last component after another
    one, as in `API_KEY` or `SECRET_KEY`. The value follows the shared value end, or the
    connection-string one for a connection-string parameter, and must pass the shared value-shape
    test. The kind is the kind of the last naming word in the name, the longer match first: an
    identifier word names the kind it is listed under, a two-component form the kind of the form, and
    `key` on its own the kind `secret`. So `SECRET_ACCESS_KEY` is an API key, `DB_PASS` a password and
    `SECRET_KEY` a secret.

    Attributes:
        name: The stage name, `key-values`.
        placeholder: The placeholder form whose placeholders are hard delimiters.
        min_length: The shortest value reported.
        naming_words: The naming words whose identifier words and forms qualify a name.
    """

    name = 'key-values'

    def __init__(
        self,
        *,
        naming_words: NamingWords | None = None,
        min_length: int = 6,
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
    ) -> None:
        """Set the stage up.

        Args:
            naming_words: The naming words; the built-in English and Russian words when omitted.
            min_length: The shortest value reported. Six characters keep out the short settings,
                flags and switches that configuration assigns to secret-named keys, such as `on`,
                `0600` or `auto`, while a real credential is longer.
            placeholder: The placeholder form the redactor uses.

        Raises:
            ConfigurationError: When `min_length` is below 1.
        """
        if min_length < 1:
            raise ConfigurationError('min_length must be at least 1')
        self.naming_words = NamingWords.builtin() if naming_words is None else naming_words
        self.min_length = min_length
        self.placeholder = placeholder

    def name_kind(self, name: str) -> str | None:
        """Return the kind a setting name names, when it names a secret.

        Args:
            name: The name, such as `DB_PASSWORD`.

        Returns:
            The kind of the last naming word in the name, or `None` when the name names no secret.
        """
        return secret_name_kind(self.naming_words, name)

    def detect(self, text: str, /) -> list[Span]:
        """Find the values assigned to secret names in a text.

        Args:
            text: The text to search.

        Returns:
            One span per value, sorted by the start of its name.
        """
        view = TextView(text, self.placeholder)
        spans: list[Span] = []
        for assignment in assignments(view):
            name_start, name_end = assignment.name
            start, end = assignment.value
            if in_cut_token(view, name_start):
                continue
            kind = self.name_kind(text[name_start:name_end])
            if kind is not None and view.is_value_shaped(start, end, min_length=self.min_length):
                spans.append(Span(start, end, kind))
        return spans

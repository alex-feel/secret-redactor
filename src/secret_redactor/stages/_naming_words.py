"""The naming words: the words people write right before a secret, as data.

A naming-word file is TOML with up to four tables. `[kinds]` maps each kind word to the exact forms
that name it, `[pairs]` lists the words before a user name and its password, `[connectors]` lists
the words that may stand between a naming word and an unquoted value, and `[identifiers]` maps each
kind word to the words that make a setting name name a secret of that kind. `[pairs]` and
`[connectors]` each hold one array, `words`. The built-in English and Russian files ship in
`data/naming_words/`.
"""

import os
import re
import tomllib
from collections.abc import Iterable
from collections.abc import Mapping
from importlib.resources import files
from types import MappingProxyType
from typing import Self

from secret_redactor._types import KIND_GRAMMAR
from secret_redactor.errors import ConfigurationError

__all__ = ['NamingWords']

_KIND = re.compile(KIND_GRAMMAR, re.ASCII)
_BUILTIN_FILES = ('en.toml', 'ru.toml')
_KIND_TABLES = ('kinds', 'identifiers')
_WORD_TABLES = ('pairs', 'connectors')


def _normal(word: object, table: str) -> str:
    if not isinstance(word, str) or not word.split():
        raise ConfigurationError(f'every entry of [{table}] must be a non-empty word')
    return ' '.join(word.split()).lower()


def _words(words: object, table: str) -> frozenset[str]:
    if isinstance(words, str) or not isinstance(words, Iterable):
        raise ConfigurationError(f'[{table}] must list its words in an array')
    return frozenset(_normal(word, table) for word in words)


def _kinds(table: Mapping[str, Iterable[str]], name: str, what: str) -> Mapping[str, str]:
    """Map each word of a table keyed by kind to its kind.

    Returns:
        Each word, lowercased, with the kind that lists it.

    Raises:
        ConfigurationError: When a kind is not one or more lowercase ASCII words, a word is not a
            non-empty string, or one word is listed under two kinds.
    """
    words: dict[str, str] = {}
    for kind, kind_words in table.items():
        if not isinstance(kind, str) or not _KIND.fullmatch(kind):
            raise ConfigurationError(f'every kind of [{name}] must be one or more lowercase ASCII words')
        for word in _words(kind_words, name):
            if words.setdefault(word, kind) != kind:
                raise ConfigurationError(f'the {what} {word!r} names two kinds')
    return MappingProxyType(words)


def _by_kind(tables: Iterable[Mapping[str, str]]) -> dict[str, list[str]]:
    """Group the words of several word-to-kind tables by kind.

    Returns:
        Each kind with every word the tables give it, in the order met.
    """
    grouped: dict[str, list[str]] = {}
    for table in tables:
        for word, kind in table.items():
            grouped.setdefault(kind, []).append(word)
    return grouped


class NamingWords:
    """The words the keyword and key-value rules look for, with the kind each word names.

    Every form and word is stored lowercased, with each run of whitespace between its words collapsed
    to one space, so two sets that list `Access  Token` and `access token` hold the same form. In
    running text, the rules match a form, a pair word or a connector without regard to case, and one
    of several words, such as the form `access token` or the connector `set to`, only where its
    words stand one space apart: `access  token`, with two spaces or a tab, does not match. A setting
    name is read by its components instead (`secret_name_kind`): a form of two words matches two
    adjacent components, and a form whose second word is `key` only at the end of the name, so the
    form `api key` makes `API_KEY`, `api-key` and `apiKey` name an API key and leaves `API_KEY_ID`,
    while a form of three or more words matches no setting name. A form names exactly one
    kind, and so does an identifier word.

    Attributes:
        kinds: Each naming-word form, lowercased, with the kind it names.
        pairs: The words before a user name and its password, such as `creds`.
        connectors: The words that may stand between a naming word and an unquoted value, such as `is`.
        identifiers: Each word that makes a setting name such as `DB_PASSWORD` name a secret,
            lowercased, with the kind it names.
    """

    __slots__ = ('connectors', 'identifiers', 'kinds', 'pairs')

    def __init__(
        self,
        *,
        kinds: Mapping[str, Iterable[str]] | None = None,
        pairs: Iterable[str] = (),
        connectors: Iterable[str] = (),
        identifiers: Mapping[str, Iterable[str]] | None = None,
    ) -> None:
        """Build a set of naming words.

        A kind that is not one or more lowercase ASCII words separated by single spaces, a word that is
        empty or not a string, and a form or an identifier word that names two kinds raise
        `ConfigurationError`.

        Args:
            kinds: Each kind word with the forms that name it.
            pairs: The pair words.
            connectors: The connector words.
            identifiers: Each kind word with the identifier words of that kind.
        """
        self.kinds = _kinds(kinds or {}, 'kinds', 'naming word')
        self.pairs = _words(pairs, 'pairs')
        self.connectors = _words(connectors, 'connectors')
        self.identifiers = _kinds(identifiers or {}, 'identifiers', 'identifier word')

    @classmethod
    def builtin(cls) -> Self:
        """Return the built-in English and Russian naming words.

        Returns:
            The merged contents of the built-in files.
        """
        directory = files('secret_redactor') / 'data' / 'naming_words'
        loaded = [cls._parse(tomllib.loads((directory / name).read_text(encoding='utf-8')), name) for name in _BUILTIN_FILES]
        return loaded[0].merged(*loaded[1:])

    @classmethod
    def from_toml(cls, path: str | os.PathLike[str]) -> Self:
        """Read naming words from a TOML file.

        Args:
            path: The file, in the format of the built-in files.

        Returns:
            The words the file lists.

        Raises:
            ConfigurationError: When the file is not valid TOML, a file that is not UTF-8 included, or
                does not follow the format.
        """
        with open(path, 'rb') as file:
            try:
                data = tomllib.load(file)
            except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
                raise ConfigurationError(f'{os.fspath(path)} is not valid TOML: {error}') from error
        return cls._parse(data, os.fspath(path))

    @classmethod
    def _parse(cls, data: Mapping[str, object], source: str) -> Self:
        unknown = sorted(set(data) - {*_KIND_TABLES, *_WORD_TABLES})
        if unknown:
            raise ConfigurationError(f'{source} holds tables a naming-word file does not have: {", ".join(unknown)}')
        tables: dict[str, Mapping[str, object]] = {}
        for name in (*_KIND_TABLES, *_WORD_TABLES):
            table = data.get(name, {})
            if not isinstance(table, Mapping):
                raise ConfigurationError(f'[{name}] in {source} must be a table')
            if name in _WORD_TABLES and set(table) - {'words'}:
                raise ConfigurationError(f'[{name}] in {source} may hold only the array `words`')
            tables[name] = table
        return cls(
            kinds={str(kind): cls._array(forms, 'kinds') for kind, forms in tables['kinds'].items()},
            pairs=cls._array(tables['pairs'].get('words', []), 'pairs'),
            connectors=cls._array(tables['connectors'].get('words', []), 'connectors'),
            identifiers={str(kind): cls._array(words, 'identifiers') for kind, words in tables['identifiers'].items()},
        )

    @staticmethod
    def _array(value: object, table: str) -> list[str]:
        if not isinstance(value, list):
            raise ConfigurationError(f'[{table}] must list its words in an array')
        return [_normal(word, table) for word in value]

    def merged(self, *others: Self) -> Self:
        """Return these words together with the words of other sets.

        Args:
            *others: The sets to add, such as one read with `from_toml` for another language.

        Returns:
            A set holding every form, pair word, connector and identifier word of all the sets; sets
            that give one form or one identifier word two kinds raise `ConfigurationError`.
        """
        everything = (self, *others)
        return type(self)(
            kinds=_by_kind(words.kinds for words in everything),
            pairs=frozenset().union(*(words.pairs for words in everything)),
            connectors=frozenset().union(*(words.connectors for words in everything)),
            identifiers=_by_kind(words.identifiers for words in everything),
        )

    def __eq__(self, other: object) -> bool:
        """Compare two sets of naming words by their contents.

        Returns:
            Whether both sets hold the same words with the same kinds.
        """
        if not isinstance(other, NamingWords):
            return NotImplemented
        return (self.kinds, self.pairs, self.connectors, self.identifiers) == (
            other.kinds,
            other.pairs,
            other.connectors,
            other.identifiers,
        )

    def __hash__(self) -> int:
        """Hash the contents, consistently with equality.

        Returns:
            The hash.
        """
        return hash((frozenset(self.kinds.items()), self.pairs, self.connectors, frozenset(self.identifiers.items())))

    def __repr__(self) -> str:
        """Describe the set by its size.

        Returns:
            The number of forms, pair words, connectors and identifier words.
        """
        return (
            f'NamingWords({len(self.kinds)} forms, {len(self.pairs)} pair words, '
            f'{len(self.connectors)} connectors, {len(self.identifiers)} identifier words)'
        )

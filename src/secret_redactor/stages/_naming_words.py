"""The naming words: the words people write right before a secret, as data.

A naming-word file is TOML with up to four tables. `[kinds]` maps each kind word to the exact forms
that name it, `[pairs]` lists the words before a user name and its password, `[connectors]` lists
the words that may stand between a naming word and an unquoted value, and `[identifiers]` lists the
words that make a setting name name a secret. Every table but `[kinds]` holds one array, `words`.
The built-in English and Russian files ship in `data/naming_words/`.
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
from secret_redactor._types import Kind
from secret_redactor.errors import ConfigurationError

__all__ = ['NamingWords']

_KIND = re.compile(KIND_GRAMMAR, re.ASCII)
_BUILTIN_FILES = ('en.toml', 'ru.toml')
_WORD_TABLES = ('pairs', 'connectors', 'identifiers')


def _normal(word: object, table: str) -> str:
    if not isinstance(word, str) or not word.split():
        raise ConfigurationError(f'every entry of [{table}] must be a non-empty word')
    return ' '.join(word.split()).lower()


def _words(words: object, table: str) -> frozenset[str]:
    if isinstance(words, str) or not isinstance(words, Iterable):
        raise ConfigurationError(f'[{table}] must list its words in an array')
    return frozenset(_normal(word, table) for word in words)


class NamingWords:
    """The words the keyword and key-value rules look for, with the kind each word names.

    Words are compared without regard to case or to the amount of whitespace between the words of a
    form. A form names exactly one kind.

    Attributes:
        kinds: Each naming-word form, lowercased, with the kind it names.
        pairs: The words before a user name and its password, such as `creds`.
        connectors: The words that may stand between a naming word and an unquoted value, such as `is`.
        identifiers: The words that make a setting name such as `DB_PASSWORD` name a secret.
    """

    __slots__ = ('connectors', 'identifiers', 'kinds', 'pairs')

    def __init__(
        self,
        *,
        kinds: Mapping[str, Iterable[str]] | None = None,
        pairs: Iterable[str] = (),
        connectors: Iterable[str] = (),
        identifiers: Iterable[str] = (),
    ) -> None:
        """Build a set of naming words.

        Args:
            kinds: Each kind word with the forms that name it.
            pairs: The pair words.
            connectors: The connector words.
            identifiers: The identifier words.

        Raises:
            ConfigurationError: When a kind is not one or more lowercase ASCII words separated by single
                spaces, when a word is empty or not a string, or when one form names two kinds.
        """
        forms: dict[str, str] = {}
        for kind, kind_forms in (kinds or {}).items():
            if not isinstance(kind, str) or not _KIND.fullmatch(kind):
                raise ConfigurationError('every kind of [kinds] must be one or more lowercase ASCII words')
            for form in _words(kind_forms, 'kinds'):
                if forms.setdefault(form, kind) != kind:
                    raise ConfigurationError(f'the naming word {form!r} names two kinds')
        self.kinds: Mapping[str, str] = MappingProxyType(forms)
        self.pairs = _words(pairs, 'pairs')
        self.connectors = _words(connectors, 'connectors')
        self.identifiers = _words(identifiers, 'identifiers')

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
            ConfigurationError: When the file is not valid TOML or does not follow the format.
        """
        with open(path, 'rb') as file:
            try:
                data = tomllib.load(file)
            except tomllib.TOMLDecodeError as error:
                raise ConfigurationError(f'{os.fspath(path)} is not valid TOML: {error}') from error
        return cls._parse(data, os.fspath(path))

    @classmethod
    def _parse(cls, data: Mapping[str, object], source: str) -> Self:
        unknown = sorted(set(data) - {'kinds', *_WORD_TABLES})
        if unknown:
            raise ConfigurationError(f'{source} holds tables a naming-word file does not have: {", ".join(unknown)}')
        tables: dict[str, Mapping[str, object]] = {}
        for name in ('kinds', *_WORD_TABLES):
            table = data.get(name, {})
            if not isinstance(table, Mapping):
                raise ConfigurationError(f'[{name}] in {source} must be a table')
            if name != 'kinds' and set(table) - {'words'}:
                raise ConfigurationError(f'[{name}] in {source} may hold only the array `words`')
            tables[name] = table
        kinds = {str(kind): cls._array(forms, 'kinds') for kind, forms in tables['kinds'].items()}
        return cls(
            kinds=kinds,
            pairs=cls._array(tables['pairs'].get('words', []), 'pairs'),
            connectors=cls._array(tables['connectors'].get('words', []), 'connectors'),
            identifiers=cls._array(tables['identifiers'].get('words', []), 'identifiers'),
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
            A set holding every form, pair word, connector and identifier word of all the sets.
        """
        kinds: dict[str, list[str]] = {}
        for words in (self, *others):
            for form, kind in words.kinds.items():
                kinds.setdefault(kind, []).append(form)
        everything = (self, *others)
        return type(self)(
            kinds=kinds,
            pairs=frozenset().union(*(words.pairs for words in everything)),
            connectors=frozenset().union(*(words.connectors for words in everything)),
            identifiers=frozenset().union(*(words.identifiers for words in everything)),
        )

    def identifier_kind(self, word: str) -> str:
        """Return the kind an identifier word names: the kind `kinds` gives it, else the fallback.

        Args:
            word: An identifier word or a naming-word form, in any case.

        Returns:
            The kind of the word in `kinds`, or `secret` when no kind lists it.
        """
        return self.kinds.get(' '.join(word.split()).lower(), Kind.SECRET)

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
        return hash((frozenset(self.kinds.items()), self.pairs, self.connectors, self.identifiers))

    def __repr__(self) -> str:
        """Describe the set by its size.

        Returns:
            The number of forms, pair words, connectors and identifier words.
        """
        return (
            f'NamingWords({len(self.kinds)} forms, {len(self.pairs)} pair words, '
            f'{len(self.connectors)} connectors, {len(self.identifiers)} identifier words)'
        )

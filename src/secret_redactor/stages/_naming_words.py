"""The naming words: the words people write right before a secret, as data.

A naming-word file is TOML with up to twelve tables. `[kinds]` maps each kind word to the exact forms
that name it, `[pairs]` lists the words before a user name and its password, `[connectors]` lists
the words that may stand between a naming word and an unquoted value, and `[identifiers]` maps each
kind word to the words that make a setting name name a secret of that kind. `[labels]` lists the
words that name the quoted value right after them as something other than a secret, such as
`username`. `[plain]` lists the endings that make a setting name name no secret although it holds
a naming word, such as `next page token`. `[keys]` lists the words that make a key no secret right
before the last component `key` of a setting name or the bare naming word `key`, such as `foreign`,
and `[types]` the type and literal words a value under a name that names a secret only through
`key` is left as, such as `string`. `[commands]` lists the forms of `[kinds]` that are also names of
shell commands, such as `pwd`, after which a quoted value that holds a blank is read only right
after the form.
`[pairs]`, `[connectors]`, `[labels]`, `[plain]`, `[keys]`, `[types]` and `[commands]` each
hold one array, `words`. `[records]` maps each ending of the name of a public verification record,
such as `site verification`, to the fewest characters of its value. `[digests]` holds the arrays
of `DigestWords`, the words that say a hex id assigned under a name is a digest. `[fields]` maps
each first field of a setting written as two fields, such as `key` in `Key=Name,Value=web-01`, to
the fields that hold its value, such as `value`; the first field's own name names no secret. The
built-in English and Russian files ship in `data/naming_words/`.
"""

import os
import re
import tomllib
from collections.abc import Iterable
from collections.abc import Mapping
from dataclasses import dataclass
from dataclasses import fields
from importlib.resources import files
from types import MappingProxyType
from typing import Self

from secret_redactor._types import KIND_GRAMMAR
from secret_redactor.errors import ConfigurationError

__all__ = ['DigestWords', 'NamingWords']

_KIND = re.compile(KIND_GRAMMAR, re.ASCII)
_BUILTIN_FILES = ('en.toml', 'ru.toml')
_KIND_TABLES = ('kinds', 'identifiers')
_PLAIN_TABLE = 'plain'
_KEYS_TABLE = 'keys'
_TYPES_TABLE = 'types'
_COMMANDS_TABLE = 'commands'
_WORD_TABLES = ('pairs', 'connectors', 'labels', _PLAIN_TABLE, _KEYS_TABLE, _TYPES_TABLE, _COMMANDS_TABLE)
_RECORD_TABLE = 'records'
_DIGEST_TABLE = 'digests'
_FIELD_TABLE = 'fields'
_FIELD_NAME = re.compile(r'[a-z_][a-z0-9_-]*', re.ASCII)


@dataclass(frozen=True, slots=True)
class DigestWords:
    """The words that say whether a hex id of 32, 40 or 64 digits assigned under a name is a digest.

    A word of `words`, `hashed` or `material` is compared with one lowercase component of the name
    (`name_components`), so an entry that is not one component, such as `content hash` or `sha256`,
    matches no name. A `joined` word is compared with the last two components joined, so a word a
    name splits in two, such as `md5`, belongs there. A `proof` field is looked for in the text as
    a whole name, as it is stored, in lowercase.

    Attributes:
        words: The last word of letters of a name that says the value is a digest, as `sha` in
            `sha256` and `head_sha` or `commit` in `git_commit`; digits after a word are no word.
        joined: The last two components of a name joined, as `etag` for `ETag` and `md5`.
        hashed: The component right before a last `hash` that names what was hashed, as `commit` in
            `commit_hash`; `hash` after any other word gives no mark.
        material: The components that make a name hold key material, a signature or the derivative
            of a credential, as `key`, `signature` and `user`; one in the name, or in the label whose
            value is the assignment, keeps the value unmarked.
        proof: The fields beside which a name that is `hash` alone is a proof rather than a digest,
            as `auth_date` in the group of lines that holds it.
    """

    words: frozenset[str] = frozenset()
    joined: frozenset[str] = frozenset()
    hashed: frozenset[str] = frozenset()
    material: frozenset[str] = frozenset()
    proof: frozenset[str] = frozenset()


_DIGEST_ARRAYS = tuple(field.name for field in fields(DigestWords))


def _digests(table: Mapping[str, object]) -> DigestWords:
    """Read the arrays of a `[digests]` table.

    Returns:
        The words, lowercased, with each run of whitespace collapsed to one space.

    Raises:
        ConfigurationError: When the table holds a key that is not one of its arrays, an array is not
            a list or a word is not a non-empty string.
    """
    unknown = sorted(set(table) - set(_DIGEST_ARRAYS))
    if unknown:
        raise ConfigurationError(f'[{_DIGEST_TABLE}] may hold only the arrays {", ".join(_DIGEST_ARRAYS)}')
    return DigestWords(**{name: _words(table.get(name, ()), _DIGEST_TABLE) for name in _DIGEST_ARRAYS})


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


def _field_name(name: object) -> str:
    if not isinstance(name, str) or _FIELD_NAME.fullmatch(name.lower()) is None:
        raise ConfigurationError(
            f'every field of [{_FIELD_TABLE}] must be a field name of ASCII letters, digits, `_` and `-`'
            ' that opens with an ASCII letter or `_`'
        )
    return name.lower()


def _fields(pairs: Iterable[tuple[object, object]]) -> Mapping[str, frozenset[str]]:
    """Map each first field of a pair to the fields that hold its value.

    Returns:
        Each first field name, lowercased, with every second field name given for it, lowercased.

    Raises:
        ConfigurationError: When a field name is not one run of ASCII letters, digits, `_` and `-`
            that opens with a letter or `_`, or the second fields are not listed in an array.
    """
    fields: dict[str, set[str]] = {}
    for head, second in pairs:
        if isinstance(second, str) or not isinstance(second, Iterable):
            raise ConfigurationError(f'[{_FIELD_TABLE}] must list the second fields of each first field in an array')
        fields.setdefault(_field_name(head), set()).update(_field_name(name) for name in second)
    return MappingProxyType({head: frozenset(second) for head, second in fields.items()})


def _records(pairs: Iterable[tuple[object, object]]) -> Mapping[str, int]:
    """Map each record ending to the fewest characters of its value.

    Returns:
        Each ending, normalized as a form is, with its minimum.

    Raises:
        ConfigurationError: When an ending is not a non-empty word, a minimum is not a whole number of
            at least 1 (a boolean is none), or one ending is given two minimums.
    """
    records: dict[str, int] = {}
    for ending, minimum in pairs:
        word = _normal(ending, _RECORD_TABLE)
        if not isinstance(minimum, int) or isinstance(minimum, bool) or minimum < 1:
            raise ConfigurationError(f'every minimum of [{_RECORD_TABLE}] must be a whole number of at least 1')
        if records.setdefault(word, minimum) != minimum:
            raise ConfigurationError(f'the record ending {word!r} has two minimums')
    return MappingProxyType(records)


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
    running text, the rules match a form, a pair word, a connector or a label word without regard to
    case, and one of several words, such as the form `access token` or the connector `set to`, only
    where its words stand one space apart: `access  token`, with two spaces or a tab, does not match.
    Between a quoted label and a value the words of a connector are compared one at a time instead,
    as runs of letters, so `set` alone, `set  to` with two blanks and `set-to` count there for
    `set to` (`NamingValues`). A setting name is read by its components instead
    (`secret_name_kind`): a form of two words matches two adjacent components, and a form whose
    second word is `key` only at the end of the name, so the form `api key` makes `API_KEY`,
    `api-key` and `apiKey` name an API key and leaves `API_KEY_ID`, while a form of three or more
    words matches no setting name. A form names exactly one kind, and so does an identifier word. A
    record ending matches the last components of a setting
    name that names no secret, so the ending `site verification` makes `example-site-verification`
    the name of a public verification record (`record_minimum`); an ending has exactly one minimum. A
    plain ending matches the last components of a setting name the same way and makes the name name no
    secret, whatever naming word it holds (`secret_name_kind`), so the ending `next page token` makes
    `nextPageToken` and `next_page_token` name a page cursor rather than a token, and the ending
    `public key` makes `PublicKey` and `public_key` the name of a public key. The digest words
    tell the allowlist which hex ids assigned under a name are digests (`DigestWords`).

    Attributes:
        kinds: Each naming-word form, lowercased, with the kind it names.
        pairs: The words before a user name and its password, such as `creds`.
        connectors: The words that may stand between a naming word and an unquoted value, such as `is`.
        identifiers: Each word that makes a setting name such as `DB_PASSWORD` name a secret,
            lowercased, with the kind it names.
        records: Each ending of the name of a public verification record, such as
            `site verification`, lowercased, with the fewest characters of its value.
        labels: The words that name the quoted value right after them as something other than a
            secret, such as `username`.
        plain: Each ending of a setting name that holds a naming word and names no secret, such as
            `next page token`, lowercased.
        keys: The words that make a key no secret right before the last component `key` of a setting
            name or the bare naming word `key`, such as `foreign`, lowercased.
        types: The type and literal words a value under a name that names a secret only through
            `key` is left as, such as `string`, lowercased.
        commands: The naming-word forms that are also names of shell commands, such as `pwd`,
            lowercased: after such a form a quoted value that holds a blank is read only right
            after it.
        digests: The words that say a hex id assigned under a name is a digest.
        fields: Each first field of a setting written as two fields, lowercased, with the fields
            that hold its value, such as `key` with `value`.
    """

    __slots__ = (
        'commands',
        'connectors',
        'digests',
        'fields',
        'identifiers',
        'keys',
        'kinds',
        'labels',
        'pairs',
        'plain',
        'records',
        'types',
    )

    def __init__(
        self,
        *,
        kinds: Mapping[str, Iterable[str]] | None = None,
        pairs: Iterable[str] = (),
        connectors: Iterable[str] = (),
        identifiers: Mapping[str, Iterable[str]] | None = None,
        records: Mapping[str, int] | None = None,
        labels: Iterable[str] = (),
        plain: Iterable[str] = (),
        keys: Iterable[str] = (),
        types: Iterable[str] = (),
        commands: Iterable[str] = (),
        digests: Mapping[str, Iterable[str]] | None = None,
        fields: Mapping[str, Iterable[str]] | None = None,
    ) -> None:
        """Build a set of naming words.

        A kind that is not one or more lowercase ASCII words separated by single spaces, a word or a
        record ending that is empty or not a string, a form or an identifier word that names two
        kinds, a record minimum that is not a whole number of at least 1, and a record ending given
        two minimums raise `ConfigurationError`, and so do digest arrays other than those of
        `DigestWords`.

        Args:
            kinds: Each kind word with the forms that name it.
            pairs: The pair words.
            connectors: The connector words.
            identifiers: Each kind word with the identifier words of that kind.
            records: Each ending of the name of a public verification record with the fewest
                characters of its value; none when omitted.
            labels: The label words.
            plain: The endings of setting names that name no secret; none when omitted.
            keys: The words before a last `key` or the bare word `key` that make it name no secret; none when omitted.
            types: The type and literal words left under a key name; none when omitted.
            commands: The forms that are also names of shell commands; none when omitted.
            digests: Each array of `DigestWords` by its name, with its words; none when omitted.
            fields: Each first field of a pair with the fields that hold its value; none when omitted.
        """
        self.kinds = _kinds(kinds or {}, 'kinds', 'naming word')
        self.pairs = _words(pairs, 'pairs')
        self.connectors = _words(connectors, 'connectors')
        self.identifiers = _kinds(identifiers or {}, 'identifiers', 'identifier word')
        self.records = _records((records or {}).items())
        self.labels = _words(labels, 'labels')
        self.plain = _words(plain, _PLAIN_TABLE)
        self.keys = _words(keys, _KEYS_TABLE)
        self.types = _words(types, _TYPES_TABLE)
        self.commands = _words(commands, _COMMANDS_TABLE)
        self.digests = _digests(digests or {})
        self.fields = _fields((fields or {}).items())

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
        unknown = sorted(set(data) - {*_KIND_TABLES, *_WORD_TABLES, _RECORD_TABLE, _DIGEST_TABLE, _FIELD_TABLE})
        if unknown:
            raise ConfigurationError(f'{source} holds tables a naming-word file does not have: {", ".join(unknown)}')
        tables: dict[str, Mapping[str, object]] = {}
        for name in (*_KIND_TABLES, *_WORD_TABLES, _RECORD_TABLE, _DIGEST_TABLE, _FIELD_TABLE):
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
            records=_records(tables[_RECORD_TABLE].items()),
            labels=cls._array(tables['labels'].get('words', []), 'labels'),
            plain=cls._array(tables[_PLAIN_TABLE].get('words', []), _PLAIN_TABLE),
            keys=cls._array(tables[_KEYS_TABLE].get('words', []), _KEYS_TABLE),
            types=cls._array(tables[_TYPES_TABLE].get('words', []), _TYPES_TABLE),
            commands=cls._array(tables[_COMMANDS_TABLE].get('words', []), _COMMANDS_TABLE),
            digests={str(name): cls._array(words, _DIGEST_TABLE) for name, words in tables[_DIGEST_TABLE].items()},
            fields=_fields(tables[_FIELD_TABLE].items()),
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
            A set holding every form, pair word, connector, identifier word, record ending, label
            word, plain ending, key word, type word, command form, digest word and field pair of all the sets, the
            second fields of one first field united; sets that give one form or one identifier word
            two kinds, or one record ending two minimums, raise `ConfigurationError`.
        """
        everything = (self, *others)
        return type(self)(
            kinds=_by_kind(words.kinds for words in everything),
            pairs=frozenset().union(*(words.pairs for words in everything)),
            connectors=frozenset().union(*(words.connectors for words in everything)),
            identifiers=_by_kind(words.identifiers for words in everything),
            records=_records(pair for words in everything for pair in words.records.items()),
            labels=frozenset().union(*(words.labels for words in everything)),
            plain=frozenset().union(*(words.plain for words in everything)),
            keys=frozenset().union(*(words.keys for words in everything)),
            types=frozenset().union(*(words.types for words in everything)),
            commands=frozenset().union(*(words.commands for words in everything)),
            digests={
                name: frozenset().union(*(getattr(words.digests, name) for words in everything)) for name in _DIGEST_ARRAYS
            },
            fields=_fields(pair for words in everything for pair in words.fields.items()),
        )

    def __eq__(self, other: object) -> bool:
        """Compare two sets of naming words by their contents.

        Returns:
            Whether both sets hold the same words with the same kinds, the same record endings with
            the same minimums, the same label words, the same plain endings, the same key words, the
            same type words, the same command forms and the same digest words.
        """
        if not isinstance(other, NamingWords):
            return NotImplemented
        mine = (self.kinds, self.pairs, self.connectors, self.identifiers, self.records, self.labels, self.plain)
        return (*mine, self.keys, self.types, self.commands, self.digests, self.fields) == (
            other.kinds,
            other.pairs,
            other.connectors,
            other.identifiers,
            other.records,
            other.labels,
            other.plain,
            other.keys,
            other.types,
            other.commands,
            other.digests,
            other.fields,
        )

    def __hash__(self) -> int:
        """Hash the contents, consistently with equality.

        Returns:
            The hash.
        """
        return hash(
            (
                frozenset(self.kinds.items()),
                self.pairs,
                self.connectors,
                frozenset(self.identifiers.items()),
                frozenset(self.records.items()),
                self.labels,
                self.plain,
                self.keys,
                self.types,
                self.commands,
                self.digests,
                frozenset(self.fields.items()),
            )
        )

    def __repr__(self) -> str:
        """Describe the set by its size.

        Returns:
            The number of forms, pair words, connectors, identifier words, record endings, label
            words, plain endings, key words, type words, command forms, first fields and digest words.
        """
        return (
            f'NamingWords({len(self.kinds)} forms, {len(self.pairs)} pair words, '
            f'{len(self.connectors)} connectors, {len(self.identifiers)} identifier words, '
            f'{len(self.records)} record endings, {len(self.labels)} label words, {len(self.plain)} plain endings, '
            f'{len(self.keys)} key words, {len(self.types)} type words, {len(self.commands)} command forms, '
            f'{len(self.fields)} first fields, '
            f'{sum(len(getattr(self.digests, name)) for name in _DIGEST_ARRAYS)} digest words)'
        )

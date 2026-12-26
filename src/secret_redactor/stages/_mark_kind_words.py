"""The words a kind in another redaction tool's mark may be made of, as in `[REDACTED:password]`."""

import tomllib
from collections.abc import Collection
from collections.abc import Iterable
from importlib.resources import files

from secret_redactor.errors import ConfigurationError

__all__ = ['DEFAULT_MARK_KIND_WORDS', 'mark_kind_words_setting']


def mark_kind_words_setting(words: Collection[str]) -> frozenset[str]:
    """Check a mark-kind-word setting.

    The setting is a collection of words of ASCII letters and digits, as in `['password', 's3']`,
    compared without regard to case. A single string is refused rather than read as its characters,
    and so is a word holding any other character, because a separator or a regular-expression
    character inside a word would change how a kind splits into words.

    Returns:
        The words in lowercase, as a frozen set.

    Raises:
        ConfigurationError: When the setting is a single string or a value that cannot be iterated,
            or an entry is not a non-empty string made of ASCII letters and digits.
    """
    if isinstance(words, str) or not isinstance(words, Iterable):
        raise ConfigurationError('mark_kind_words must be a collection of words, such as a list')
    checked = frozenset(words)
    if any(not isinstance(word, str) or not (word.isascii() and word.isalnum()) for word in checked):
        raise ConfigurationError('mark_kind_words must hold words of ASCII letters and digits')
    return frozenset(word.lower() for word in checked)


DEFAULT_MARK_KIND_WORDS: frozenset[str] = mark_kind_words_setting(
    tomllib.loads((files('secret_redactor') / 'data' / 'mark_kind_words.toml').read_text(encoding='utf-8'))['words']
)
"""The words of the rule ids and entity labels redaction tools write as a mark's kind, from `data/mark_kind_words.toml`."""

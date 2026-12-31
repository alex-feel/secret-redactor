"""The resource names the allowlist marks: the token right after a word that names a kind of resource.

A sentence that says whose key or password is meant often names the resource, as in `access key for the
bucket ...`: the word before the value says what the value is. The allowlist marks such a value `resource
name` when it has the form this module tests, so a model finding on it is cut, while a value a rule stage
reports there keeps its finding, because the allowlist never marks what a rule stage reports.
"""

import re
from collections.abc import Collection
from collections.abc import Iterable
from collections.abc import Iterator
from itertools import pairwise

from secret_redactor._intervals import Interval
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages._marks import strip_trailing_marks
from secret_redactor.stages._text import TextView

__all__ = ['DEFAULT_RESOURCE_WORDS', 'has_name_form', 'resource_names', 'resource_words_setting']

DEFAULT_RESOURCE_WORDS: frozenset[str] = frozenset(
    {
        'bucket',
        'buckets',
        'бакет',
        'бакета',
        'бакету',
        'бакетом',
        'бакете',
        'бакеты',
        'бакетов',
        'бакетам',
        'бакетами',
        'бакетах',
    }
)
"""The words that name a storage bucket, in English and in the Russian case forms of `бакет`, compared without
regard to case."""

_NAME = re.compile(r'[a-z0-9](?:[a-z0-9-]|\.(?!\.)){1,61}[a-z0-9]')
"""A name by the general purpose bucket rules of Amazon S3: 3 to 63 lowercase letters, digits, `.` and `-`, beginning
and ending with a letter or a digit, with no two adjacent periods."""

_RESERVED_PREFIXES = ('xn--', 'sthree-', 'amzn-s3-demo-')
"""The prefixes those rules reserve, which no bucket name starts with."""

_LETTER_PART = re.compile(r'(?:^|[.-])[a-z]{3,}(?:[.-]|$)')
"""A part of three or more lowercase letters alone between two separators or a separator and an end, as `metrics` in
`ab3cdef7-metrics-backups`."""


def has_name_form(value: str) -> bool:
    """Tell whether a value has the form of a storage bucket name that the allowlist marks.

    It is a name by the bucket rules (`_NAME`, without a reserved prefix) that holds a `.` or a `-` and a part of
    three or more lowercase letters alone (`_LETTER_PART`), so a single random run such as `k7x9m2p4q8z3`, groups
    that each hold a digit and an address of four numbers have no such form.

    Returns:
        Whether the value has the form.
    """
    return (
        _NAME.fullmatch(value) is not None
        and not value.startswith(_RESERVED_PREFIXES)
        and ('.' in value or '-' in value)
        and _LETTER_PART.search(value) is not None
    )


_WORD = re.compile(r'[^\s`"\']+')
"""A word a token can equal: one or more characters other than whitespace, backticks and quotes, which end a token."""


def resource_words_setting(words: Collection[str]) -> frozenset[str]:
    """Check a resource-word setting and return its words folded to lower case.

    The setting is a collection of words, as in `['bucket', 's3-bucket']`, each compared with a whole token of
    the text without regard to case. A single string is refused rather than read as its characters, and so is
    an entry that no token can equal: an empty one, or one that holds whitespace, a backtick or a quote.

    Returns:
        The words as a frozen set, folded to lower case.

    Raises:
        ConfigurationError: When the setting is a single string or a value that cannot be iterated, or an
            entry is not a non-empty string free of whitespace, backticks and quotes.
    """
    if isinstance(words, str) or not isinstance(words, Iterable):
        raise ConfigurationError('resource_words must be a collection of words, such as a list')
    checked = frozenset(words)
    if any(not isinstance(word, str) or _WORD.fullmatch(word) is None for word in checked):
        raise ConfigurationError('resource_words entries must be words free of whitespace, backticks and quotes')
    return frozenset(word.casefold() for word in checked)


def resource_names(view: TextView, words: frozenset[str]) -> Iterator[Interval]:
    """Yield the tokens that stand right after a resource word, with blanks between, and have the name form.

    The token is tested without the punctuation a sentence puts after a value (`strip_trailing_marks`). A URL
    is never such a token, because the name form holds no `:`.
    """
    text = view.text
    for (word_start, word_end), (start, end) in pairwise(view.tokens):
        gap = text[word_end:start]
        if gap.strip(' \t') or text[word_start:word_end].casefold() not in words:
            continue
        form_end = strip_trailing_marks(text, start, end)
        if has_name_form(text[start:form_end]):
            yield start, form_end

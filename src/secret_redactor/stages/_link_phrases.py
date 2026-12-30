"""The link phrases of issue trackers, and the issue keys the allowlist marks right after one.

A tracker command or a sentence that links two issues names the second right after a link phrase, as in
`relates to PROJ-12`. The allowlist marks such a key `issue key`, so a model finding on it is cut, while a
key a rule stage reports there keeps its finding, because the allowlist never marks what a rule stage reports.
"""

import re
from collections.abc import Collection
from collections.abc import Iterable
from collections.abc import Iterator
from functools import cache

from secret_redactor._intervals import Interval
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages._harmless import ISSUE_KEY
from secret_redactor.stages._marks import strip_trailing_marks
from secret_redactor.stages._text import TextView

__all__ = ['DEFAULT_LINK_PHRASES', 'link_phrase_pattern', 'link_phrases_setting', 'linked_issue_keys']

DEFAULT_LINK_PHRASES: frozenset[str] = frozenset(
    {
        'relates to',
        'depends on',
        'is required for',
        'duplicates',
        'is duplicated by',
        'subtask of',
        'parent for',
        'blocks',
        'is blocked by',
        'clones',
        'is cloned by',
    }
)
"""The link names of the default link types of issue trackers, compared without regard to case."""


def link_phrases_setting(phrases: Collection[str]) -> frozenset[str]:
    """Check a link-phrase setting.

    The setting is a collection of phrases, each one or more words separated by blanks, as in
    `['relates to', 'is blocked by']`. A single string is refused rather than read as its characters, and so is
    an entry that holds no word.

    Returns:
        The phrases in lower case, with single spaces between their words, as a frozen set.

    Raises:
        ConfigurationError: When the setting is a single string or a value that cannot be iterated, or an
            entry is not a string that holds a word.
    """
    if isinstance(phrases, str) or not isinstance(phrases, Iterable):
        raise ConfigurationError('link_phrases must be a collection of phrases, such as a list')
    checked: set[str] = set()
    for entry in phrases:
        words = entry.split() if isinstance(entry, str) else []
        if not words:
            raise ConfigurationError('link_phrases entries must be phrases of one or more words, as "relates to"')
        checked.add(' '.join(words).lower())
    return frozenset(checked)


@cache
def link_phrase_pattern(phrases: frozenset[str]) -> tuple[re.Pattern[str], int] | None:
    """Return the pattern of a checked phrase set and the length of its longest phrase, or `None` for an empty set.

    The pattern matches a phrase that starts its line or follows whitespace, `(` or `[`, in any case, with
    single spaces between its words; it is searched with an end position, which ends the phrase.

    Returns:
        The compiled pattern and the length of the longest phrase, or `None` when the set is empty.
    """
    if not phrases:
        return None
    alternatives = '|'.join(re.escape(phrase) for phrase in sorted(phrases))
    pattern = re.compile(rf'(?:^|(?<=[\s(\[]))(?:{alternatives})\Z', re.IGNORECASE | re.MULTILINE)
    return pattern, max(len(phrase) for phrase in phrases)


def linked_issue_keys(view: TextView, phrases: tuple[re.Pattern[str], int] | None) -> Iterator[Interval]:
    """Yield the issue keys (`ISSUE_KEY`) that stand as a token of their own right after a link phrase.

    The key is tested without the punctuation a sentence puts after a value (`strip_trailing_marks`), and
    only blanks and tabs stand between the phrase and the key, as in `relates to cBilling-37` and
    `State Fixed relates to PROJ-12.`. The phrase is read on the key's own line (`link_phrase_pattern`), in
    a window as long as the longest phrase, and the tokens are read once from left to right, so the work
    stays linear in the text however many keys a line holds.
    """
    if phrases is None:
        return
    pattern, longest = phrases
    text = view.text
    line_start = 0
    previous = 0
    for start, end in view.tokens:
        newline = text.rfind('\n', previous, start)
        if newline >= 0:
            line_start = newline + 1
        previous = start
        form_end = strip_trailing_marks(text, start, end)
        if ISSUE_KEY.fullmatch(text, start, form_end) is None:
            continue
        phrase_end = start
        while phrase_end > line_start and text[phrase_end - 1] in ' \t':
            phrase_end -= 1
        if phrase_end < start and pattern.search(text, max(line_start, phrase_end - longest), phrase_end):
            yield start, form_end

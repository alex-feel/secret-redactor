"""The assigned hex ids whose name says the value is a digest, which the allowlist marks as it marks a shown hex id.

The words that decide are the `[digests]` table of the naming words (`DigestWords`).
"""

import re
import string
from bisect import bisect_right
from collections.abc import Mapping
from collections.abc import Sequence
from functools import cache

from secret_redactor._intervals import Interval
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._marks import strip_trailing_marks
from secret_redactor.stages._naming_words import DigestWords
from secret_redactor.stages._setting_names import name_components
from secret_redactor.stages._text import TextView

__all__ = ['named_hex_ids']

_LONE_HASH = ['hash']
"""The components of a name that is `hash` alone."""

_LABEL_CHARACTERS = frozenset(string.ascii_letters + string.digits + '_.-')
"""The characters of a label's name."""

_LABEL_STARTS = frozenset(string.ascii_letters + '_')
"""The characters a label's name starts with."""

_OPENING_QUOTES = frozenset('"\'`')
_CLOSING_QUOTES = frozenset('"\'')
_BLANKS = frozenset(' \t')
_LONG_SEPARATORS = (':=', '=>')
_SEPARATORS = frozenset('=:')

_BLANK_LINE = re.compile(r'\n[ \t\r]*(?=\n)')
"""A line break followed by a line of blanks only, which ends a group of lines."""


def named_hex_ids(
    view: TextView, assigned: Sequence[Interval], digests: DigestWords, *, fields: Mapping[str, frozenset[str]] | None = None
) -> frozenset[Interval]:
    """Return the assigned hex ids in `assigned` whose name says the value is a digest.

    The name is the one `assignments` reads before the value, split by `name_components`, and it
    says so when no component is a material word and its last word of letters is a digest word,
    its last two components joined are a joined digest word, or its last component is `hash` right
    after a hashed-object word (`DigestWords`). A name that is `hash` alone says so too, outside a
    group of lines that holds a proof field, as the `hash` beside `auth_date` in Telegram's Mini App
    init data, which proves that data rather than digesting it. An id whose assignment is the value
    of a label that holds a material word, as `X-Hub-Signature-256: sha256=...`, is left out. Such
    an id is marked as a shown hex id is, so a name that names a secret still keeps it unmarked
    (`Exclusions._assigned_value`) and a rule finding on it stays whole. The assignments are read
    with the `[fields]` table `fields`, the built-in one when omitted (`assignments`).
    """
    text = view.text
    wanted = set(assigned)
    breaks, proof = _proof_groups(text, digests.proof)
    found: set[Interval] = set()
    for assignment in assignments(view, fields):
        start, end = assignment.value
        place = (start, strip_trailing_marks(text, start, end))
        if place not in wanted:
            continue
        components = name_components(text[assignment.name[0] : assignment.name[1]])
        named = _names_a_digest(components, digests) or (
            components == _LONE_HASH and _group(breaks, len(text), start) not in proof
        )
        if named and digests.material.isdisjoint(_holding_label(text, assignment.name[0])):
            found.add(place)
    return frozenset(found)


def _holding_label(text: str, name_start: int) -> list[str]:
    """Return the components of the label on the same line whose value starts with the name at `name_start`.

    The label is a header, key or name, quoted or in a subscript, with its separator, as
    `X-Hub-Signature-256: ` holds `sha256=...` and `headers['X-Hub-Signature-256'] = '` does too.
    It is read backward from the name: an optional opening quote or backtick, blanks, the separator
    (`:=`, `=>`, `=` or `:`), blanks, an optional `]` and closing quote, then the name's characters,
    from the first letter or `_` among them. The label is read whole however long it is, and each of
    its characters once. Empty when no name and separator end right before the name.
    """
    at = name_start
    if at and text[at - 1] in _OPENING_QUOTES:
        at -= 1
    while at and text[at - 1] in _BLANKS:
        at -= 1
    if text[max(at - 2, 0) : at] in _LONG_SEPARATORS:
        at -= 2
    elif at and text[at - 1] in _SEPARATORS:
        at -= 1
    else:
        return []
    while at and text[at - 1] in _BLANKS:
        at -= 1
    if at and text[at - 1] == ']':
        at -= 1
    if at and text[at - 1] in _CLOSING_QUOTES:
        at -= 1
    end = at
    while at and text[at - 1] in _LABEL_CHARACTERS:
        at -= 1
    start = next((offset for offset in range(at, end) if text[offset] in _LABEL_STARTS), end)
    return name_components(text[start:end]) if start < end else []


def _names_a_digest(components: list[str], digests: DigestWords) -> bool:
    """Return whether a name says its hex id is a digest.

    No component is a material word, and the last word of letters is a digest word, the last two
    components joined are a joined digest word, or the last component is `hash` right after a
    hashed-object word; digits after a word, as in `sha256`, are no word.
    """
    if not components or not digests.material.isdisjoint(components):
        return False
    words = [word for word in components if word.isalpha()]
    if not words:
        return False
    if words[-1] in digests.words or ''.join(components[-2:]) in digests.joined:
        return True
    return len(components) >= 2 and components[-1] == 'hash' and components[-2] in digests.hashed


@cache
def _proof_field(fields: frozenset[str]) -> re.Pattern[str] | None:
    """Return the pattern that finds a proof field as a whole name, or None when no field is listed."""
    if not fields:
        return None
    return re.compile(rf'(?<![A-Za-z0-9_])(?:{"|".join(sorted(map(re.escape, fields)))})(?![A-Za-z0-9_])')


def _proof_groups(text: str, fields: frozenset[str]) -> tuple[list[int], frozenset[Interval]]:
    """Return where the groups of lines of `text` break, and the groups that hold a proof field.

    A group runs between two blank lines, so it covers the `&` run of init data and a JSON object on
    one line or over adjacent lines. Both are empty when the text holds no proof field, so the breaks
    are found only when one occurs.
    """
    pattern = _proof_field(fields)
    offsets = [] if pattern is None else [match.start() for match in pattern.finditer(text)]
    if not offsets:
        return [], frozenset()
    breaks = [match.start() for match in _BLANK_LINE.finditer(text)]
    return breaks, frozenset(_group(breaks, len(text), offset) for offset in offsets)


def _group(breaks: list[int], length: int, offset: int) -> Interval:
    """Return the group of lines between the breaks around `offset`."""
    index = bisect_right(breaks, offset)
    return (breaks[index - 1] if index else 0, breaks[index] if index < len(breaks) else length)

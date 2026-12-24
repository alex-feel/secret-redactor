"""Where values occur in a text with no letter or digit touching them: the copies a redactor replaces.

The redactor replaces every such occurrence of a found value of at least `min_repeat_length`
characters, and the `Keywords` stage reads the same occurrences of a credential value, so both use
this one search. A one-letter command-line option such as `-p` in `mysql -pVALUE` is no glue: the
letter belongs to the option, not to the value. Of a value that stands under its own name, as in
`password=password`, the redactor replaces only the occurrences right after such an option, so the
copy step and `Keywords` ask this module whether an occurrence stands right after one.
"""

import re
from collections.abc import Iterable
from string import ascii_letters

__all__ = ['DEFAULT_MIN_REPEAT_LENGTH', 'after_option_letter', 'free_occurrences', 'glued']

DEFAULT_MIN_REPEAT_LENGTH = 4
"""The shortest found value whose other free occurrences the redactor replaces, unless a caller sets another."""

_OPTION_OPENERS = '"\'`([{'
"""The characters besides whitespace that may stand right before the `-` of a one-letter option."""

_FREE_START = re.compile('(?:(?<![^\\W_])|(?<=(?<![^\\s' + re.escape(_OPTION_OPENERS) + '])-[A-Za-z]))')
"""A position no letter or digit precedes, or one right after a one-letter option at a token start."""


def glued(text: str, start: int, end: int) -> bool:
    """Tell whether a letter or digit touches either side of an interval.

    Returns:
        Whether the character before `start` or the character at `end` is a letter or a digit.
    """
    return (start > 0 and text[start - 1].isalnum()) or (end < len(text) and text[end].isalnum())


def free_occurrences(text: str, values: Iterable[str]) -> dict[str, list[int]]:
    """Find where each value occurs in a text with no letter or digit touching it but an option letter.

    A one-letter option right before an occurrence does not count as touching it: a `-` and one ASCII
    letter, the `-` at the start of the text or after whitespace or one of `"`, `'`, a backtick, `(`,
    `[` or `{`.

    One pass reads the positions that no letter or digit precedes (`[^\\W_]` is exactly what
    `str.isalnum` accepts), or that such an option precedes, and that start with the first character
    of some value. At each such position the `width` characters it starts, `width` being the length
    of the shortest value, select the lengths of the values that begin with them, and one lookup per
    such length decides which value occurs there. The work therefore grows with the text, with the
    occurrences and with the number of different lengths among the values that share their first
    `width` characters, not with the number of values. Tokens of one issuer that vary in length, such
    as JSON Web Tokens, share a long head, so they make this search a few times slower than values of
    one length.

    Args:
        text: The text to search.
        values: Distinct non-empty values.

    Returns:
        For each value, the starts of its occurrences that no letter or digit touches, but the
        letter of such an option before it, in ascending order; occurrences may overlap.
    """
    found: dict[str, list[int]] = {value: [] for value in values}
    if not found:
        return found
    width = min(map(len, found))
    sizes: dict[str, set[int]] = {}
    for value in found:
        sizes.setdefault(value[:width], set()).add(len(value))
    lengths = {head: sorted(each) for head, each in sizes.items()}
    firsts = ''.join(sorted({value[0] for value in found}))
    for match in re.finditer(f'{_FREE_START.pattern}(?=[{re.escape(firsts)}])', text):
        at = match.start()
        for size in lengths.get(text[at : at + width], ()):
            end = at + size
            starts = found.get(text[at:end])
            if starts is not None and not (end < len(text) and text[end].isalnum()):
                starts.append(at)
    return found


def after_option_letter(text: str, at: int) -> bool:
    """Tell whether an offset stands right after a one-letter option such as `-p` at a token start.

    Returns:
        Whether `-` and one ASCII letter stand right before `at`, the `-` at the start of the text or
        after whitespace or an opening quote or bracket.
    """
    if at < 2 or text[at - 2] != '-' or text[at - 1] not in ascii_letters:
        return False
    return at == 2 or text[at - 3].isspace() or text[at - 3] in _OPTION_OPENERS

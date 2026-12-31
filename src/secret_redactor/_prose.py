"""Model findings that are ordinary words of a sentence, which `drop_prose` drops.

A finding is prose when its text is one or more words of lowercase letters of one script, joined by
blanks and the sentence marks `,` `.` `;` `:` `!` `?` `…`, an em dash and an en dash: `sunflower,`,
`purple tiger eats cold soup` and `синий трактор едет тихо` are prose, while a word with a capital,
a digit, a hyphen, an apostrophe, an underscore, a quote, a bracket or any other mark, a run that
mixes two scripts, and a run over a line break are not. A prose finding is dropped only when neither
its line nor the line before it holds a naming word and its line holds no `=` and a letter follows
it on its line, so a value that ends its line, as in `Here you go: <words>`, keeps its finding too,
and a passphrase or a one-word password handed over after `password:`, `пароль —` or `the passphrase
is`, on that line or the next one, keeps the finding a model step reports on it.

A naming word is a form of the naming words' kinds, matched as a whole word with no letter, digit or
`_` on either side, so `monkey` and `db_password` hold none. A naming word inside the finding keeps
it. The placeholders of the run are the redactor's own text, so they are set aside before the two
lines are read for a naming word and the finding's line for `=`: the kind word of `[redacted secret 1]`
keeps nothing. The test for a letter after the finding reads its line as written.
"""

import re
import unicodedata
from bisect import bisect_left
from collections.abc import Iterable
from collections.abc import Sequence

from secret_redactor.stages._naming_values import words_matcher
from secret_redactor.stages._naming_words import NamingWords

__all__ = ['ProseFindings', 'prose_words']

_BREAK = re.compile('\n')

_JOINERS = frozenset(' \t,.;:!?…\N{EM DASH}\N{EN DASH}')
"""The characters besides letters that a prose finding may hold."""

_FILLER = '\0'
"""The character that stands for each character of a placeholder where a line is read for `=` and a naming word."""


def _set_aside(text: str, placeholders: Sequence[tuple[int, int]]) -> str:
    """Blank each placeholder of a text with a filler of the same length that no word, `=` or blank holds.

    Returns:
        The text with the same offsets and no character of a placeholder left.
    """
    if not placeholders:
        return text
    parts: list[str] = []
    last = 0
    for start, end in placeholders:
        parts += (text[last:start], _FILLER * (end - start))
        last = end
    parts.append(text[last:])
    return ''.join(parts)


def _script(character: str) -> str:
    return unicodedata.name(character, '').partition(' ')[0]


def prose_words(value: str) -> int:
    """Count the words of a value that is prose, or return 0 when it is not.

    Returns:
        How many runs of lowercase letters of one script the value holds when every other character
        is one of the joiners; 0 when it holds another character, a capital or letters of two scripts.
    """
    words = 0
    script = ''
    in_word = False
    for character in value:
        if character.isalpha():
            if not character.islower():
                return 0
            own = _script(character)
            if script and own != script:
                return 0
            script = own
            if not in_word:
                words += 1
            in_word = True
        elif character in _JOINERS:
            in_word = False
        else:
            return 0
    return words


class ProseFindings:
    """Tells which findings of a text are ordinary words of a sentence that a model step should not report."""

    __slots__ = ('_naming',)

    def __init__(self, naming_words: NamingWords) -> None:
        """Read the naming words whose presence keeps a prose finding.

        Args:
            naming_words: The naming words; a form of any kind near a finding keeps it.
        """
        self._naming = words_matcher(naming_words.kinds)

    def dropped(
        self, text: str, spans: Iterable[tuple[int, int]], placeholders: Sequence[tuple[int, int]]
    ) -> set[tuple[int, int]]:
        """Tell which findings of a text are prose that stands apart from every naming word.

        The line breaks of the text are found once, the placeholders are set aside once, and each line
        is tested for `=` and a naming word once, so many findings on one long line cost one reading of it.

        Args:
            text: The text the findings were made in.
            spans: The start and end offsets of the findings.
            placeholders: The start and end offsets of the placeholders of the text, sorted and
                disjoint; no `=` and no naming word inside one counts.

        Returns:
            The spans whose text is prose, whose line goes on after them with a letter, read as
            written, and holds no `=` outside the placeholders, and where neither their line nor the
            line before it holds a naming word outside the placeholders.
        """
        breaks: list[int] | None = None
        authored = text
        near: dict[int, bool] = {}
        found: set[tuple[int, int]] = set()
        for start, end in spans:
            if not prose_words(text[start:end]):
                continue
            if breaks is None:
                breaks = [match.start() for match in _BREAK.finditer(text)]
                authored = _set_aside(text, placeholders)
            line = bisect_left(breaks, start)
            line_end = breaks[line] if line < len(breaks) else len(text)
            if not any(text[index].isalpha() for index in range(end, line_end)):
                continue
            if line not in near:
                line_start = breaks[line - 1] + 1 if line else 0
                before = breaks[line - 2] + 1 if line > 1 else 0
                near[line] = '=' in authored[line_start:line_end] or (
                    self._naming is not None and self._naming.search(authored, before, line_end) is not None
                )
            if not near[line]:
                found.add((start, end))
        return found

"""The opt-in stage that finds passwords by the character classes they mix, with no naming word.

It is in neither `default_rules()` nor `default_steps()`: its catch rate is known only for generated
passwords that force its four character classes, and its false flags on real text are unmeasured.
"""

import string

from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.stages._text import TextView
from secret_redactor.stages._text import is_inert
from secret_redactor.stages._text import split_assignment
from secret_redactor.stages._text import trailing_mark_end

_COUNTED_PUNCTUATION = frozenset(string.punctuation) - frozenset('.-_/:#@')
"""The punctuation that completes the classes: every printable ASCII punctuation mark except those
that also occur in paths, flags, identifiers, addresses, times and anchors."""


class PasswordShapes:
    """Finds passwords that mix lowercase and uppercase letters, digits and punctuation.

    A candidate is a token piece, as for the entropy rule: tokens split at Markdown link syntax, a
    piece holding a URL skipped, and a piece that opens with an identifier-like name and `=`, `:` or
    `:=` replaced by its value. One trailing sentence mark or unbalanced closer is left out when the
    rest stays at least `min_length` long. A candidate is a password when it has at least
    `min_length` characters, all printable ASCII, holds at least one lowercase letter, one uppercase
    letter, one digit and one punctuation mark other than `.`, `-`, `_`, `/`, `:`, `#` and `@`, is
    not an inert value and touches no placeholder.

    Attributes:
        name: The stage name, `password-shapes`.
        placeholder: The placeholder form whose placeholders are hard delimiters.
        min_length: The shortest password the stage reports.
    """

    name = 'password-shapes'

    def __init__(self, *, min_length: int = 8, placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER) -> None:
        """Configure the stage.

        Args:
            min_length: The shortest password the stage reports.
            placeholder: The placeholder form the redactor uses.
        """
        self.min_length = min_length
        self.placeholder = placeholder

    def detect(self, text: str, /) -> list[Span]:
        """Find the passwords in a text.

        Args:
            text: The text to search.

        Returns:
            One `password` span per candidate that has the shape, left to right.
        """
        view = TextView(text, self.placeholder)
        spans: list[Span] = []
        for candidate in view.candidates():
            if candidate.value is not None:
                start, end = candidate.value
            elif split_assignment(text, *candidate.piece) is None:
                start, end = candidate.piece
            else:
                continue
            end = trailing_mark_end(text, start, end, min_length=self.min_length)
            if self._has_shape(view, start, end):
                spans.append(Span(start, end, Kind.PASSWORD))
        return spans

    def _has_shape(self, view: TextView, start: int, end: int) -> bool:
        value = view.text[start:end]
        return (
            len(value) >= self.min_length
            and value.isascii()
            and value.isprintable()
            and any(character.islower() for character in value)
            and any(character.isupper() for character in value)
            and any(character.isdigit() for character in value)
            and not _COUNTED_PUNCTUATION.isdisjoint(value)
            and not is_inert(view.text, start, end)
            and not view.touches_placeholder(start, end)
        )

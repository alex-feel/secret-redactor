"""The filler values of a text: dummy values of one repeated character, which the allowlist marks.

Filler (`is_filler`) is one ASCII letter or digit in one case repeated sixteen times or more, alone
or after at most three short labels, or a uuid of one repeated hexadecimal digit. Every rule stage
takes it for an inert value and reports none, so the allowlist marks it where it stands as a value,
and its exclusions then cut it wherever a rule could read a value, as in a credential position.
"""

from collections.abc import Mapping

from secret_redactor._intervals import Interval
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._inert import is_filler
from secret_redactor.stages._marks import strip_trailing_marks
from secret_redactor.stages._text import TextView
from secret_redactor.stages._token_splits import split_markdown
from secret_redactor.stages.private_keys import PrivateKeys

__all__ = ['filler_values']


def filler_values(
    view: TextView, private_keys: PrivateKeys, *, fields: Mapping[str, frozenset[str]] | None = None
) -> list[Interval]:
    """Return the filler values of a text, sorted and without duplicates.

    A filler value comes from one of two sources, each tested as a whole: the value of an
    assignment, as `Assignment.value` bounds it, a sentence mark or a closer glued to it included,
    under any name and inside an HTML comment as outside one; and a token piece, a token split at
    Markdown link syntax as the allowlist splits it for its whole values (`split_markdown`), tested
    without the punctuation a sentence puts after a value (`strip_trailing_marks`) and with any
    opening `<` or `{` it starts with, so a run in angle brackets or braces is none. A value that
    shares a character with a block the private-key stage reports is left out, and the blocks are
    read only when a filler value was found.

    Args:
        view: The view of the text.
        private_keys: The private-key stage whose blocks hold no filler value.
        fields: The `[fields]` table of the naming words whose pairs of fields are assignments;
            the built-in table when omitted.

    Returns:
        The filler values, as intervals of the text.
    """
    text = view.text
    found: set[Interval] = set()
    for assignment in assignments(view, fields):
        start, end = assignment.value
        if is_filler(text, start, end):
            found.add((start, end))
    for token_start, token_end in view.tokens:
        for start, end in split_markdown(text, token_start, token_end):
            form_end = strip_trailing_marks(text, start, end)
            if start < form_end and is_filler(text, start, form_end):
                found.add((start, form_end))
    if not found:
        return []
    blocks = [(span.start, span.end) for span in private_keys.detect(text)]
    return sorted((start, end) for start, end in found if not any(low < end and start < high for low, high in blocks))

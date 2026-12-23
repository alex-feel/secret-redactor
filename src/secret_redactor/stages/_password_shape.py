"""The password shape: the character classes a password mixes, and the candidates of a text that have it.

`PasswordShapes` reports every candidate of this shape, and `LonePasswords` reports one that stands
alone beside an account.
"""

import string

from secret_redactor._intervals import Interval
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.stages._candidates import Candidate
from secret_redactor.stages._candidates import scored_form
from secret_redactor.stages._candidates import token_candidates
from secret_redactor.stages._closed_tokens import ClosedTokens
from secret_redactor.stages._inert import is_inert
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._text import TextView

COUNTED_PUNCTUATION = frozenset(string.punctuation) - frozenset('.-_/:#@')
"""The punctuation that completes the classes: every printable ASCII punctuation mark except the
seven that file names, URLs, flags, identifiers, addresses, times and anchors are written with. A
backslash counts."""


def mixes_the_classes(value: str) -> bool:
    """Tell whether a value is ASCII and holds a lowercase letter, an uppercase letter, a digit and a counted mark.

    Returns:
        Whether the value has the four character classes of a password, the counted mark and the
        digit tested first.
    """
    return (
        value.isascii()
        and not COUNTED_PUNCTUATION.isdisjoint(value)
        and any(character.isdigit() for character in value)
        and any(character.islower() for character in value)
        and any(character.isupper() for character in value)
    )


def password_spans(
    view: TextView, naming_words: NamingWords, min_length: int, closed: ClosedTokens | None = None
) -> list[Span]:
    """Find the candidates of a scanned text that have the password shape.

    Args:
        view: The text, scanned with the redactor's placeholder form.
        naming_words: The naming words that tell a parameter name that names a secret.
        min_length: The shortest password reported.
        closed: The closed regions of the same view, when the caller has found them already.

    Returns:
        One `password` span per candidate that has the shape, left to right.
    """
    spans: list[Span] = []
    for token in token_candidates(view, naming_words, closed=closed):
        found = [found for candidate in token.pieces if (found := _tested(view, token.token, candidate, min_length))]
        if not found and token.whole is not None:
            whole = _tested(view, token.token, token.whole, min_length)
            found = [] if whole is None else [whole]
        spans.extend(Span(*interval, Kind.PASSWORD) for interval in found)
    return spans


def _tested(view: TextView, token: Interval, candidate: Candidate, min_length: int) -> Interval | None:
    """Return the form of a candidate that has the shape: its value for an assignment, else the piece."""
    text = view.text
    if candidate.value is not None:
        start, end = candidate.value
    elif candidate.empty_value:
        return None
    else:
        start, end = candidate.piece
    start, end = scored_form(text, token, start, end, min_length=min_length)
    value = text[start:end]
    if len(value) >= min_length and value.isprintable() and mixes_the_classes(value) and not is_inert(text, start, end):
        return start, end
    return None

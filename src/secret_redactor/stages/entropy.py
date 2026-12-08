"""The stage that finds long random-looking values by their Shannon entropy."""

from bisect import bisect_right

from secret_redactor._intervals import Interval
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages._harmless import is_harmless
from secret_redactor.stages._text import Candidate
from secret_redactor.stages._text import TextView
from secret_redactor.stages._text import find_url
from secret_redactor.stages._text import is_inert
from secret_redactor.stages._text import shannon_entropy
from secret_redactor.stages._text import strip_trailing_mark
from secret_redactor.stages._text import trailing_mark_end

__all__ = ['Entropy']

_HEX_DIGITS = frozenset('0123456789abcdefABCDEF')
_CLOSERS = {'[': ']', '(': ')'}
"""The brackets a candidate leaves out when a token starts with one, with the closer of each."""
_OPENERS = ''.join(_CLOSERS)


class Entropy:
    """Finds long values whose characters are spread like a random string's.

    The candidates are the scanned tokens, split at Markdown link syntax; a piece that holds a URL is
    no candidate, because each URL component is judged by its position. A token that holds `](` but
    no complete link is scored whole when none of its pieces passes, so a password with `](` inside
    is found. A piece that opens with an identifier-like name and `=`, `:` or `:=` is scored twice:
    its value first, and when the value passes it is the finding, so a name is never masked with a
    long value; otherwise the whole piece, which is the finding when it passes. The whole piece is not
    scored when the value, without one trailing mark, has a shape that is no secret (only hexadecimal
    digits, a digest, a uuid, a package file name or an inert value), so `COMMIT=<commit id>` stays as
    it is, nor when that value stays below `min_bits_per_char`, which makes the piece read as an
    ordinary assignment such as `LONG_SETTING_NAME=10`.

    A form is scored without one trailing sentence mark or unbalanced closer, unless that leaves it
    shorter than `min_length`. A leading `[` or `(` is part of the form unless it is punctuation (the
    token holds link syntax, or the bracket's matching closer ends the token), and even then it is
    taken back in when leaving it out leaves the form shorter than `min_length`. A form passes when
    it has at least `min_length` characters, holds both a letter and a digit, is not made only of
    hexadecimal digits, is no digest, uuid or package file name, is no inert value, touches no
    placeholder, and its Shannon entropy is at least `min_bits_per_char` bits per character.

    Attributes:
        name: The stage name, `entropy`.
        placeholder: The placeholder form whose placeholders are hard delimiters.
        min_length: The shortest value scored.
        min_bits_per_char: The lowest entropy, in bits per character, of a value reported.
    """

    name = 'entropy'

    def __init__(
        self,
        *,
        min_length: int = 32,
        min_bits_per_char: float = 4.0,
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
    ) -> None:
        """Set the stage up.

        Args:
            min_length: The shortest value scored. Thirty-two characters is the length of the
                shortest common generated keys and tokens, and below it ordinary long words,
                identifiers and file names reach high entropy too often.
            min_bits_per_char: The lowest entropy reported, in bits per character. A random string of
                32 or more characters drawn from letters, digits and punctuation scores well above 4,
                while text, identifiers and hexadecimal ids score below it.
            placeholder: The placeholder form the redactor uses.

        Raises:
            ConfigurationError: When `min_length` is below 1 or `min_bits_per_char` is below 0.
        """
        if min_length < 1:
            raise ConfigurationError('min_length must be at least 1')
        if min_bits_per_char < 0:
            raise ConfigurationError('min_bits_per_char must be at least 0')
        self.min_length = min_length
        self.min_bits_per_char = min_bits_per_char
        self.placeholder = placeholder

    def detect(self, text: str, /) -> list[Span]:
        """Find the high-entropy values in a text.

        Args:
            text: The text to search.

        Returns:
            One span per value found, sorted by start.
        """
        view = TextView(text, self.placeholder)
        token_starts = [start for start, _ in view.tokens]
        by_token: dict[int, list[Candidate]] = {}
        for candidate in view.candidates():
            by_token.setdefault(bisect_right(token_starts, candidate.piece[0]) - 1, []).append(candidate)
        spans: list[Span] = []
        for index, candidates in by_token.items():
            token = view.tokens[index]
            token_start, token_end = token
            found = [found for candidate in candidates if (found := self._scored(view, token, candidate))]
            if (
                not found
                and text.find('](', token_start, token_end) >= 0
                and not _holds_link(text, token_start, token_end)
                and find_url(text, token_start, token_end) is None
            ):
                start = token_start + 1 if text[token_start] in _OPENERS else token_start
                whole = self._scored(view, token, Candidate((start, token_end), None))
                found = [] if whole is None else [whole]
            spans.extend(Span(*interval, Kind.SECRET) for interval in found)
        return spans

    def _scored(self, view: TextView, token: Interval, candidate: Candidate) -> Interval | None:
        """Return the finding a candidate gives: its value when that passes, else the whole piece when it passes."""
        text = view.text
        if candidate.value is not None:
            value = self._passing(view, token, *candidate.value)
            if value is not None:
                return value
            value_start, value_end = candidate.value
            value_end = trailing_mark_end(text, value_start, value_end, min_length=1)
            if (
                _harmless_shape(text, value_start, value_end)
                or shannon_entropy(text[value_start:value_end]) < self.min_bits_per_char
            ):
                return None
        return self._passing(view, token, *candidate.piece)

    def _passing(self, view: TextView, token: Interval, start: int, end: int) -> Interval | None:
        """Return the form of a candidate that the score is taken on, when it passes.

        The token's leading opener, which the candidate leaves out, is taken back in when it is no
        punctuation (`_opener_is_punctuation`), and when the form without it would be shorter than
        `min_length`, as a trailing mark is.
        """
        text = view.text
        token_start, token_end = token
        if (
            start == token_start + 1
            and text[token_start] in _OPENERS
            and (
                not _opener_is_punctuation(text, token_start, token_end)
                or strip_trailing_mark(text, start, end) - start < self.min_length
            )
        ):
            start = token_start
        end = trailing_mark_end(text, start, end, min_length=self.min_length)
        if end - start < self.min_length or view.touches_placeholder(start, end):
            return None
        value = text[start:end]
        if (
            _harmless_shape(text, start, end)
            or not any(character.isalpha() for character in value)
            or not any(character.isdigit() for character in value)
        ):
            return None
        return (start, end) if shannon_entropy(value) >= self.min_bits_per_char else None


def _opener_is_punctuation(text: str, start: int, end: int) -> bool:
    """Tell whether the `[` or `(` a token starts with is punctuation rather than part of a value.

    It is punctuation when the token holds Markdown link syntax `](`, or when the closer that matches
    it ends the token, not counting one trailing sentence mark or unbalanced closer, as in `(value)`
    or `[value],`. Otherwise, as in a generated password that starts with `(`, it belongs to the value.

    Returns:
        Whether the opener is punctuation.
    """
    if text.find('](', start, end) >= 0:
        return True
    opener = text[start]
    closer = _CLOSERS[opener]
    last = strip_trailing_mark(text, start, end) - 1
    depth = 0
    for offset in range(start + 1, last + 1):
        if text[offset] == opener:
            depth += 1
        elif text[offset] == closer:
            if depth == 0:
                return offset == last
            depth -= 1
    return False


def _holds_link(text: str, start: int, end: int) -> bool:
    """Tell whether a token holds a Markdown link: `[label](target)` with the label opened and the target closed.

    The label may hold brackets of its own, as in `[[label]](target)` or `items[keys[0]](argument)`,
    and the target balanced parentheses, as `split_markdown` reads it.

    Returns:
        Whether some `](` in the token has a `[` before it and a `)` closing its target.
    """
    middle = text.find('](', start, end)
    while middle >= 0:
        if text.rfind('[', start, middle) >= 0 and _target_closes(text, middle + 2, end):
            return True
        middle = text.find('](', middle + 2, end)
    return False


def _target_closes(text: str, start: int, end: int) -> bool:
    """Tell whether a link target that starts at an offset reaches the `)` that closes it before the end.

    Returns:
        Whether the closing `)` stands before `end`.
    """
    depth = 0
    for offset in range(start, end):
        if text[offset] == '(':
            depth += 1
        elif text[offset] == ')':
            if depth == 0:
                return True
            depth -= 1
    return False


def _harmless_shape(text: str, start: int, end: int) -> bool:
    """Tell whether a value has a shape that is no secret: only hexadecimal digits, a harmless shape or an inert value.

    Returns:
        Whether the value is excluded by its shape.
    """
    return (
        all(character in _HEX_DIGITS for character in text[start:end])
        or is_inert(text, start, end)
        or is_harmless(text, start, end)
    )

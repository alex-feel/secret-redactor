"""The stage that finds long random-looking values by their Shannon entropy."""

from secret_redactor._intervals import Interval
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages._harmless import is_harmless
from secret_redactor.stages._text import TextView
from secret_redactor.stages._text import is_inert
from secret_redactor.stages._text import shannon_entropy
from secret_redactor.stages._text import trailing_mark_end

__all__ = ['Entropy']

_HEX_DIGITS = frozenset('0123456789abcdefABCDEF')


class Entropy:
    """Finds long values whose characters are spread like a random string's.

    The candidates are the scanned tokens, split at Markdown link syntax; a piece that holds a URL is
    no candidate, because each URL component is judged by its position. A piece that opens with an
    identifier-like name and `=`, `:` or `:=` is scored twice: its value first, and when the value
    passes it is the finding, so a name is never masked with a long value; otherwise the whole piece,
    which is the finding when it passes. The whole piece is not scored when the value has a shape that
    is no secret (only hexadecimal digits, a digest, a uuid, a package file name or an inert value),
    so `COMMIT=<commit id>` stays as it is, nor when the value alone stays below `min_bits_per_char`,
    which makes the piece read as an ordinary assignment such as `LONG_SETTING_NAME=10`.

    A form is scored without one trailing sentence mark or unbalanced closer, unless that leaves it
    shorter than `min_length`. It passes when it has at least `min_length` characters, holds both a
    letter and a digit, is not made only of hexadecimal digits, is no digest, uuid or package file
    name, is no inert value, touches no placeholder, and its Shannon entropy is at least
    `min_bits_per_char` bits per character.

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
        spans: list[Span] = []
        for candidate in view.candidates():
            if candidate.value is not None:
                value = self._passing(view, *candidate.value)
                if value is not None:
                    spans.append(Span(*value, Kind.SECRET))
                    continue
                value_start, value_end = candidate.value
                if (
                    _harmless_shape(text, value_start, trailing_mark_end(text, value_start, value_end, min_length=1))
                    or shannon_entropy(text[value_start:value_end]) < self.min_bits_per_char
                ):
                    continue
            whole = self._passing(view, *candidate.piece)
            if whole is not None:
                spans.append(Span(*whole, Kind.SECRET))
        return spans

    def _passing(self, view: TextView, start: int, end: int) -> Interval | None:
        """Return the form of a candidate that the score is taken on, when it passes."""
        text = view.text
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

"""The stage that finds provider tokens by their shape."""

import re
from collections.abc import Sequence

from secret_redactor._intervals import intersect
from secret_redactor._intervals import union
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import KIND_GRAMMAR
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages._closed_tokens import ClosedTokens
from secret_redactor.stages._token_shapes_data import TokenShape
from secret_redactor.stages._token_shapes_data import builtin_token_shapes

__all__ = ['TokenShape', 'TokenShapes', 'builtin_token_shapes']

_KIND = re.compile(KIND_GRAMMAR, re.ASCII)


def _compile(shape: TokenShape) -> re.Pattern[str]:
    """Compile the pattern of one shape after checking the shape.

    Returns:
        The compiled pattern.

    Raises:
        ConfigurationError: When the pattern does not compile, has no group of the shape's number, or
            the kind is not a valid kind word.
    """
    try:
        pattern = re.compile(shape.pattern, re.ASCII)
    except re.error as error:
        raise ConfigurationError(f'the pattern of token shape {shape.id!r} does not compile: {error.msg}') from error
    if not 0 <= shape.group <= pattern.groups:
        raise ConfigurationError(f'token shape {shape.id!r} names group {shape.group}, which its pattern does not have')
    if not _KIND.fullmatch(shape.kind):
        raise ConfigurationError(f'token shape {shape.id!r} has a kind that is not one or more lowercase ASCII words')
    return pattern


class TokenShapes:
    """Finds provider tokens, such as access tokens and API keys, by their shape.

    Each shape is a pattern compiled with `re.ASCII`; a match is reported with the shape's kind. A match
    that shares a character with a placeholder of the configured form is no token, and a match in a
    token that such a placeholder borders is not reported: it is the rest of a token whose other part
    a placeholder replaced.

    Attributes:
        name: The stage name, `token-shapes`.
        placeholder: The placeholder form whose placeholders the stage never reports.
    """

    name = 'token-shapes'

    def __init__(
        self,
        shapes: Sequence[TokenShape] | None = None,
        *,
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
    ) -> None:
        """Compile the shapes.

        Args:
            shapes: The shapes to look for; the built-in table when omitted.
            placeholder: The placeholder form the redactor uses.

        A shape whose pattern does not compile under `re.ASCII`, whose group is not a group of its
        pattern, or whose kind is not one or more lowercase ASCII words separated by single spaces fails
        the construction with `ConfigurationError`.
        """
        self.placeholder = placeholder
        chosen = builtin_token_shapes() if shapes is None else tuple(shapes)
        self._shapes = tuple((shape, _compile(shape)) for shape in chosen)

    def detect(self, text: str, /) -> list[Span]:
        """Find the tokens in a text.

        Args:
            text: The text to search.

        Returns:
            One span per match of each shape that lies in no token a placeholder borders, in no
            particular order; matches of different shapes may overlap.
        """
        matches = self.matches(text)
        closed = ClosedTokens.of(text, self.placeholder)
        return [span for span in matches if closed.is_open(span.start, span.end)]

    def matches(self, text: str, /) -> list[Span]:
        """Find every match of every shape, also in a token that a placeholder borders.

        A stage that judges what is harmless needs every match, while `detect` leaves out the
        matches in a token that a placeholder borders, as every rule stage does.

        Args:
            text: The text to search.

        Returns:
            One span per match of each shape that shares no character with a placeholder, in no
            particular order; matches of different shapes may overlap.
        """
        placeholders = union((start, end) for start, end, _, _ in self.placeholder.finditer(text))
        spans: list[Span] = []
        for shape, pattern in self._shapes:
            for match in pattern.finditer(text):
                start, end = match.span(shape.group)
                if start < end and not intersect((start, end), placeholders):
                    spans.append(Span(start, end, shape.kind))
        return spans

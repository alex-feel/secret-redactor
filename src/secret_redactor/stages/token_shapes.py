"""The stage that finds provider tokens by their shape."""

import re
from collections.abc import Collection
from collections.abc import Sequence

from secret_redactor._intervals import intersect
from secret_redactor._intervals import union
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import KIND_GRAMMAR
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages._closed_tokens import ClosedTokens
from secret_redactor.stages._escaped_quotes import reads_escaped_quotes
from secret_redactor.stages._inert import InertValues
from secret_redactor.stages._inert import inert_values
from secret_redactor.stages._mark_kind_words import DEFAULT_MARK_KIND_WORDS
from secret_redactor.stages._mark_kind_words import mark_kind_words_setting
from secret_redactor.stages._token_shapes_data import TokenShape
from secret_redactor.stages._token_shapes_data import builtin_token_shapes
from secret_redactor.stages._typography import plain_quotes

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
    a placeholder replaced. A match that is an inert value, or one after the longest prefix its shape
    declares, as a prefix followed by sixteen of one character, is no token: it stands in for one. A
    match whose pattern names a `body` group is no token either when that part holds at least one
    character and is an inert value, as in a webhook URL whose token is sixteen or more of one letter or
    digit.

    Attributes:
        name: The stage name, `token-shapes`.
        mark_kind_words: The words a kind in another redaction tool's mark may be made of, as a frozenset
            of lowercase words.
        placeholder: The placeholder form whose placeholders the stage never reports.
    """

    name = 'token-shapes'

    def __init__(
        self,
        shapes: Sequence[TokenShape] | None = None,
        *,
        mark_kind_words: Collection[str] = DEFAULT_MARK_KIND_WORDS,
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
    ) -> None:
        """Set the stage up and compile the shapes.

        Args:
            shapes: The shapes to look for; the built-in table when omitted.
            mark_kind_words: The words a kind in another redaction tool's mark may be made of, as in
                `[REDACTED:password]`, compared without regard to case; it must be the redactor's
                `mark_kind_words`, and a redactor refuses other ones.
            placeholder: The placeholder form the redactor uses.

        A shape whose pattern does not compile under `re.ASCII`, whose group is not a group of its
        pattern, or whose kind is not one or more lowercase ASCII words separated by single spaces fails
        the construction with `ConfigurationError`, and so does a `mark_kind_words` that is a single
        string or a value that cannot be iterated, or holds an entry that is not a word of ASCII letters
        and digits.
        """
        self.placeholder = placeholder
        self.mark_kind_words = mark_kind_words_setting(mark_kind_words)
        self._inert = inert_values(self.mark_kind_words)
        chosen = builtin_token_shapes() if shapes is None else tuple(shapes)
        self._shapes = tuple((shape, _compile(shape)) for shape in chosen)

    @reads_escaped_quotes
    def detect(self, text: str, /) -> list[Span]:
        """Find the tokens in a text.

        The text is read with its typographic quotes as plain ones (`plain_quotes`).

        Args:
            text: The text to search.

        Returns:
            One span per match of each shape that lies in no token a placeholder borders and does
            not stand in for a token, in no particular order; matches of different shapes may overlap.
        """
        text = plain_quotes(text)
        matches = self.matches(text)
        closed = ClosedTokens.of(text, self.placeholder)
        return [span for span in matches if closed.is_open(span.start, span.end)]

    def matches(self, text: str, /) -> list[Span]:
        """Find the matches of every shape that stand in for no token, also in a token that a placeholder borders.

        A stage that judges what is harmless needs these matches, also in a token that a placeholder
        borders, while `detect` leaves those out, as every rule stage does. A match that stands in
        for a token is left out here as in `detect`.

        Args:
            text: The text to search.

        Returns:
            One span per match of each shape that shares no character with a placeholder and does
            not stand in for a token (`_stands_in`, `_body_stands_in`), in no particular order; matches of different
            shapes may overlap.
        """
        placeholders = union((start, end) for start, end, _, _ in self.placeholder.finditer(text))
        spans: list[Span] = []
        for shape, pattern in self._shapes:
            for match in pattern.finditer(text):
                start, end = match.span(shape.group)
                if (
                    start < end
                    and not intersect((start, end), placeholders)
                    and not _stands_in(text, start, end, shape, self._inert)
                    and not _body_stands_in(text, match, pattern, self._inert)
                ):
                    spans.append(Span(start, end, shape.kind))
        return spans


def _body_stands_in(text: str, match: re.Match[str], pattern: re.Pattern[str], inert: InertValues) -> bool:
    """Tell whether the part of a match that a pattern names `body` stands in for a generated value.

    It does when the pattern has a group named `body`, that group took part in the match with at
    least one character, and the characters it matched are inert (`inert`). A group that took no
    part in the match, or matched no character, leaves the match a token.

    Returns:
        Whether the match's `body` stands in for a generated value.
    """
    if 'body' not in pattern.groupindex:
        return False
    start, end = match.span('body')
    return start < end and inert.is_inert(text, start, end)


def _stands_in(text: str, start: int, end: int, shape: TokenShape, inert: InertValues) -> bool:
    """Tell whether a match stands in for a token rather than being one.

    It does when the matched text is inert as a whole (`inert`), or when, after the longest
    prefix the shape declares that the matched text starts with, at least one character follows and
    everything that follows is inert, as a prefix followed by sixteen of one character or by a run of
    `x` is. A prefix is compared without regard to case when the shape's pattern starts with `(?i)`,
    and letter for letter otherwise.

    Returns:
        Whether the match stands in for a token.
    """
    if inert.is_inert(text, start, end):
        return True
    fold = shape.pattern.startswith('(?i)')
    matched = text[start:end].casefold() if fold else text[start:end]
    longest = max(
        (len(prefix) for prefix in shape.prefixes if matched.startswith(prefix.casefold() if fold else prefix)), default=0
    )
    return 0 < longest < end - start and inert.is_inert(text, start + longest, end)

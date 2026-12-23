"""The opt-in stage that finds passwords by the character classes they mix, with no naming word.

It is not among `default_rules()`, nor among `default_steps(model)`: on ordinary issue and log text
most of its findings are parts of paths, routes and calls. `LonePasswords`, in `default_rules()`,
reports the same shape only where a value stands alone beside an account. Add this stage to either
list, as in `Redactor([*default_rules(), PasswordShapes()])` or
`Redactor([*default_steps(model), PasswordShapes()])`.
"""

import string

from secret_redactor._intervals import Interval
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages._candidates import Candidate
from secret_redactor.stages._candidates import scored_form
from secret_redactor.stages._candidates import token_candidates
from secret_redactor.stages._closed_tokens import ClosedTokens
from secret_redactor.stages._inert import is_inert
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._text import TextView

__all__ = ['PasswordShapes']

_COUNTED_PUNCTUATION = frozenset(string.punctuation) - frozenset('.-_/:#@')
"""The punctuation that completes the classes: every printable ASCII punctuation mark except the
seven that file names, URLs, flags, identifiers, addresses, times and anchors are written with. A
backslash counts."""


class PasswordShapes:
    """Finds passwords that mix lowercase and uppercase letters, digits and punctuation.

    The candidates are the tokens and pieces the entropy rule reads (`token_candidates`), with a
    route as one candidate: only the entropy rule reads a route piece by piece. They are the tokens,
    split at Markdown link syntax, at a time of day between bars and at the parameters of a
    connection string, where a piece
    holding a URL, a link target, a token that a placeholder borders and a token that would hold the
    `=` of a parameter name running through a placeholder give no candidate. A parameter of a connection string gives
    its value, tested whole. Any other piece that opens with an identifier-like name and `=`, `:` or
    `:=` gives its value alone, and nothing when the value is empty, and so does a piece that opens a
    token with the dashes of a command-line option before such a name and `=`, as `--password=`
    does; dashes after a leading bracket open no option, so `(--opt=VALUE)` is tested whole, and the
    `+` of an added line of a unified diff opens no name, so `+NAME=VALUE` is tested whole.
    An option whose value opens with an inner name that names a secret, as `--from-literal=password=`
    does, gives the value after that inner name, and neither `=` counts (`option_inner_name`).
    A token
    that holds `](` with no link around it and no URL is tested whole when none of its pieces is a
    finding.
    The tested form leaves out a leading `[` or `(` that is punctuation and one trailing sentence
    mark or unbalanced closer before whitespace or the end of the text, each unless that makes it
    shorter than `min_length` (`scored_form`). So a password in brackets loses both brackets only
    when its closer stands before whitespace or the end of the text; before a sentence mark or a
    closing quote or backtick the closer is reported with it.

    A form is a password when it has at least `min_length` characters, all printable ASCII, holds at
    least one lowercase letter, one uppercase letter, one digit and one punctuation mark other than
    `.`, `-`, `_`, `/`, `:`, `#` and `@`, and is not an inert value.

    Attributes:
        name: The stage name, `password-shapes`.
        placeholder: The placeholder form whose placeholders are hard delimiters.
        min_length: The shortest password the stage reports.
        naming_words: The naming words that tell a parameter name that names a secret.
    """

    name = 'password-shapes'

    def __init__(
        self,
        *,
        naming_words: NamingWords | None = None,
        min_length: int = 8,
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
    ) -> None:
        """Configure the stage.

        Args:
            naming_words: The naming words that tell a parameter name that names a secret, which
                decides whether a token with one `;` is split at it as a connection string; the
                built-in English and Russian words when omitted. Give the stage the words
                `KeyValues` and `Entropy` get, so all three read the same names.
            min_length: The shortest password the stage reports. NIST SP 800-63B-4 lets a service
                accept passwords as short as eight characters, and only together with a second
                factor; below that, ordinary short strings mix the four classes more often.
            placeholder: The placeholder form the redactor uses.

        Raises:
            ConfigurationError: When `min_length` is below 1.
        """
        if min_length < 1:
            raise ConfigurationError('min_length must be at least 1')
        self.min_length = min_length
        self.placeholder = placeholder
        self.naming_words = NamingWords.builtin() if naming_words is None else naming_words

    def detect(self, text: str, /) -> list[Span]:
        """Find the passwords in a text.

        Args:
            text: The text to search.

        Returns:
            One `password` span per candidate that has the shape, left to right.
        """
        return self._spans(TextView(text, self.placeholder))

    def _spans(self, view: TextView, closed: ClosedTokens | None = None) -> list[Span]:
        """Find the passwords in a scanned text, for `detect` and for a stage that scanned it already.

        Args:
            view: The text, scanned with this stage's placeholder form.
            closed: The closed regions of the same view, when the caller has found them already.

        Returns:
            One `password` span per candidate that has the shape, left to right.
        """
        spans: list[Span] = []
        for token in token_candidates(view, self.naming_words, closed=closed):
            found = [found for candidate in token.pieces if (found := self._tested(view, token.token, candidate))]
            if not found and token.whole is not None:
                whole = self._tested(view, token.token, token.whole)
                found = [] if whole is None else [whole]
            spans.extend(Span(*interval, Kind.PASSWORD) for interval in found)
        return spans

    def _tested(self, view: TextView, token: Interval, candidate: Candidate) -> Interval | None:
        """Return the form of a candidate that has the shape: its value for an assignment, else the piece."""
        text = view.text
        if candidate.value is not None:
            start, end = candidate.value
        elif candidate.empty_value:
            return None
        else:
            start, end = candidate.piece
        start, end = scored_form(text, token, start, end, min_length=self.min_length)
        value = text[start:end]
        if (
            len(value) >= self.min_length
            and value.isascii()
            and value.isprintable()
            and any(character.islower() for character in value)
            and any(character.isupper() for character in value)
            and any(character.isdigit() for character in value)
            and not _COUNTED_PUNCTUATION.isdisjoint(value)
            and not is_inert(text, start, end)
        ):
            return start, end
        return None

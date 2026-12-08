"""The stage that finds the values of authorization and API-key headers."""

from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Span
from secret_redactor.stages._anchors import in_cut_token
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView
from secret_redactor.stages._text import is_inert

__all__ = ['AuthHeaders']


class AuthHeaders:
    """Finds the values of HTTP headers that carry credentials.

    `Authorization: Bearer ...` and `Authorization: Token ...` give a token, `Authorization: Basic ...`
    a password, and the headers `X-Api-Key`, `Api-Key`, `X-Auth-Token`, `Private-Token` and
    `X-Access-Token` an API key or a token. A header matches bare, inside `-H "..."` and in JSON-like
    `"Authorization": "Bearer ..."`, with any case, and its value runs to a quote, a backtick or
    whitespace. A value that stands in for a secret, such as `$TOKEN` or `<token>`, and a value that
    touches a placeholder are not reported, and a header name in a token that a placeholder borders,
    or right after one, anchors nothing.

    Attributes:
        name: The stage name, `auth-headers`.
        placeholder: The placeholder form whose placeholders are hard delimiters.
    """

    name = 'auth-headers'

    def __init__(self, *, placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER) -> None:
        """Set the placeholder form.

        Args:
            placeholder: The placeholder form the redactor uses.
        """
        self.placeholder = placeholder

    def detect(self, text: str, /) -> list[Span]:
        """Find the header values in a text.

        Args:
            text: The text to search.

        Returns:
            One span per header value, sorted by start.
        """
        view = TextView(text, self.placeholder)
        return [
            Span(position.start, position.end, position.kind)
            for position in credential_positions(view)
            if position.source is CredentialSource.HEADER
            and not is_inert(text, position.start, position.end)
            and not view.touches_placeholder(position.start, position.end)
            and not any(in_cut_token(view, anchor) for anchor in position.anchors)
        ]

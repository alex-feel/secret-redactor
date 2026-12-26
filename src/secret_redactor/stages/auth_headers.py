"""The stage that finds the values of authorization and API-key headers."""

from collections.abc import Collection

from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Span
from secret_redactor.stages._client_ports import DEFAULT_CLIENT_PORTS
from secret_redactor.stages._client_ports import client_ports_setting
from secret_redactor.stages._closed_tokens import ClosedTokens
from secret_redactor.stages._mark_kind_words import DEFAULT_MARK_KIND_WORDS
from secret_redactor.stages._mark_kind_words import mark_kind_words_setting
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView

__all__ = ['AuthHeaders']


class AuthHeaders:
    """Finds the values of HTTP headers that carry credentials.

    `Authorization: Bearer ...` and `Authorization: Token ...` give a token, `Authorization: Basic ...`
    a password, the vendor scheme words `Splunk`, `SSWS`, `Bot` and `Zoho-oauthtoken` a token and
    `GenieKey`, `DeepL-Auth-Key`, `Klaviyo-API-Key` and `ApiKey` an API key, for a value of 8
    characters or more that holds a digit and has the shape of a secret, and the headers `X-Api-Key`,
    `Api-Key`, `X-Auth-Token`, `Private-Token` and `X-Access-Token` an API key or a token. A header
    matches bare, inside `-H "..."` and in JSON-like `"Authorization": "Bearer ..."`, with any case,
    and its value runs to a quote, a backtick or whitespace. A value that stands in for a secret, such
    as `$TOKEN` or `<token>`, is not reported, nothing is reported in a token that a placeholder
    borders, and a header name in such a token, or right after a placeholder, anchors nothing.

    Attributes:
        name: The stage name, `auth-headers`.
        placeholder: The placeholder form whose placeholders are hard delimiters.
    """

    name = 'auth-headers'

    def __init__(
        self,
        *,
        client_ports: Collection[str] = DEFAULT_CLIENT_PORTS,
        mark_kind_words: Collection[str] = DEFAULT_MARK_KIND_WORDS,
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
    ) -> None:
        """Set the stage up.

        Args:
            client_ports: The values glued to the `-p` of a MySQL or MariaDB client that are a port, not a
                password, as a collection of digit strings; it must be the redactor's `client_ports`, and a
                redactor refuses other ones. A single string, a value that cannot be iterated or an entry that
                is not a string of ASCII digits raises `ConfigurationError`.
            mark_kind_words: The words a kind in another redaction tool's mark may be made of, as in
                `[REDACTED:password]`, compared without regard to case; it must be the redactor's
                `mark_kind_words`, and a redactor refuses other ones. A single string, a value that cannot
                be iterated or an entry that is not a word of ASCII letters and digits raises
                `ConfigurationError`.
            placeholder: The placeholder form the redactor uses.
        """
        self.placeholder = placeholder
        self.mark_kind_words = mark_kind_words_setting(mark_kind_words)
        self.client_ports = client_ports_setting(client_ports)

    def detect(self, text: str, /) -> list[Span]:
        """Find the header values in a text.

        Args:
            text: The text to search.

        Returns:
            One span per header value, sorted by start.
        """
        view = TextView(text, self.placeholder, client_ports=self.client_ports, mark_kind_words=self.mark_kind_words)
        closed = ClosedTokens(view)
        return [
            Span(position.start, position.end, position.kind)
            for position in credential_positions(view)
            if position.source is CredentialSource.HEADER
            and not view.inert.is_inert(text, position.start, position.end)
            and closed.reportable(position.start, position.end, position.anchors)
        ]

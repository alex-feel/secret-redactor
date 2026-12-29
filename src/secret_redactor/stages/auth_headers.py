"""The stage that finds the values of authorization and API-key headers."""

from collections.abc import Collection

from secret_redactor._intervals import Interval
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Span
from secret_redactor.stages._closed_tokens import ClosedTokens
from secret_redactor.stages._escaped_quotes import reads_escaped_quotes
from secret_redactor.stages._mark_kind_words import DEFAULT_MARK_KIND_WORDS
from secret_redactor.stages._mark_kind_words import mark_kind_words_setting
from secret_redactor.stages._positions import CredentialPosition
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import authorization_schemes
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView
from secret_redactor.stages._typography import plain_quotes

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
        mark_kind_words: The words a kind in another redaction tool's mark may be made of, as a frozenset
            of lowercase words.
        placeholder: The placeholder form whose placeholders are hard delimiters.
    """

    name = 'auth-headers'

    def __init__(
        self,
        *,
        mark_kind_words: Collection[str] = DEFAULT_MARK_KIND_WORDS,
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
    ) -> None:
        """Set the stage up.

        Args:
            mark_kind_words: The words a kind in another redaction tool's mark may be made of, as in
                `[REDACTED:password]`, compared without regard to case; it must be the redactor's
                `mark_kind_words`, and a redactor refuses other ones. A single string, a value that cannot
                be iterated or an entry that is not a word of ASCII letters and digits raises
                `ConfigurationError`.
            placeholder: The placeholder form the redactor uses.
        """
        self.placeholder = placeholder
        self.mark_kind_words = mark_kind_words_setting(mark_kind_words)

    @reads_escaped_quotes
    def detect(self, text: str, /) -> list[Span]:
        """Find the header values in a text.

        The text is read with its typographic quotes as plain ones (`plain_quotes`).

        Args:
            text: The text to search.

        Returns:
            One span per header value, sorted by start.
        """
        text = plain_quotes(text)
        view = TextView(text, self.placeholder, mark_kind_words=self.mark_kind_words)
        closed = ClosedTokens(view)
        return [
            Span(position.start, position.end, position.kind)
            for position in credential_positions(view)
            if position.source is CredentialSource.HEADER and _reports(view, closed, position)
        ]

    def scheme_words(self, view: TextView, /) -> list[Interval]:
        """Find the scheme words of the `Authorization` headers whose value, as the header reader ends it, the stage reports.

        The value is judged as `authorization_schemes` gives it, which can run past what `detect` reports,
        as for a value that opens with a command substitution holding another stand-in: there `detect`
        reports the part before the stand-in and no scheme word is found.

        Args:
            view: The scanned text, scanned with the stage's placeholder form and mark-kind words.

        Returns:
            One interval per such header, from the start of the scheme word to the start of the
            value, the blanks between them included, sorted by start.
        """
        closed: ClosedTokens | None = None
        words: list[Interval] = []
        for word, position in authorization_schemes(view):
            if closed is None:
                closed = ClosedTokens(view)
            if _reports(view, closed, position):
                words.append(word)
        return sorted(words)


def _reports(view: TextView, closed: ClosedTokens, position: CredentialPosition) -> bool:
    """Tell whether the stage reports a header value.

    Returns:
        Whether the value is not inert, also once the code marks glued after it are set aside
        (`InertValues.is_inert_before_marks`), and no placeholder borders its token or the token of an anchor.
    """
    inert = view.inert
    return (
        not inert.is_inert(view.text, position.start, position.end)
        and not inert.is_inert_before_marks(view.text, position.start, position.end)
        and closed.reportable(position.start, position.end, position.anchors)
    )

"""The stage that finds credentials by their place in URLs, connection strings and `curl -u` arguments."""

from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages._anchors import in_cut_token
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView
from secret_redactor.stages._text import is_inert

__all__ = ['UrlCredentials']

_SOURCES = frozenset(
    {
        CredentialSource.USERINFO,
        CredentialSource.QUERY,
        CredentialSource.CONNECTION_STRING,
        CredentialSource.CURL_USER,
        CredentialSource.BOT_PATH,
    }
)


class UrlCredentials:
    """Finds credentials by their position: a value there is a credential whatever it looks like.

    The positions are the password of a URL userinfo (`scheme://user:...@host`), a URL query or
    fragment value whose parameter name names a credential (`?token=...`), the `password=`, `pwd=` or
    `user password=` value of a connection string, the password of a `curl -u USER:...` argument, and
    the token of a `/bot<id>:<token>` URL path segment. A value that stands in for a secret, such as
    `${DB_PASSWORD}` or `***`, a value that touches a placeholder, and a value shorter than
    `min_length` are not reported.

    Attributes:
        name: The stage name, `url-credentials`.
        placeholder: The placeholder form whose placeholders are hard delimiters.
        min_length: The shortest value reported.
    """

    name = 'url-credentials'

    def __init__(self, *, min_length: int = 1, placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER) -> None:
        """Set the stage up.

        Args:
            min_length: The shortest value reported. The default reports every value, because the
                position alone makes it a credential and a short password is still a password.
            placeholder: The placeholder form the redactor uses.

        Raises:
            ConfigurationError: When `min_length` is below 1.
        """
        if min_length < 1:
            raise ConfigurationError('min_length must be at least 1')
        self.min_length = min_length
        self.placeholder = placeholder

    def detect(self, text: str, /) -> list[Span]:
        """Find the credentials in a text.

        Args:
            text: The text to search.

        Returns:
            One span per credential, sorted by start.
        """
        view = TextView(text, self.placeholder)
        return [
            Span(position.start, position.end, position.kind)
            for position in credential_positions(view)
            if position.source in _SOURCES
            and position.end - position.start >= self.min_length
            and not is_inert(text, position.start, position.end)
            and not view.touches_placeholder(position.start, position.end)
            and not _in_cut_url(view, position.start)
        ]


def _in_cut_url(view: TextView, offset: int) -> bool:
    """Tell whether an offset lies in a URL that starts in a token a placeholder cuts.

    Such a URL is the rest of a longer one whose earlier part a placeholder replaced, such as a URL
    that stood in the path or query of another, and the original held no URL starting there.

    Returns:
        Whether the URL holding the offset starts in a cut token.
    """
    url = view.url_containing(offset)
    return url is not None and in_cut_token(view, url.start)

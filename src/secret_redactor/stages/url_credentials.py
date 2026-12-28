"""The stage that finds credentials by their place in URLs, connection strings, `curl -u` arguments and client commands."""

from collections.abc import Collection

from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages._client_ports import DEFAULT_CLIENT_PORTS
from secret_redactor.stages._client_ports import client_ports_setting
from secret_redactor.stages._closed_tokens import ClosedTokens
from secret_redactor.stages._escaped_quotes import reads_escaped_quotes
from secret_redactor.stages._mark_kind_words import DEFAULT_MARK_KIND_WORDS
from secret_redactor.stages._mark_kind_words import mark_kind_words_setting
from secret_redactor.stages._password_option_clients import DEFAULT_PASSWORD_OPTION_CLIENTS
from secret_redactor.stages._password_option_clients import password_option_clients_setting
from secret_redactor.stages._positions import URL_STAND_IN_SOURCES
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._positions import is_url_stand_in
from secret_redactor.stages._text import TextView

__all__ = ['UrlCredentials']

_SOURCES = frozenset(
    {
        CredentialSource.USERINFO,
        CredentialSource.QUERY,
        CredentialSource.CONNECTION_STRING,
        CredentialSource.CURL_USER,
        CredentialSource.CLIENT_PASSWORD,
        CredentialSource.OPTION_PASSWORD,
        CredentialSource.BOT_PATH,
    }
)


class UrlCredentials:
    """Finds credentials by their position: a value there is a credential whatever it looks like, but for a stand-in.

    The positions are the password of a URL userinfo (`scheme://user:...@host`), a URL query or
    fragment value whose parameter name names a credential (`?token=...`), the `password=`, `pwd=` or
    `user password=` value of a connection string, the value of a command-line option named
    `password` or `pwd` (`--password=...`, `-password=...`, `--pwd=...`) unless it is a path as a
    whole, the password of a `curl -u USER:...` argument, the password glued to the `-p` of a MySQL or
    MariaDB client (`mysql -u app -p...`), the word after the password option of a client whose
    documentation prints its password there (`sqlcmd -P ...`, `redis-cli -a ...`,
    `docker login -p ...`, `ldapsearch -w ...`), also as the quoted item after that option in a
    bracketed list (`["redis-cli", "-a", "..."]`), and the token of a `/bot<id>:<token>` URL path segment.
    An option whose value opens with an inner `password=` or `pwd=`, as `--from-literal=password=...`
    does, gives the value after that inner name the same way.
    A value that stands in for a secret, such as
    `${DB_PASSWORD}` or `***`, also with a run of `,`, `;`, `)`, `]`, `}`, `.` and `:` glued after it,
    as `$PW;` (`InertValues.is_inert_before_marks`), and a value shorter than `min_length` are not
    reported, and nothing
    is reported in a token that a placeholder borders, nor anchors there: such a value, URL,
    connection-string parameter, option, `curl` or flag is the rest of a token whose other part a
    placeholder replaced.
    A userinfo password or a credential-named query or fragment value made of ASCII capital letters
    in two or more parts joined by single `_`, such as `YOUR_API_KEY` or `API_KEY_HERE`, stands in
    for one too (`is_url_stand_in`).

    Attributes:
        name: The stage name, `url-credentials`.
        client_ports: The values glued to the `-p` of a MySQL or MariaDB client that are a port, not a
            password, as a frozenset of digit strings.
        mark_kind_words: The words a kind in another redaction tool's mark may be made of, as a frozenset
            of lowercase words.
        password_option_clients: The clients that take their password as the word after one of their
            options, as a frozenset of entries such as `'sqlcmd -P'`.
        placeholder: The placeholder form whose placeholders are hard delimiters.
        min_length: The shortest value reported.
    """

    name = 'url-credentials'

    def __init__(
        self,
        *,
        min_length: int = 1,
        client_ports: Collection[str] = DEFAULT_CLIENT_PORTS,
        mark_kind_words: Collection[str] = DEFAULT_MARK_KIND_WORDS,
        password_option_clients: Collection[str] = DEFAULT_PASSWORD_OPTION_CLIENTS,
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
    ) -> None:
        """Set the stage up.

        Args:
            min_length: The shortest value reported. The default reports every value, because the
                position alone makes it a credential and a short password is still a password.
            client_ports: The values glued to the `-p` of a MySQL or MariaDB client that are a port, not a
                password, as a collection of digit strings; it must be the redactor's `client_ports`, and a
                redactor refuses other ones.
            mark_kind_words: The words a kind in another redaction tool's mark may be made of, as in
                `[REDACTED:password]`, compared without regard to case; it must be the redactor's
                `mark_kind_words`, and a redactor refuses other ones.
            password_option_clients: The clients that take their password as the word after one of their
                options, each entry a client's words and then that option, as in `'sqlcmd -P'`; it must be
                the redactor's `password_option_clients`, and a redactor refuses other ones.
            placeholder: The placeholder form the redactor uses.

        Raises:
            ConfigurationError: When `min_length` is below 1, or `client_ports` is a single string or
                a value that cannot be iterated, or holds an entry that is not a string of ASCII digits,
                or `mark_kind_words` is a single string or a value that cannot be iterated, or holds an
                entry that is not a word of ASCII letters and digits, or `password_option_clients` is a
                single string or a value that cannot be iterated, or holds an entry that is not client
                words followed by one option.
        """
        if min_length < 1:
            raise ConfigurationError('min_length must be at least 1')
        self.min_length = min_length
        self.placeholder = placeholder
        self.mark_kind_words = mark_kind_words_setting(mark_kind_words)
        self.client_ports = client_ports_setting(client_ports)
        self.password_option_clients = password_option_clients_setting(password_option_clients)

    @reads_escaped_quotes
    def detect(self, text: str, /) -> list[Span]:
        """Find the credentials in a text.

        Args:
            text: The text to search.

        Returns:
            One span per credential, sorted by start.
        """
        view = TextView(
            text,
            self.placeholder,
            client_ports=self.client_ports,
            mark_kind_words=self.mark_kind_words,
            password_option_clients=self.password_option_clients,
        )
        closed = ClosedTokens(view)
        return [
            Span(position.start, position.end, position.kind)
            for position in credential_positions(view)
            if position.source in _SOURCES
            and position.end - position.start >= self.min_length
            and not view.inert.is_inert(text, position.start, position.end)
            and not view.inert.is_inert_before_marks(text, position.start, position.end)
            and not (position.source in URL_STAND_IN_SOURCES and is_url_stand_in(text, position.start, position.end))
            and closed.reportable(position.start, position.end, position.anchors)
        ]

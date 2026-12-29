"""The built-in rule stages in their default order."""

from collections.abc import Collection

from secret_redactor._occurrences import DEFAULT_MIN_REPEAT_LENGTH
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._stage import Stage
from secret_redactor.stages._client_ports import DEFAULT_CLIENT_PORTS
from secret_redactor.stages._endpoint_suffixes import DEFAULT_ENDPOINT_SUFFIXES
from secret_redactor.stages._endpoint_suffixes import endpoint_suffixes_setting
from secret_redactor.stages._field_name_letters import DEFAULT_MIN_FIELD_NAME_LETTERS
from secret_redactor.stages._mark_kind_words import DEFAULT_MARK_KIND_WORDS
from secret_redactor.stages._mark_kind_words import mark_kind_words_setting
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._password_option_clients import DEFAULT_PASSWORD_OPTION_CLIENTS
from secret_redactor.stages._url_examples import DEFAULT_URL_EXAMPLE_WORDS
from secret_redactor.stages._url_examples import DEFAULT_URL_TEMPLATE_PASSWORDS
from secret_redactor.stages._url_examples import DEFAULT_URL_TEMPLATE_USERS
from secret_redactor.stages.auth_headers import AuthHeaders
from secret_redactor.stages.entropy import Entropy
from secret_redactor.stages.key_values import KeyValues
from secret_redactor.stages.keywords import Keywords
from secret_redactor.stages.lone_passwords import LonePasswords
from secret_redactor.stages.private_keys import PrivateKeys
from secret_redactor.stages.token_shapes import TokenShapes
from secret_redactor.stages.url_credentials import UrlCredentials

__all__ = ['default_rules']


def default_rules(
    *,
    placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
    naming_words: NamingWords | None = None,
    min_repeat_length: int = DEFAULT_MIN_REPEAT_LENGTH,
    client_ports: Collection[str] = DEFAULT_CLIENT_PORTS,
    endpoint_suffixes: Collection[str] = DEFAULT_ENDPOINT_SUFFIXES,
    mark_kind_words: Collection[str] = DEFAULT_MARK_KIND_WORDS,
    min_field_name_letters: int = DEFAULT_MIN_FIELD_NAME_LETTERS,
    password_option_clients: Collection[str] = DEFAULT_PASSWORD_OPTION_CLIENTS,
    url_example_words: Collection[str] = DEFAULT_URL_EXAMPLE_WORDS,
    url_template_passwords: Collection[str] = DEFAULT_URL_TEMPLATE_PASSWORDS,
    url_template_users: Collection[str] = DEFAULT_URL_TEMPLATE_USERS,
) -> list[Stage]:
    """Build the built-in rule stages with their default settings, in their default order.

    The order is `PrivateKeys`, `TokenShapes`, `UrlCredentials`, `AuthHeaders`, `KeyValues`,
    `Keywords`, `Entropy` and `LonePasswords`. When two of them give the same characters different
    specific kinds, the earlier one's kind wins, so a provider token keeps its shape's kind wherever
    it is assigned or named. The opt-in `PasswordShapes` stage is not among them; `LonePasswords`
    reports its shape only for a value that stands alone beside an account.

    Args:
        placeholder: The placeholder form every stage recognizes; it must be the redactor's.
        client_ports: The client ports given to `UrlCredentials` and `Keywords`, a collection of
            digit strings; it must be the redactor's `client_ports`, and a redactor refuses other
            ones.
        endpoint_suffixes: The endings of the host names of service endpoints that admit no caller
            by the host alone, given to `Entropy`; it must be the redactor's `endpoint_suffixes`, and
            a redactor refuses other ones.
        mark_kind_words: The words a kind in another redaction tool's mark may be made of, as in
            `[REDACTED:password]`, given to every stage built here that reads the inert test, all but
            `PrivateKeys`; it must be the redactor's `mark_kind_words`, and a redactor refuses other ones.
        min_field_name_letters: The fewest ASCII letters of a field name whose plain field is cut out of a
            finding over a run of fields joined by `&`, given to `KeyValues`, `Keywords` and `Entropy`;
            it must be the redactor's `min_field_name_letters`, and a redactor refuses another one.
        password_option_clients: The clients that take their password as the word after one of their
            options, given to `UrlCredentials` and `Keywords`, a collection of entries such as
            `'sqlcmd -P'`; it must be the redactor's `password_option_clients`, and a redactor refuses
            other ones.
        url_example_words: The words left as a URL userinfo password at a local or documentation host,
            compared as written, given to `UrlCredentials`, as in
            `DEFAULT_URL_EXAMPLE_WORDS | {'changeit'}`; an empty collection turns that reading off; it
            must be the redactor's `url_example_words`, and a redactor refuses other ones.
        url_template_passwords: The passwords of the template pair, left with a user of
            `url_template_users` at any host, given to `UrlCredentials`; it must be the
            redactor's `url_template_passwords`, and a redactor refuses other ones.
        url_template_users: The user names of the template pair, left with a password of
            `url_template_passwords` at any host, given to `UrlCredentials`; it must be the
            redactor's `url_template_users`, and a redactor refuses other ones.
        naming_words: The naming words given to `KeyValues`, `Keywords`, `Entropy` and
            `LonePasswords`, used as given; the built-in English and Russian words when omitted. To
            add a language to the built-in words, merge them:
            `NamingWords.builtin().merged(NamingWords.from_toml(path))`.
        min_repeat_length: The repeat length given to `Keywords`, which decides which other
            occurrences of a credential value end the search after a naming word inside it; it must
            be the redactor's `min_repeat_length`, and a redactor refuses a lower one.

    Returns:
        A new list of new stage objects.
    """
    words = mark_kind_words_setting(mark_kind_words)
    endpoints = endpoint_suffixes_setting(endpoint_suffixes)
    return [
        PrivateKeys(placeholder=placeholder),
        TokenShapes(mark_kind_words=words, placeholder=placeholder),
        UrlCredentials(
            client_ports=client_ports,
            mark_kind_words=words,
            password_option_clients=password_option_clients,
            url_example_words=url_example_words,
            url_template_passwords=url_template_passwords,
            url_template_users=url_template_users,
            placeholder=placeholder,
        ),
        AuthHeaders(mark_kind_words=words, placeholder=placeholder),
        KeyValues(
            naming_words=naming_words,
            mark_kind_words=words,
            min_field_name_letters=min_field_name_letters,
            placeholder=placeholder,
        ),
        Keywords(
            naming_words=naming_words,
            min_repeat_length=min_repeat_length,
            client_ports=client_ports,
            mark_kind_words=words,
            min_field_name_letters=min_field_name_letters,
            password_option_clients=password_option_clients,
            placeholder=placeholder,
        ),
        Entropy(
            naming_words=naming_words,
            endpoint_suffixes=endpoints,
            mark_kind_words=words,
            min_field_name_letters=min_field_name_letters,
            placeholder=placeholder,
        ),
        LonePasswords(naming_words=naming_words, mark_kind_words=words, placeholder=placeholder),
    ]

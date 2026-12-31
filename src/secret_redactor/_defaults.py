"""The default steps: a model stage that the allowlist cuts down, followed by the built-in rule stages."""

from collections.abc import Collection

from secret_redactor._combine import Step
from secret_redactor._combine import drop_prose
from secret_redactor._combine import veto
from secret_redactor._combine import widen
from secret_redactor._occurrences import DEFAULT_MIN_REPEAT_LENGTH
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._stage import Stage
from secret_redactor._stand_in import StandIn
from secret_redactor.stages._client_ports import DEFAULT_CLIENT_PORTS
from secret_redactor.stages._default_rules import default_rules
from secret_redactor.stages._endpoint_suffixes import DEFAULT_ENDPOINT_SUFFIXES
from secret_redactor.stages._field_name_letters import DEFAULT_MIN_FIELD_NAME_LETTERS
from secret_redactor.stages._link_phrases import DEFAULT_LINK_PHRASES
from secret_redactor.stages._mark_kind_words import DEFAULT_MARK_KIND_WORDS
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._password_option_clients import DEFAULT_PASSWORD_OPTION_CLIENTS
from secret_redactor.stages._resource_names import DEFAULT_RESOURCE_WORDS
from secret_redactor.stages._url_examples import DEFAULT_URL_EXAMPLE_WORDS
from secret_redactor.stages._url_examples import DEFAULT_URL_TEMPLATE_PASSWORDS
from secret_redactor.stages._url_examples import DEFAULT_URL_TEMPLATE_USERS
from secret_redactor.stages.allowlist import Allowlist

__all__ = ['default_steps']


def default_steps(
    model: Stage,
    *,
    placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
    naming_words: NamingWords | None = None,
    min_repeat_length: int = DEFAULT_MIN_REPEAT_LENGTH,
    client_ports: Collection[str] = DEFAULT_CLIENT_PORTS,
    endpoint_suffixes: Collection[str] = DEFAULT_ENDPOINT_SUFFIXES,
    link_phrases: Collection[str] = DEFAULT_LINK_PHRASES,
    mark_kind_words: Collection[str] = DEFAULT_MARK_KIND_WORDS,
    min_field_name_letters: int = DEFAULT_MIN_FIELD_NAME_LETTERS,
    password_option_clients: Collection[str] = DEFAULT_PASSWORD_OPTION_CLIENTS,
    url_example_words: Collection[str] = DEFAULT_URL_EXAMPLE_WORDS,
    url_template_passwords: Collection[str] = DEFAULT_URL_TEMPLATE_PASSWORDS,
    url_template_users: Collection[str] = DEFAULT_URL_TEMPLATE_USERS,
    resource_words: Collection[str] = DEFAULT_RESOURCE_WORDS,
    keep_prose_findings: bool = False,
) -> list[Step]:
    """Build the default steps around a model stage.

    The first step is the model. It reads a text that holds placeholders twice, as written and through
    `StandIn` with a stand-in word in place of each placeholder, the reading as written deciding inside
    a token a placeholder borders. Its findings are widened to the token components they share a
    character with and vetoed by the `Allowlist`, so the model never masks a harmless shape such as a
    link target, a commit id or the host of a URL. Between the two, the findings that are ordinary lowercase
    words of a sentence with no naming word near them are dropped (`drop_prose`), unless `keep_prose_findings`
    is set. The built-in rule stages of `default_rules()` follow in their default order. The opt-in
    `PasswordShapes` stage is not among them; `LonePasswords`, among the rule stages, reports its shape only for a
    value that stands alone beside an account.

    The caller keeps the model: the steps never close it.

    Args:
        model: The model stage, such as a `NewmeanStage`.
        placeholder: The placeholder form every built stage recognizes; it must be the redactor's.
        naming_words: The naming words given to the `Allowlist`, to the rule stages of
            `default_rules()` that read them and to `drop_prose`, where a form of one near a model
            finding keeps it, used as given; the built-in English and Russian words when omitted.
        min_repeat_length: The repeat length handed to `default_rules()` for its `Keywords` stage; it
            must be the redactor's `min_repeat_length`, and a redactor refuses a lower one.
        client_ports: The client ports given to the `Allowlist` and to the rule stages of
            `default_rules()` that read the password glued to a client's `-p`; it must be the
            redactor's `client_ports`, and a redactor refuses other ones.
        endpoint_suffixes: The endings of the host names of service endpoints that admit no caller by
            the host alone, given to the `Allowlist` and to the `Entropy` stage of `default_rules()`;
            it must be the redactor's `endpoint_suffixes`, and a redactor refuses other ones.
        link_phrases: The link phrases of issue trackers after which the `Allowlist` marks an issue key,
            given to it alone, as in `DEFAULT_LINK_PHRASES | {'fixes'}`.
        mark_kind_words: The words a kind in another redaction tool's mark may be made of, given to
            the `Allowlist` and to the rule stages of `default_rules()`; it must be the redactor's
            `mark_kind_words`, and a redactor refuses other ones.
        min_field_name_letters: The fewest ASCII letters of a field name whose plain field is cut, handed
            to `default_rules()` for its `KeyValues`, `Keywords` and `Entropy` stages; it must be the
            redactor's `min_field_name_letters`, and a redactor refuses another one.
        password_option_clients: The clients that take their password as the word after one of their
            options, given to the `Allowlist` and to the rule stages of `default_rules()` that read the
            credential positions; it must be the redactor's `password_option_clients`, and a redactor
            refuses other ones.
        url_example_words: The words left as a URL userinfo password at a local or documentation host,
            compared as written, given to the `Allowlist` and to `default_rules()`, as in
            `DEFAULT_URL_EXAMPLE_WORDS | {'changeit'}`; an empty collection turns that reading off; it
            must be the redactor's `url_example_words`, and a redactor refuses other ones.
        url_template_passwords: The passwords of the template pair, left with a user of
            `url_template_users` at any host, given to the `Allowlist` and to `default_rules()`; it must be the
            redactor's `url_template_passwords`, and a redactor refuses other ones.
        url_template_users: The user names of the template pair, left with a password of
            `url_template_passwords` at any host, given to the `Allowlist` and to `default_rules()`; it must be the
            redactor's `url_template_users`, and a redactor refuses other ones.
        resource_words: The words after which the `Allowlist` marks a token of the storage bucket name
            form `resource name`, as in `DEFAULT_RESOURCE_WORDS | {...}`; an empty collection turns that
            mark off. Only the allowlist reads them, so the redactor takes no such setting.
        keep_prose_findings: Whether the model's findings that are ordinary words of a sentence
            with no naming word near them are kept; by default they are dropped (`drop_prose`).

    Returns:
        A new list of steps with new rule and allowlist stages.
    """
    found = widen(StandIn(model, placeholder=placeholder))
    if not keep_prose_findings:
        found = drop_prose(found, naming_words=naming_words)
    return [
        veto(
            found,
            by=Allowlist(
                naming_words=naming_words,
                client_ports=client_ports,
                endpoint_suffixes=endpoint_suffixes,
                link_phrases=link_phrases,
                mark_kind_words=mark_kind_words,
                password_option_clients=password_option_clients,
                url_example_words=url_example_words,
                url_template_passwords=url_template_passwords,
                url_template_users=url_template_users,
                placeholder=placeholder,
                resource_words=resource_words,
            ),
        ),
        *default_rules(
            placeholder=placeholder,
            naming_words=naming_words,
            min_repeat_length=min_repeat_length,
            client_ports=client_ports,
            endpoint_suffixes=endpoint_suffixes,
            mark_kind_words=mark_kind_words,
            min_field_name_letters=min_field_name_letters,
            password_option_clients=password_option_clients,
            url_example_words=url_example_words,
            url_template_passwords=url_template_passwords,
            url_template_users=url_template_users,
        ),
    ]

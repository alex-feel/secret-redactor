"""The built-in rule stages in their default order."""

from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._stage import Stage
from secret_redactor.stages.auth_headers import AuthHeaders
from secret_redactor.stages.entropy import Entropy
from secret_redactor.stages.key_values import KeyValues
from secret_redactor.stages.keywords import Keywords
from secret_redactor.stages.private_keys import PrivateKeys
from secret_redactor.stages.token_shapes import TokenShapes
from secret_redactor.stages.url_credentials import UrlCredentials

__all__ = ['default_rules']


def default_rules(*, placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER) -> list[Stage]:
    """Build the built-in rule stages with their default settings, in their default order.

    The order is `PrivateKeys`, `TokenShapes`, `UrlCredentials`, `AuthHeaders`, `KeyValues`,
    `Keywords` and `Entropy`. When two of them give the same characters different specific kinds, the
    earlier one's kind wins, so a provider token keeps its shape's kind wherever it is assigned or
    named. The opt-in `PasswordShapes` stage is not among them.

    Args:
        placeholder: The placeholder form every stage recognizes; it must be the redactor's.

    Returns:
        A new list of new stage objects.
    """
    return [
        PrivateKeys(placeholder=placeholder),
        TokenShapes(placeholder=placeholder),
        UrlCredentials(placeholder=placeholder),
        AuthHeaders(placeholder=placeholder),
        KeyValues(placeholder=placeholder),
        Keywords(placeholder=placeholder),
        Entropy(placeholder=placeholder),
    ]

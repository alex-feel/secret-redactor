"""How the credential-position tests read a text: the value, kind and source of each position."""

from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Kind
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView

PLACEHOLDER = '[redacted password 1]'


def found(text: str, placeholder: PlaceholderFormat | None = None) -> list[tuple[str, Kind, CredentialSource]]:
    view = TextView(text) if placeholder is None else TextView(text, placeholder)
    return [(text[position.start : position.end], position.kind, position.source) for position in credential_positions(view)]

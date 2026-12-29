"""How the position, assignment and component tests read a text."""

import random
import string

from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Kind
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._components import token_components
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView

PLACEHOLDER = '[redacted password 1]'


def found(text: str, placeholder: PlaceholderFormat | None = None) -> list[tuple[str, Kind, CredentialSource]]:
    view = TextView(text) if placeholder is None else TextView(text, placeholder)
    return [(text[position.start : position.end], position.kind, position.source) for position in credential_positions(view)]


def assigned(text: str, placeholder: PlaceholderFormat | None = None) -> list[tuple[str, str]]:
    view = TextView(text) if placeholder is None else TextView(text, placeholder)
    return [(text[slice(*item.name)], text[slice(*item.value)]) for item in assignments(view)]


def components(text: str) -> list[str]:
    return [text[start:end] for start, end in token_components(TextView(text))]


def client_passwords(text: str, ports: frozenset[str] | None = None) -> list[str]:
    """Read the client passwords of a text.

    Returns:
        The text of each position of the client-password source.
    """
    view = TextView(text) if ports is None else TextView(text, client_ports=ports)
    return [
        text[position.start : position.end]
        for position in credential_positions(view)
        if position.source == CredentialSource.CLIENT_PASSWORD
    ]


def generated_bot_token(seed: int) -> str:
    generator = random.Random(seed)
    identifier = ''.join(generator.choices(string.digits, k=10))
    body = ''.join(generator.choices(string.ascii_letters + string.digits + '_-', k=34))
    return f'{identifier}:A{body}'

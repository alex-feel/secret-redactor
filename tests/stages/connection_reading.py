"""How the connection-string tests read a text: boundaries, assignments, positions, components and URLs."""

from secret_redactor._types import Kind
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._components import token_components
from secret_redactor.stages._connection import parameter_boundaries
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView

PASSWORD = 'Xy7!pw;9rd'
"""A password holding a `;` that starts no parameter."""


def boundaries(text: str) -> list[str]:
    return [text[offset : offset + 6] for offset in parameter_boundaries(text)]


def assigned(text: str) -> list[tuple[str, str]]:
    view = TextView(text)
    return [(text[slice(*item.name)], text[slice(*item.value)]) for item in assignments(view)]


def positions(text: str) -> list[tuple[str, Kind, CredentialSource]]:
    return [(text[p.start : p.end], p.kind, p.source) for p in credential_positions(TextView(text))]


def components(text: str) -> list[str]:
    return [text[start:end] for start, end in token_components(TextView(text))]


def urls(text: str) -> list[str]:
    return [text[url.start : url.end] for url in TextView(text).urls]

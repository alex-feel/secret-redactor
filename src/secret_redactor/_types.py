"""The value types that stages return and the redactor reports.

No type holds a secret value: findings carry offsets into the input text, so no `repr`, log line or
exception built from them can carry a secret. A caller who needs the value slices the text itself.
"""

from dataclasses import dataclass
from enum import StrEnum


class Kind(StrEnum):
    """The built-in kinds of secret.

    A member is a `str` equal to its word, so `Kind.API_KEY == 'api key'`.
    """

    PASSWORD = 'password'
    TOKEN = 'token'
    API_KEY = 'api key'
    PRIVATE_KEY = 'private key'
    SECRET = 'secret'
    """The fallback kind, for a secret no stage gave a more specific kind."""


KIND_GRAMMAR = r'[a-z]+(?: [a-z]+)*'
"""The words a kind may be: one or more lowercase ASCII words separated by single spaces.

Every `Kind` member matches it, and a custom stage may return any other word that matches it. The
grammar holds no digits, so the kind and the number in a placeholder can never be confused.
"""


@dataclass(frozen=True, slots=True)
class Span:
    """A region of text that a stage reports as a secret.

    Attributes:
        start: The code-point offset of the first character, into the exact string the stage was given.
        end: The code-point offset just past the last character.
        kind: A `Kind` member or a custom kind word matching `KIND_GRAMMAR`.
    """

    start: int
    end: int
    kind: str


@dataclass(frozen=True, slots=True)
class Finding:
    """A region of the input text that the redactor replaces.

    Attributes:
        start: The code-point offset of the first replaced character in the input text.
        end: The code-point offset just past the last replaced character.
        kind: The kind of the secret.
        stages: The names of every stage whose span contributed, in pipeline order; empty for a copy
            of a value that a stage found elsewhere in the text.
        placeholder: The text that replaces the region, such as `[redacted token 2]`.
    """

    start: int
    end: int
    kind: str
    stages: tuple[str, ...]
    placeholder: str


@dataclass(frozen=True, slots=True)
class Redaction:
    """A redacted text together with what was replaced in it.

    Attributes:
        text: The redacted text.
        findings: The replaced regions, sorted by start, with offsets into the input text.
    """

    text: str
    findings: tuple[Finding, ...]

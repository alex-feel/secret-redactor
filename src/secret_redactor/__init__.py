"""Remove secrets, and only secrets, from text people wrote.

The package finds passwords, tokens, API keys, private keys and credentials inside URLs and
connection strings through pluggable model and rule stages, and replaces each one with a typed,
numbered placeholder.
"""

from importlib.metadata import version

from secret_redactor._combine import Step
from secret_redactor._combine import confirm
from secret_redactor._combine import drop_prose
from secret_redactor._combine import veto
from secret_redactor._combine import widen
from secret_redactor._defaults import default_steps
from secret_redactor._fetch import fetch_model
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._redactor import Redactor
from secret_redactor._stage import Stage
from secret_redactor._stand_in import StandIn
from secret_redactor._types import Finding
from secret_redactor._types import Kind
from secret_redactor._types import Redaction
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.errors import FetchError
from secret_redactor.errors import ModelFilesError
from secret_redactor.errors import RedactorClosedError
from secret_redactor.errors import SecretRedactorError
from secret_redactor.errors import StageError

__all__ = [
    'DEFAULT_PLACEHOLDER',
    'ConfigurationError',
    'FetchError',
    'Finding',
    'Kind',
    'ModelFilesError',
    'PlaceholderFormat',
    'Redaction',
    'Redactor',
    'RedactorClosedError',
    'SecretRedactorError',
    'Span',
    'Stage',
    'StageError',
    'StandIn',
    'Step',
    '__version__',
    'confirm',
    'default_steps',
    'drop_prose',
    'fetch_model',
    'veto',
    'widen',
]

__version__ = version('secret-redactor')

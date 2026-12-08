"""Remove secrets, and only secrets, from text people wrote.

The package finds passwords, tokens, API keys, private keys and credentials inside URLs and
connection strings through pluggable model and rule stages, and replaces each one with a typed,
numbered placeholder.
"""

from importlib.metadata import version

from secret_redactor._fetch import fetch_model as fetch_model

__version__ = version('secret-redactor')

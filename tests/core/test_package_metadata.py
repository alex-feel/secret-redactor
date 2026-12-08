"""Tests of the version and the distribution metadata the package declares."""

from importlib.metadata import metadata
from importlib.metadata import version

import secret_redactor

DISTRIBUTION = 'secret-redactor'


def test_version_matches_installed_distribution() -> None:
    assert secret_redactor.__version__ == version(DISTRIBUTION)


def test_supported_python_floor() -> None:
    assert metadata(DISTRIBUTION)['Requires-Python'] == '>=3.12'

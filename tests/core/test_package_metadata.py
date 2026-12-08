"""Tests of the version and the distribution metadata the package declares."""

import subprocess
import sys
from importlib.metadata import metadata
from importlib.metadata import version

import secret_redactor

DISTRIBUTION = 'secret-redactor'

# Imports the package in a fresh interpreter whose distribution metadata reports a made-up version for
# every distribution, so the printed value shows where the package takes its version from.
VERSION_SOURCE_PROBE = """
import importlib.metadata

importlib.metadata.version = lambda name: 'probe-version-of-' + name

import secret_redactor

print(secret_redactor.__version__)
"""


def test_version_matches_installed_distribution() -> None:
    assert secret_redactor.__version__ == version(DISTRIBUTION)


def test_version_is_read_from_distribution_metadata() -> None:
    completed = subprocess.run(
        [sys.executable, '-c', VERSION_SOURCE_PROBE],
        capture_output=True,
        text=True,
        check=True,
    )

    assert completed.stdout.strip() == f'probe-version-of-{DISTRIBUTION}'


def test_supported_python_floor() -> None:
    assert metadata(DISTRIBUTION)['Requires-Python'] == '>=3.12'

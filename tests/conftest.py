"""Fixtures shared by the whole test suite."""

import os
from collections.abc import Mapping
from pathlib import Path

import pytest

MODEL_DIR_VARIABLE = 'SECRET_REDACTOR_TEST_MODEL_DIR'
FETCH_COMMAND = 'python -m secret_redactor fetch-model DIR'


def find_model_dir(environ: Mapping[str, str]) -> Path:
    """Return the model directory that the test environment names.

    A missing or empty variable, or one that names no directory, fails the calling test through
    `pytest.fail` with the fetch command in the message, so a test that needs the model never skips.

    Args:
        environ: The environment variables to read.

    Returns:
        The directory named by the test model variable.
    """
    value = environ.get(MODEL_DIR_VARIABLE, '').strip()
    if not value:
        pytest.fail(f'{MODEL_DIR_VARIABLE} is not set; fetch the model with `{FETCH_COMMAND}` and set it to DIR')
    directory = Path(value)
    if not directory.is_dir():
        pytest.fail(f'{MODEL_DIR_VARIABLE} names no directory: {directory}; fetch the model with `{FETCH_COMMAND}`')
    return directory


@pytest.fixture(scope='session')
def model_dir() -> Path:
    """Provide the model files to tests marked `model`.

    Returns:
        The directory that holds the model files.
    """
    return find_model_dir(os.environ)

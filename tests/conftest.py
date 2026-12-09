"""Fixtures and the Hypothesis profile shared by the whole test suite."""

import os
from collections.abc import Mapping
from pathlib import Path

import pytest
from hypothesis import HealthCheck
from hypothesis import settings

MODEL_DIR_VARIABLE = 'SECRET_REDACTOR_TEST_MODEL_DIR'
FETCH_COMMAND = 'python -m secret_redactor fetch-model DIR'
HYPOTHESIS_PROFILE = 'secret-redactor'


def without_too_slow(parent: settings) -> settings:
    """Return settings like `parent` that also suppress the `too_slow` health check.

    Hypothesis looks for constants in the modules a test imports, and it does so inside the first
    draw of a later property that asks for a constant. After a test that loads a model through
    `transformers`, which imports a few thousand modules, that one draw can take over a second, and
    `too_slow` then fails the property for slow data generation it did not cause. The profile that
    Hypothesis loads in CI suppresses the same check.

    Args:
        parent: The settings to extend.

    Returns:
        Settings equal to `parent` in everything but the suppressed health checks.
    """
    suppressed = [*dict.fromkeys([*parent.suppress_health_check, HealthCheck.too_slow])]
    return settings(parent, suppress_health_check=suppressed)


settings.register_profile(HYPOTHESIS_PROFILE, without_too_slow(settings()))
settings.load_profile(HYPOTHESIS_PROFILE)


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

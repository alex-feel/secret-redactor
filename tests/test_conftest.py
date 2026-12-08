"""Tests of the shared fixtures that locate the model files for model tests."""

from pathlib import Path

import pytest

from tests.conftest import FETCH_COMMAND
from tests.conftest import MODEL_DIR_VARIABLE
from tests.conftest import find_model_dir


def test_model_dir_is_the_named_directory(tmp_path: Path) -> None:
    assert find_model_dir({MODEL_DIR_VARIABLE: str(tmp_path)}) == tmp_path


@pytest.mark.parametrize('environ', [{}, {MODEL_DIR_VARIABLE: ''}, {MODEL_DIR_VARIABLE: '   '}])
def test_missing_or_empty_variable_fails_with_the_fetch_command(environ: dict[str, str]) -> None:
    with pytest.raises(pytest.fail.Exception, match=f'{MODEL_DIR_VARIABLE} is not set.*{FETCH_COMMAND}'):
        find_model_dir(environ)


def test_variable_naming_no_directory_fails_with_the_fetch_command(tmp_path: Path) -> None:
    missing = tmp_path / 'absent'
    with pytest.raises(pytest.fail.Exception, match=f'names no directory.*{FETCH_COMMAND}'):
        find_model_dir({MODEL_DIR_VARIABLE: str(missing)})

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


MODEL_TEST = """
def test_needs_model(model_dir):
    assert model_dir.is_dir()
"""


def run_model_test(pytester: pytest.Pytester) -> pytest.RunResult:
    pytester.makeconftest('from tests.conftest import model_dir')
    pytester.makepyfile(MODEL_TEST)
    return pytester.runpytest('-p', 'no:asyncio', '-W', 'error')


def test_model_test_receives_the_directory_from_the_environment(
    pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(MODEL_DIR_VARIABLE, str(tmp_path))
    run_model_test(pytester).assert_outcomes(passed=1)


def test_model_test_fails_and_never_skips_without_the_variable(
    pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(MODEL_DIR_VARIABLE, raising=False)
    result = run_model_test(pytester)
    result.assert_outcomes(errors=1)
    result.stdout.fnmatch_lines([f'*{MODEL_DIR_VARIABLE} is not set*{FETCH_COMMAND}*'])

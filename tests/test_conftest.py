"""Tests of the shared test configuration: the fixtures that locate the model files and the Hypothesis profile."""

import inspect
from pathlib import Path

import pytest
from hypothesis import HealthCheck
from hypothesis import settings

from tests.conftest import FETCH_COMMAND
from tests.conftest import MODEL_DIR_VARIABLE
from tests.conftest import find_model_dir
from tests.conftest import without_too_slow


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


def test_the_suite_runs_under_a_profile_that_suppresses_the_too_slow_health_check() -> None:
    assert HealthCheck.too_slow in settings().suppress_health_check


PARENTS = {
    'the plain profile': settings.get_profile('default'),
    'the CI profile': settings.get_profile('ci'),
    'a profile with a suppression of its own': settings(suppress_health_check=[HealthCheck.filter_too_much], max_examples=7),
}


@pytest.mark.parametrize('parent', PARENTS.values(), ids=PARENTS.keys())
def test_the_profile_changes_no_other_setting_of_the_profile_it_extends(parent: settings) -> None:
    kept = [
        name
        for name in inspect.signature(settings.__init__).parameters
        if name not in {'self', 'parent', 'suppress_health_check'}
    ]

    child = without_too_slow(parent)

    assert sorted(check.name for check in child.suppress_health_check) == sorted(
        {check.name for check in parent.suppress_health_check} | {HealthCheck.too_slow.name}
    )
    assert 'deadline' in kept
    assert [name for name in kept if getattr(child, name) != getattr(parent, name)] == []


SLOW_DRAW = """
import time

from hypothesis import given
from hypothesis import settings
from hypothesis import strategies as st

from tests.conftest import without_too_slow

PLAIN = settings.get_profile('default')


def integers_with_a_draw_that_takes_over_a_second():
    draws = []

    def slow_on_the_second_draw(value):
        draws.append(value)
        if len(draws) == 2:
            time.sleep(1.2)
        return value

    return st.integers().map(slow_on_the_second_draw)


@settings(PLAIN)
@given(integers_with_a_draw_that_takes_over_a_second())
def test_under_the_plain_profile(value):
    assert isinstance(value, int)


@settings(without_too_slow(PLAIN))
@given(integers_with_a_draw_that_takes_over_a_second())
def test_under_the_suite_profile(value):
    assert isinstance(value, int)
"""


def test_a_property_with_a_draw_that_takes_over_a_second_passes_under_the_profile_and_fails_without_it(
    pytester: pytest.Pytester,
) -> None:
    pytester.makepyfile(SLOW_DRAW)

    result = pytester.runpytest('-p', 'no:asyncio', '-W', 'error')

    result.assert_outcomes(passed=1, failed=1)
    result.stdout.fnmatch_lines(['*FailedHealthCheck*', 'FAILED *::test_under_the_plain_profile*'])

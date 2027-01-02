"""Tests of the summary check `CI passed`, the quality gate beside it and the job of the version-dependent tests.

`CI passed` needs every other job of `.github/workflows/test.yml` and stands for them as one check. Its
verdict step runs here with made-up job results, the way GitHub Actions runs it.
"""

import re
from pathlib import Path
from typing import Any

import pytest

from tests.test_contribution_workflows import EXPRESSION
from tests.test_workflows import RELEASE_BRANCH_PREFIX
from tests.test_workflows import RELEASE_SKIP
from tests.test_workflows import RELEASE_SKIPPABLE_JOBS
from tests.test_workflows import ROOT
from tests.test_workflows import WORKFLOWS
from tests.test_workflows import all_workflow_names
from tests.test_workflows import load_workflow
from tests.test_workflows import pytest_command
from tests.test_workflows import run_script
from tests.test_workflows import selection
from tests.test_workflows import step_running

SUMMARY = 'ci-passed'
RELEASE = f"${{{{ startsWith(github.head_ref, '{RELEASE_BRANCH_PREFIX}') }}}}"
NEEDED_RESULT = re.compile(r'([\w-]+)=\$\{\{ needs\.([\w-]+)\.result \}\}')
VERSION_TESTS = [
    'tests/acceptance/test_packaging.py',
    'tests/core/test_package_metadata.py',
    'tests/test_hatch_build.py',
    'tests/test_workflows.py::test_release_please_bumps_the_project_version_inside_the_lock_file',
]


def jobs() -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = load_workflow('test.yml')['jobs']
    return found


def summary() -> dict[str, Any]:
    return jobs()[SUMMARY]


def verdict_step() -> dict[str, Any]:
    steps: list[dict[str, Any]] = [step for step in summary()['steps'] if 'run' in step]
    assert len(steps) == 1, f'expected one step computing the verdict, found {steps}'
    return steps[0]


def test_the_summary_check_needs_every_other_job_of_its_workflow() -> None:
    job = summary()

    assert job['name'] == 'CI passed'
    assert sorted(job['needs']) == sorted(job_id for job_id in jobs() if job_id != SUMMARY)


def test_the_summary_check_runs_whatever_the_jobs_it_needs_did() -> None:
    """Without `always()` a failed or skipped needed job skips the summary, and a skipped check counts as passed."""
    assert summary()['if'] == 'always()'


def test_the_verdict_step_reads_the_result_of_every_needed_job_through_the_environment() -> None:
    step = verdict_step()
    pairs = NEEDED_RESULT.findall(step['env']['RESULTS'])

    assert [name for name, job_id in pairs if name != job_id] == []
    assert sorted(job_id for _, job_id in pairs) == sorted(summary()['needs'])
    assert NEEDED_RESULT.sub('', step['env']['RESULTS']).split() == []
    assert step['env']['RELEASE'] == RELEASE
    assert RELEASE.replace('${{ ', '${{ ! ', 1) == RELEASE_SKIP
    assert set(step['env']['SKIPPABLE_ON_RELEASE'].split()) == RELEASE_SKIPPABLE_JOBS


def test_the_verdict_step_expands_no_expression_in_its_script() -> None:
    assert EXPRESSION.search(verdict_step()['run']) is None


def run_verdict(tmp_path: Path, results: dict[str, str], *, release: bool) -> tuple[int, str]:
    """Run the verdict step with the given job results.

    Args:
        tmp_path: The directory the step runs in.
        results: The result of each needed job.
        release: Whether the pull request is the release pull request.

    Returns:
        The exit status and the output of the step.
    """
    step = verdict_step()
    environment = {
        'RESULTS': NEEDED_RESULT.sub(lambda match: f'{match.group(1)}={results[match.group(2)]}', step['env']['RESULTS']),
        'RELEASE': 'true' if release else 'false',
        'SKIPPABLE_ON_RELEASE': step['env']['SKIPPABLE_ON_RELEASE'],
    }
    completed = run_script(step['run'], tmp_path, environment)
    return completed.returncode, completed.stdout + completed.stderr


def all_succeeded() -> dict[str, str]:
    return dict.fromkeys(summary()['needs'], 'success')


@pytest.mark.parametrize('release', [False, True])
def test_the_summary_check_passes_when_every_needed_job_succeeded(tmp_path: Path, release: bool) -> None:
    status, output = run_verdict(tmp_path, all_succeeded(), release=release)

    assert status == 0, output


@pytest.mark.parametrize('result', ['failure', 'cancelled', 'skipped', ''])
@pytest.mark.parametrize('job_id', ['core', 'check-code', 'version'])
def test_the_summary_check_fails_when_a_needed_job_did_not_succeed_on_an_ordinary_pull_request(
    tmp_path: Path, job_id: str, result: str
) -> None:
    status, output = run_verdict(tmp_path, {**all_succeeded(), job_id: result}, release=False)

    assert status != 0
    assert job_id in output


def test_the_summary_check_passes_when_the_release_pull_request_skipped_the_jobs_it_may_skip(tmp_path: Path) -> None:
    results = {**all_succeeded(), **dict.fromkeys(RELEASE_SKIPPABLE_JOBS, 'skipped')}

    status, output = run_verdict(tmp_path, results, release=True)

    assert status == 0, output


def test_the_summary_check_fails_when_the_ordinary_pull_request_skipped_the_jobs_the_release_one_may_skip(
    tmp_path: Path,
) -> None:
    results = {**all_succeeded(), **dict.fromkeys(RELEASE_SKIPPABLE_JOBS, 'skipped')}

    status, _ = run_verdict(tmp_path, results, release=False)

    assert status != 0


@pytest.mark.parametrize('job_id', ['wheel-smoke', 'check-code', 'version'])
def test_the_summary_check_fails_when_the_release_pull_request_skipped_another_job(tmp_path: Path, job_id: str) -> None:
    status, output = run_verdict(tmp_path, {**all_succeeded(), job_id: 'skipped'}, release=True)

    assert status != 0
    assert job_id in output


@pytest.mark.parametrize('result', ['failure', 'cancelled'])
def test_the_summary_check_fails_when_a_job_the_release_pull_request_may_skip_ran_and_did_not_succeed(
    tmp_path: Path, result: str
) -> None:
    status, _ = run_verdict(tmp_path, {**all_succeeded(), 'full': result}, release=True)

    assert status != 0


def test_the_quality_gate_runs_beside_the_tests_under_its_check_name() -> None:
    job = jobs()['check-code']
    setup = next(step for step in job['steps'] if step.get('uses', '').startswith('astral-sh/setup-uv@'))

    assert 'pre-commit.yml' not in all_workflow_names()
    assert not (WORKFLOWS / 'pre-commit.yml').exists()
    assert job['name'] == 'Run Pre-Commit'
    assert job['runs-on'] == 'ubuntu-latest'
    assert setup['with'] == {'python-version': '3.12', 'enable-cache': True}
    assert step_running(job, 'uv sync') == 'uv sync --locked --all-extras --all-groups'
    assert step_running(job, 'pre-commit') == 'uv run --frozen pre-commit run --all-files --show-diff-on-failure'


def test_the_version_dependent_tests_run_as_the_core_tests_install_and_select() -> None:
    job = jobs()['version']
    core = jobs()['core']
    command = pytest_command(job)

    assert job['name'] == 'Version-dependent tests (ubuntu-latest, Python 3.14)'
    assert step_running(job, 'uv sync') == 'uv sync --locked'
    assert selection(job) == selection(core)
    assert not any(word.startswith('--cov') for word in command)
    assert [word for word in command if word.startswith('tests/')] == VERSION_TESTS
    assert not any('model-files' in step.get('uses', '') for step in job['steps'])


@pytest.mark.parametrize('target', VERSION_TESTS)
def test_each_version_dependent_test_named_by_the_job_exists(target: str) -> None:
    path, _, name = target.partition('::')

    assert (ROOT / path).is_file()
    if name:
        assert f'def {name}(' in (ROOT / path).read_text(encoding='utf-8')


def test_the_job_names_a_pull_request_shows_are_distinct() -> None:
    names = [job['name'] for job in jobs().values()]

    assert len(names) == len(set(names))

"""Tests of the CI and release workflows against the project configuration they have to follow."""

import re
import shlex
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / '.github' / 'workflows'
PYPROJECT = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))
RELEASE_BRANCH_PREFIX = 'release-please--branches--'
PINNED_ACTION = re.compile(r'^[\w.-]+/[\w.-]+@v\d+\.\d+\.\d+$')
CLASSIFIER_VERSION = re.compile(r'^Programming Language :: Python :: (3\.\d+)$')


def load_workflow(name: str) -> dict[str, Any]:
    """Parse one workflow file.

    YAML 1.1 reads the bare key `on` as a boolean, so the trigger table is moved back under its name.

    Args:
        name: The file name inside `.github/workflows`.

    Returns:
        The parsed workflow.
    """
    workflow: dict[Any, Any] = yaml.safe_load((WORKFLOWS / name).read_text(encoding='utf-8'))
    if True in workflow:
        workflow['on'] = workflow.pop(True)
    return workflow


def all_workflow_names() -> list[str]:
    return sorted(path.name for path in WORKFLOWS.glob('*.yml'))


def declared_python_versions() -> list[str]:
    versions: list[str] = []
    for classifier in PYPROJECT['project']['classifiers']:
        match = CLASSIFIER_VERSION.match(classifier)
        if match:
            versions.append(match.group(1))
    return versions


def registered_markers() -> set[str]:
    return {marker.split(':', 1)[0].strip() for marker in PYPROJECT['tool']['pytest']['markers']}


def step_running(job: dict[str, Any], program: str) -> str:
    """Find the command of the single step that runs a program.

    Args:
        job: The job to search.
        program: The command word that starts the wanted step's command.

    Returns:
        The command of that step.
    """
    commands: list[str] = [step['run'] for step in job['steps'] if 'run' in step and program in step['run']]
    assert len(commands) == 1, f'expected one step running {program}, found {commands}'
    return commands[0]


def excluded_markers(selection: str) -> set[str]:
    terms = re.split(r'\s+and\s+', selection.strip())
    assert all(term.startswith('not ') for term in terms), f'selection is not a plain exclusion: {selection}'
    return {term.removeprefix('not ').strip() for term in terms}


def test_workflow_files_exist() -> None:
    assert {'test.yml', 'release-please.yml', 'publish.yml', 'pre-commit.yml'} <= set(all_workflow_names())


@pytest.mark.parametrize('name', all_workflow_names())
def test_every_action_is_pinned_to_a_full_release_tag(name: str) -> None:
    workflow = load_workflow(name)
    uses = [step['uses'] for job in workflow['jobs'].values() for step in job.get('steps', []) if 'uses' in step]

    assert uses, f'{name} uses no action'
    assert [ref for ref in uses if not PINNED_ACTION.match(ref)] == []


@pytest.mark.parametrize('name', all_workflow_names())
def test_workflow_level_permissions_are_read_only(name: str) -> None:
    assert load_workflow(name)['permissions'] == {'contents': 'read'}


def test_core_job_runs_every_declared_python_version_on_every_os() -> None:
    matrix = load_workflow('test.yml')['jobs']['core']['strategy']['matrix']

    assert sorted(matrix['os']) == ['macos-latest', 'ubuntu-latest', 'windows-latest']
    assert matrix['python-version'] == declared_python_versions()
    assert PYPROJECT['project']['requires-python'] == f'>={matrix["python-version"][0]}'


def test_declared_python_versions_are_contiguous_from_the_floor() -> None:
    versions = declared_python_versions()
    minors = [int(version.split('.')[1]) for version in versions]

    assert versions[0] == '3.12'
    assert minors == list(range(minors[0], minors[0] + len(minors)))


def test_core_job_excludes_every_registered_marker() -> None:
    command = shlex.split(step_running(load_workflow('test.yml')['jobs']['core'], 'pytest'))
    selection = command[command.index('-m') + 1]

    assert excluded_markers(selection) == registered_markers()
    assert not any(argument.startswith('--cov') for argument in command)


def test_core_job_installs_from_the_lock_file() -> None:
    command = shlex.split(step_running(load_workflow('test.yml')['jobs']['core'], 'uv sync'))

    assert '--locked' in command


def test_pull_request_jobs_skip_release_branches() -> None:
    for name in ('test.yml', 'pre-commit.yml'):
        workflow = load_workflow(name)
        assert 'pull_request' in workflow['on']
        for job in workflow['jobs'].values():
            assert RELEASE_BRANCH_PREFIX in job['if']


def test_release_workflow_reads_the_release_configuration_files() -> None:
    workflow = load_workflow('release-please.yml')
    release_step = next(
        step
        for step in workflow['jobs']['release-please']['steps']
        if step.get('uses', '').startswith('googleapis/release-please-action@')
    )

    assert workflow['on']['push']['branches'] == ['main']
    assert (ROOT / release_step['with']['config-file']).is_file()
    assert (ROOT / release_step['with']['manifest-file']).is_file()


def test_lock_refresh_runs_only_after_a_release() -> None:
    job = load_workflow('release-please.yml')['jobs']['update-uv-lock']

    assert job['needs'] == 'release-please'
    assert job['if'] == "${{ needs.release-please.outputs.release_created == 'true' }}"
    assert 'uv lock' in step_running(job, 'uv lock')


def test_publish_runs_on_published_releases_with_trusted_publishing() -> None:
    workflow = load_workflow('publish.yml')
    jobs = workflow['jobs']
    granted_tokens = [name for name, job in jobs.items() if job.get('permissions', {}).get('id-token') == 'write']

    assert workflow['on'] == {'release': {'types': ['published']}}
    assert granted_tokens == ['publish']
    assert jobs['publish']['needs'] == 'build'
    assert jobs['publish']['environment']['name'] == 'pypi'
    assert jobs['verify']['needs'] == 'publish'


def test_publish_build_checks_the_tag_against_the_project_version() -> None:
    build = load_workflow('publish.yml')['jobs']['build']
    checkout = next(step for step in build['steps'] if step.get('uses', '').startswith('actions/checkout@'))

    assert checkout['with']['ref'] == '${{ github.event.release.tag_name }}'
    assert 'uv version --short' in step_running(build, 'uv version')

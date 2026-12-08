"""Tests of the CI and release workflows against the project configuration they have to follow."""

import os
import re
import shlex
import shutil
import subprocess
import sys
import tomllib
from importlib import metadata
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


def bash() -> str:
    path = shutil.which('bash')
    assert path is not None, 'running the workflow scripts needs bash on PATH'
    return path


def run_script(script: str, cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    """Run a workflow step's script the way GitHub Actions runs a bash step.

    Args:
        script: The step's `run` text.
        cwd: The working directory.
        env: Variables added to the inherited environment.

    Returns:
        The finished process.
    """
    return subprocess.run(
        [bash(), '--noprofile', '--norc', '-eo', 'pipefail', '-c', script],
        cwd=cwd,
        env={**os.environ, **env},
        capture_output=True,
        text=True,
        check=False,
    )


def heredoc_body(script: str) -> str:
    lines = script.splitlines()
    start = next(index for index, line in enumerate(lines) if line.endswith("<<'EOF'")) + 1
    end = lines.index('EOF', start)
    return '\n'.join(lines[start:end]) + '\n'


@pytest.mark.parametrize(
    ('tag', 'accepted'),
    [('v1.2.3', True), ('v1.2.4', False), ('1.2.3', False), ('v1.2.3.1', False)],
)
def test_publish_tag_check_accepts_only_the_project_version(tmp_path: Path, tag: str, accepted: bool) -> None:
    (tmp_path / 'pyproject.toml').write_text("[project]\nname = 'probe'\nversion = '1.2.3'\n", encoding='utf-8')
    script = step_running(load_workflow('publish.yml')['jobs']['build'], 'uv version')

    completed = run_script(script, tmp_path, {'TAG': tag})

    assert (completed.returncode == 0) is accepted, completed.stdout + completed.stderr


def released_package_check() -> str:
    verify = load_workflow('publish.yml')['jobs']['verify']
    return heredoc_body(step_running(verify, 'import secret_redactor'))


def run_python(source: str, tag: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, '-c', source],
        env={**os.environ, 'TAG': tag},
        capture_output=True,
        text=True,
        check=False,
    )


def test_released_package_check_passes_for_the_installed_version() -> None:
    completed = run_python(released_package_check(), f'v{metadata.version("secret-redactor")}')

    assert completed.returncode == 0, completed.stderr


def test_released_package_check_fails_for_another_version() -> None:
    completed = run_python(released_package_check(), 'v0.0.0')

    assert completed.returncode != 0
    assert 'AssertionError' in completed.stderr


@pytest.mark.parametrize('optional_module', ['torch', 'onnxruntime'])
def test_released_package_check_fails_when_an_optional_dependency_is_imported(optional_module: str) -> None:
    preload = f'import sys, types\nsys.modules[{optional_module!r}] = types.ModuleType({optional_module!r})\n'

    completed = run_python(preload + released_package_check(), f'v{metadata.version("secret-redactor")}')

    assert completed.returncode != 0
    assert optional_module in completed.stderr


def git(*arguments: str, cwd: Path) -> str:
    identity = ['-c', 'user.name=Test', '-c', 'user.email=test@example.com']
    completed = subprocess.run(['git', *identity, *arguments], cwd=cwd, capture_output=True, text=True, check=True)
    return completed.stdout.strip()


@pytest.fixture
def released_checkout(tmp_path: Path) -> tuple[Path, Path]:
    """Provide a checkout of main with a committed uv.lock, and the remote it pushes to.

    Args:
        tmp_path: The test's temporary directory.

    Returns:
        The checkout and the bare remote.
    """
    remote = tmp_path / 'remote.git'
    checkout = tmp_path / 'checkout'
    git('init', '--bare', '--initial-branch=main', str(remote), cwd=tmp_path)
    git('clone', str(remote), str(checkout), cwd=tmp_path)
    git('switch', '--create', 'main', cwd=checkout)
    (checkout / 'uv.lock').write_text('version = 1\n', encoding='utf-8')
    git('add', 'uv.lock', cwd=checkout)
    git('commit', '--message', 'chore: add the lock file', cwd=checkout)
    git('push', '--set-upstream', 'origin', 'main', cwd=checkout)
    return checkout, remote


def lock_commit_script() -> str:
    return step_running(load_workflow('release-please.yml')['jobs']['update-uv-lock'], 'git push')


def test_lock_refresh_commits_and_pushes_a_changed_lock(released_checkout: tuple[Path, Path]) -> None:
    checkout, remote = released_checkout
    (checkout / 'uv.lock').write_text('version = 2\n', encoding='utf-8')

    completed = run_script(lock_commit_script(), checkout, {})

    assert completed.returncode == 0, completed.stderr
    assert git('log', '-1', '--format=%s', 'main', cwd=remote) == 'chore: update uv.lock after version bump [skip ci]'
    assert git('show', 'main:uv.lock', cwd=remote) == 'version = 2'


def test_lock_refresh_leaves_main_alone_when_the_lock_is_current(released_checkout: tuple[Path, Path]) -> None:
    checkout, remote = released_checkout
    head = git('rev-parse', 'main', cwd=remote)

    completed = run_script(lock_commit_script(), checkout, {})

    assert completed.returncode == 0, completed.stderr
    assert git('rev-parse', 'main', cwd=remote) == head

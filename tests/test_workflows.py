"""Tests of the CI and release workflows against the project configuration they have to follow."""

import ast
import itertools
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / '.github' / 'workflows'
ACTIONS = ROOT / '.github' / 'actions'
MODEL_FILES_ACTION = './.github/actions/model-files'
PYPROJECT = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))
RELEASE_BRANCH_PREFIX = 'release-please--branches--'
PINNED_ACTION = re.compile(r'^[\w.-]+/[\w.-]+(/[\w.-]+)*@v\d+\.\d+\.\d+$')
CLASSIFIER_VERSION = re.compile(r'^Programming Language :: Python :: (3\.\d+)$')
MANIFEST = 'src/secret_redactor/_manifest.py'
MODEL_DIR_VARIABLE = 'SECRET_REDACTOR_TEST_MODEL_DIR'


def load_yaml(path: Path) -> dict[str, Any]:
    """Parse one workflow or action file.

    YAML 1.1 reads the bare key `on` as a boolean, so the trigger table is moved back under its name.

    Args:
        path: The file to parse.

    Returns:
        The parsed file.
    """
    document: dict[Any, Any] = yaml.safe_load(path.read_text(encoding='utf-8'))
    if True in document:
        document['on'] = document.pop(True)
    return document


def load_workflow(name: str) -> dict[str, Any]:
    return load_yaml(WORKFLOWS / name)


def all_workflow_names() -> list[str]:
    return sorted(path.name for path in WORKFLOWS.glob('*.yml'))


def all_action_files() -> list[Path]:
    return sorted(ACTIONS.glob('*/action.yml'))


def all_jobs() -> list[tuple[str, str, dict[str, Any]]]:
    return [(name, job_id, job) for name in all_workflow_names() for job_id, job in load_workflow(name)['jobs'].items()]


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
    assert {'test.yml', 'benchmark.yml', 'release-please.yml', 'publish.yml', 'pre-commit.yml'} <= set(all_workflow_names())


def used_actions(path: Path) -> list[str]:
    document = load_yaml(path)
    if 'jobs' in document:
        steps = [step for job in document['jobs'].values() for step in job.get('steps', [])]
    else:
        steps = document['runs']['steps']
    return [step['uses'] for step in steps if 'uses' in step]


@pytest.mark.parametrize(
    'path', [WORKFLOWS / name for name in all_workflow_names()] + all_action_files(), ids=lambda path: path.name
)
def test_every_action_is_pinned_to_a_full_release_tag_or_lives_in_the_repository(path: Path) -> None:
    uses = used_actions(path)
    local = [ref for ref in uses if ref.startswith('./')]

    assert uses, f'{path.name} uses no action'
    assert [ref for ref in uses if ref not in local and not PINNED_ACTION.match(ref)] == []
    assert [ref for ref in local if not (ROOT / ref / 'action.yml').is_file()] == []


def test_the_action_files_are_found() -> None:
    assert ACTIONS / 'model-files' / 'action.yml' in all_action_files()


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
    for name in ('test.yml', 'benchmark.yml', 'pre-commit.yml'):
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


def selects(expression: str, markers: frozenset[str]) -> bool:
    """Tell whether a pytest `-m` expression selects a test that carries exactly the given markers.

    Args:
        expression: The expression, built from marker names with `and`, `or`, `not` and parentheses.
        markers: The markers of the test.

    Returns:
        Whether pytest runs the test under the expression.
    """

    def value(node: ast.expr) -> bool:
        match node:
            case ast.BoolOp(op=ast.And(), values=operands):
                return all(value(operand) for operand in operands)
            case ast.BoolOp(op=ast.Or(), values=operands):
                return any(value(operand) for operand in operands)
            case ast.UnaryOp(op=ast.Not(), operand=operand):
                return not value(operand)
            case ast.Name(id=name):
                assert name in registered_markers(), f'{name} is not a registered marker'
                return name in markers
        raise AssertionError(f'unexpected part of a marker expression: {ast.dump(node)}')

    return value(ast.parse(expression, mode='eval').body)


def marker_sets() -> list[frozenset[str]]:
    markers = sorted(registered_markers())
    return [frozenset(chosen) for size in range(len(markers) + 1) for chosen in itertools.combinations(markers, size)]


def pytest_command(job: dict[str, Any]) -> list[str]:
    return shlex.split(step_running(job, 'pytest'))


def selection(job: dict[str, Any]) -> str:
    command = pytest_command(job)
    return command[command.index('-m') + 1]


def runs_pytest(job: dict[str, Any]) -> bool:
    return any('pytest' in step.get('run', '') for step in job['steps'])


def pytest_jobs() -> list[tuple[str, str, dict[str, Any]]]:
    return [(name, job_id, job) for name, job_id, job in all_jobs() if runs_pytest(job)]


def runs_model_tests(job: dict[str, Any]) -> bool:
    return any(selects(selection(job), markers) for markers in marker_sets() if 'model' in markers)


def first_step(job: dict[str, Any], wanted: str) -> int:
    return next(index for index, step in enumerate(job['steps']) if wanted in step.get('run', ''))


def test_the_selection_reader_follows_pytest_precedence() -> None:
    expression = '(model or onnx) and not transformers'

    assert selects(expression, frozenset({'onnx'}))
    assert not selects(expression, frozenset({'model', 'transformers'}))
    assert not selects(expression, frozenset())
    assert selects('model or onnx and benchmark', frozenset({'model'}))


def test_model_jobs_run_every_model_and_onnx_test_but_the_transformers_network_and_benchmark_ones() -> None:
    expression = selection(load_workflow('test.yml')['jobs']['model'])
    left_out = {'transformers', 'network', 'benchmark'}

    for markers in marker_sets():
        expected = bool(markers & {'model', 'onnx'}) and not markers & left_out
        assert selects(expression, markers) == expected, sorted(markers)


def test_model_jobs_run_on_the_floor_windows_and_both_arm64_platforms() -> None:
    job = load_workflow('test.yml')['jobs']['model']
    legs = {(leg['os'], leg['python-version']) for leg in job['strategy']['matrix']['include']}
    expected = {('ubuntu-latest', '3.12'), ('windows-latest', '3.14'), ('ubuntu-24.04-arm', '3.14'), ('macos-latest', '3.14')}

    assert legs == expected
    assert declared_python_versions()[0] == '3.12'
    assert job['strategy']['fail-fast'] is False
    assert '--extra onnx' in step_running(job, 'uv sync')
    assert '-n' not in pytest_command(job)


def test_one_job_measures_coverage_over_every_test_but_the_network_and_benchmark_ones() -> None:
    measuring = [
        (name, job_id) for name, job_id, job in pytest_jobs() if any(word.startswith('--cov') for word in pytest_command(job))
    ]
    job = load_workflow('test.yml')['jobs']['full']
    expression = selection(job)

    assert measuring == [('test.yml', 'full')]
    assert '--cov' in pytest_command(job)
    assert '--all-extras' in step_running(job, 'uv sync')
    assert PYPROJECT['tool']['coverage']['report']['fail_under'] == 80
    for markers in marker_sets():
        assert selects(expression, markers) == (not markers & {'network', 'benchmark'}), sorted(markers)


def test_the_benchmark_check_runs_only_in_the_benchmark_workflow() -> None:
    benchmark_test = frozenset({'benchmark', 'model', 'onnx'})
    running = [(name, job_id) for name, job_id, job in pytest_jobs() if selects(selection(job), benchmark_test)]

    assert running == [('benchmark.yml', 'results-table')]


def test_the_benchmark_job_checks_the_table_on_the_platform_it_was_measured_on() -> None:
    job = load_workflow('benchmark.yml')['jobs']['results-table']
    setup = next(step for step in job['steps'] if step.get('uses', '').startswith('astral-sh/setup-uv@'))
    command = pytest_command(job)

    assert job['runs-on'] == 'ubuntu-latest'
    assert setup['with']['python-version'] == '3.14'
    assert '--extra onnx' in step_running(job, 'uv sync')
    assert selection(job) == 'benchmark'
    assert command[-1] == 'tests/acceptance/test_benchmark_results.py'
    assert (ROOT / command[-1]).is_file()
    assert first_step(job, 'results.json') < first_step(job, 'pytest')


def run_platform_check(machine: str) -> subprocess.CompletedProcess[str]:
    """Run the benchmark job's platform step with the platform functions answering as Linux CPython 3.14 does.

    The stand-in for `sys.version_info` is a named tuple with the same fields, so code that slices or
    compares the real one keeps working.

    Args:
        machine: The machine name the platform functions report.

    Returns:
        The finished process.
    """
    job = load_workflow('benchmark.yml')['jobs']['results-table']
    preload = (
        'import collections, platform, sys\n'
        "fields = ('major', 'minor', 'micro', 'releaselevel', 'serial')\n"
        "sys.version_info = collections.namedtuple('version_info', fields)(3, 14, 0, 'final', 0)\n"
        "platform.system = lambda: 'Linux'\n"
        f'platform.machine = lambda: {machine!r}\n'
        "platform.python_implementation = lambda: 'CPython'\n"
    )
    return subprocess.run(
        [sys.executable, '-c', preload + heredoc_body(step_running(job, 'results.json'))],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_the_benchmark_platform_step_passes_on_the_tables_platform() -> None:
    completed = run_platform_check('x86_64')

    assert completed.returncode == 0, completed.stderr


def test_the_benchmark_platform_step_fails_on_another_platform() -> None:
    completed = run_platform_check('aarch64')

    assert completed.returncode != 0
    assert "this job runs on ('Linux aarch64', 'CPython 3.14')" in completed.stderr


@pytest.mark.parametrize('event', ['pull_request', 'push'])
def test_the_benchmark_runs_when_the_code_its_counts_depend_on_changes(event: str) -> None:
    trigger = load_workflow('benchmark.yml')['on'][event]
    watched = {'src/**', 'benchmark/**', 'uv.lock', '.github/workflows/benchmark.yml'}

    assert watched <= set(trigger['paths'])
    assert trigger.get('branches', ['main']) == ['main']


@pytest.mark.parametrize('event', ['pull_request', 'push'])
def test_the_benchmark_skips_a_release_commit_whose_lock_still_names_the_previous_version(event: str) -> None:
    trigger = load_workflow('benchmark.yml')['on'][event]

    assert 'pyproject.toml' not in trigger['paths']


def model_file_steps() -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = load_yaml(ROOT / MODEL_FILES_ACTION / 'action.yml')['runs']['steps']
    return steps


def test_the_model_cache_is_keyed_on_the_manifest_and_a_miss_runs_the_real_fetch() -> None:
    restore, fetch, save = model_file_steps()
    miss = f"steps.{restore['id']}.outputs.cache-hit != 'true'"
    primary_key = f'${{{{ steps.{restore["id"]}.outputs.cache-primary-key }}}}'
    command = shlex.split(fetch['run'])

    assert restore['uses'].startswith('actions/cache/restore@')
    assert f"hashFiles('{MANIFEST}')" in restore['with']['key']
    assert (ROOT / MANIFEST).is_file()
    assert restore['with']['path'] == '${{ inputs.directory }}'
    assert fetch['if'] == miss
    assert command == ['uv', 'run', '--frozen', 'python', '-m', 'secret_redactor', 'fetch-model', '$MODEL_DIR']
    assert fetch['env']['MODEL_DIR'] == '${{ inputs.directory }}'
    assert save['if'] == miss
    assert save['uses'].startswith('actions/cache/save@')
    assert save['with'] == {'path': '${{ inputs.directory }}', 'key': primary_key}


def test_the_fetch_command_of_the_model_cache_exists() -> None:
    completed = subprocess.run(
        [sys.executable, '-m', 'secret_redactor', 'fetch-model', '--help'], capture_output=True, text=True, check=False
    )

    assert completed.returncode == 0, completed.stderr
    assert 'DIR' in completed.stdout


def model_step(job: dict[str, Any]) -> dict[str, Any]:
    steps: list[dict[str, Any]] = [step for step in job['steps'] if step.get('uses') == MODEL_FILES_ACTION]
    assert len(steps) == 1, f'expected one step restoring the model files, found {steps}'
    return steps[0]


def test_every_job_that_runs_model_tests_restores_the_model_files_first_and_names_them() -> None:
    model_jobs = [(job_id, job) for _, job_id, job in pytest_jobs() if runs_model_tests(job)]

    assert sorted(job_id for job_id, _ in model_jobs) == ['full', 'model', 'results-table']
    for job_id, job in model_jobs:
        step = model_step(job)
        assert job['env'][MODEL_DIR_VARIABLE] == '.cache/models/pii-large', job_id
        assert step['with']['directory'] == f'${{{{ env.{MODEL_DIR_VARIABLE} }}}}', job_id
        assert job['steps'].index(step) < first_step(job, 'pytest'), job_id


def uses_uv(step: dict[str, Any]) -> bool:
    return 'uv ' in step.get('run', '') or step.get('uses') == MODEL_FILES_ACTION


def test_every_job_that_runs_uv_or_restores_the_model_installs_uv_first() -> None:
    for name, job_id, job in all_jobs():
        steps = job['steps']
        runs = [index for index, step in enumerate(steps) if uses_uv(step)]
        setups = [index for index, step in enumerate(steps) if step.get('uses', '').startswith('astral-sh/setup-uv@')]
        if runs:
            assert setups, (name, job_id)
            assert setups[0] < runs[0], (name, job_id)


INSTALL_CHECKS = [('test.yml', 'wheel-smoke'), ('publish.yml', 'verify')]


@pytest.mark.parametrize(('workflow', 'job_id'), INSTALL_CHECKS)
def test_the_install_checks_run_the_check_script_without_extras_on_python_3_14(workflow: str, job_id: str) -> None:
    job = load_workflow(workflow)['jobs'][job_id]
    install = step_running(job, 'uv pip install')
    checkout = next(step for step in job['steps'] if step.get('uses', '').startswith('actions/checkout@'))

    assert job['runs-on'] == 'ubuntu-latest'
    assert 'uv venv --python 3.14 smoke-venv' in step_running(job, 'uv venv')
    assert '[' not in install
    assert model_step(job)['with']['directory'] == '${{ env.MODEL_DIR }}'
    assert job['steps'].index(model_step(job)) < first_step(job, 'check_install.py')
    assert (ROOT / 'tools' / 'check_install.py').is_file()
    if workflow == 'publish.yml':
        assert checkout['with']['ref'] == '${{ github.event.release.tag_name }}'
        assert 'secret-redactor==${TAG#v}' in install
    else:
        assert 'dist/*.whl' in install
        assert first_step(job, 'uv build') < first_step(job, 'uv pip install')


def fake_python(directory: Path) -> None:
    """Write a stand-in for the smoke environment's interpreter that prints its arguments.

    Args:
        directory: The directory the job's step runs in.
    """
    path = directory / 'smoke-venv' / 'bin' / 'python'
    path.parent.mkdir(parents=True)
    path.write_text('#!/bin/sh\necho "$@"\n', encoding='utf-8', newline='\n')
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


@pytest.mark.parametrize(('workflow', 'job_id'), INSTALL_CHECKS)
def test_the_install_check_step_passes_the_model_directory_and_the_expected_version(
    tmp_path: Path, workflow: str, job_id: str
) -> None:
    job = load_workflow(workflow)['jobs'][job_id]
    (tmp_path / 'pyproject.toml').write_text("[project]\nname = 'probe'\nversion = '1.2.3'\n", encoding='utf-8')
    fake_python(tmp_path)

    completed = run_script(step_running(job, 'check_install.py'), tmp_path, {'TAG': 'v1.2.3', **job['env']})

    assert completed.returncode == 0, completed.stderr
    expected = ['-I', 'tools/check_install.py', '--model-dir', '.cache/models/pii-large', '--version', '1.2.3']
    assert completed.stdout.split() == expected

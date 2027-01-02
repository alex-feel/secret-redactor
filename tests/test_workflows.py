"""Tests of the CI and release workflows against the project configuration they have to follow."""

import ast
import itertools
import json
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
CALLED_WORKFLOWS = {
    'alex-feel/contribution-gate/.github/workflows/issue-gate.yml@main',
    'alex-feel/contribution-gate/.github/workflows/pr-gate.yml@main',
}
"""The reusable workflows a job may call: the two gates of the shared repository, on its default branch."""


def parse_workflow(text: str) -> dict[str, Any]:
    """Parse the text of one workflow or action file.

    YAML 1.1 reads the bare key `on` as a boolean, so the trigger table is moved back under its name.

    Args:
        text: The text of the file.

    Returns:
        The parsed file.
    """
    document: dict[Any, Any] = yaml.safe_load(text)
    if True in document:
        document['on'] = document.pop(True)
    return document


def load_yaml(path: Path) -> dict[str, Any]:
    return parse_workflow(path.read_text(encoding='utf-8'))


def load_workflow(name: str) -> dict[str, Any]:
    return load_yaml(WORKFLOWS / name)


def all_workflow_names() -> list[str]:
    return sorted(path.name for path in WORKFLOWS.glob('*.yml'))


def all_action_files() -> list[Path]:
    return sorted(ACTIONS.glob('*/action.yml'))


def all_jobs() -> list[tuple[str, str, dict[str, Any]]]:
    return [(name, job_id, job) for name in all_workflow_names() for job_id, job in load_workflow(name)['jobs'].items()]


def job_steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the steps of a job.

    A job that calls a reusable workflow runs no steps of its own, so it reads as a job of none.

    Args:
        job: The job to read.

    Returns:
        Its steps, in order.
    """
    steps: list[dict[str, Any]] = job.get('steps', [])
    return steps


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
    assert {'test.yml', 'benchmark.yml', 'release-please.yml', 'publish.yml'} <= set(all_workflow_names())


def used_actions(path: Path) -> list[str]:
    document = load_yaml(path)
    if 'jobs' in document:
        steps = [step for job in document['jobs'].values() for step in job_steps(job)]
    else:
        steps = document['runs']['steps']
    return [step['uses'] for step in steps if 'uses' in step]


def called_workflows(path: Path) -> list[str]:
    """Return the reusable workflows the jobs of a workflow call, each as its `uses` line gives it."""
    return [job['uses'] for job in load_yaml(path).get('jobs', {}).values() if 'uses' in job]


@pytest.mark.parametrize(
    'path', [WORKFLOWS / name for name in all_workflow_names()] + all_action_files(), ids=lambda path: path.name
)
def test_every_action_is_pinned_to_a_full_release_tag_or_lives_in_the_repository(path: Path) -> None:
    """A step's action carries an exact release tag; a job that calls a workflow calls one of the two gates."""
    uses = used_actions(path)
    calls = called_workflows(path)
    local = [ref for ref in uses if ref.startswith('./')]

    assert uses or calls, f'{path.name} uses no action and calls no workflow'
    assert [ref for ref in uses if ref not in local and not PINNED_ACTION.match(ref)] == []
    assert [ref for ref in local if not (ROOT / ref / 'action.yml').is_file()] == []
    assert [ref for ref in calls if ref not in CALLED_WORKFLOWS] == []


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


def conditions(job: dict[str, Any]) -> list[str]:
    """Collect the `if` conditions of a job and of its steps.

    Args:
        job: The job to read.

    Returns:
        Every condition the job or one of its steps carries.
    """
    found = [str(job['if'])] if 'if' in job else []
    return found + [str(step['if']) for step in job_steps(job) if 'if' in step]


def names_the_head_branch(condition: str) -> bool:
    return 'head_ref' in condition or 'release-please' in condition


def test_the_names_test_of_a_condition_finds_a_release_branch_skip() -> None:
    assert names_the_head_branch("${{ ! startsWith(github.head_ref, 'release-please--branches--') }}")
    assert names_the_head_branch("${{ ! contains(github.head_ref, 'release') }}")
    assert not names_the_head_branch("${{ needs.build.result == 'success' }}")


RELEASE_SKIPPABLE_JOBS = {'core', 'model', 'full'}
SAME_REPOSITORY = 'github.event.pull_request.head.repo.full_name == github.repository'
RELEASE_PULL_REQUEST = f"startsWith(github.head_ref, '{RELEASE_BRANCH_PREFIX}') && {SAME_REPOSITORY}"
RELEASE_SKIP = f'${{{{ ! ({RELEASE_PULL_REQUEST}) }}}}'


@pytest.mark.parametrize('name', all_workflow_names())
def test_a_branch_name_alone_never_skips_a_job(name: str) -> None:
    """A fork can give its branch the release branch's name, so a skip also requires a branch of this repository."""
    skips = [
        condition
        for job in load_workflow(name)['jobs'].values()
        for condition in conditions(job)
        if names_the_head_branch(condition)
    ]

    assert [condition for condition in skips if SAME_REPOSITORY not in condition] == []


def test_the_test_and_quality_workflow_runs_on_every_pull_request_and_by_hand() -> None:
    workflow = load_workflow('test.yml')

    assert set(workflow['on']) == {'pull_request', 'workflow_dispatch'}
    assert not workflow['on']['pull_request'], 'a branch or path filter would leave some pull requests unchecked'


def test_only_the_matrices_and_the_coverage_run_skip_the_release_pull_request() -> None:
    """The release pull request changes versions only, so it skips the jobs the version does not reach.

    Every other job of the workflow, the quality gate, the installed wheel and the version-dependent tests
    among them, carries no condition on the head branch and runs on every pull request.
    """
    jobs = load_workflow('test.yml')['jobs']

    assert set(jobs) > RELEASE_SKIPPABLE_JOBS
    for job_id, job in jobs.items():
        skips = [condition for condition in conditions(job) if names_the_head_branch(condition)]
        assert skips == ([RELEASE_SKIP] if job_id in RELEASE_SKIPPABLE_JOBS else []), job_id
        if job_id in RELEASE_SKIPPABLE_JOBS:
            assert job['if'] == RELEASE_SKIP, job_id


def test_the_benchmark_skips_release_pull_requests() -> None:
    job = load_workflow('benchmark.yml')['jobs']['results-table']

    assert job['if'] == RELEASE_SKIP


def run_commands(name: str) -> list[str]:
    return [step['run'] for job in load_workflow(name)['jobs'].values() for step in job_steps(job) if 'run' in step]


@pytest.mark.parametrize('name', all_workflow_names())
def test_no_workflow_pushes_commits_or_refreshes_the_lock_file(name: str) -> None:
    commands = run_commands(name)

    assert [command for command in commands if 'git push' in command or 'uv lock' in command] == []


def test_the_search_for_pushes_and_lock_refreshes_reads_every_command() -> None:
    commands = run_commands('test.yml')

    assert any('uv sync --locked' in command for command in commands)
    assert any('uv build' in command for command in commands)


def test_the_release_workflow_runs_release_please_alone() -> None:
    assert list(load_workflow('release-please.yml')['jobs']) == ['release-please']


def test_release_please_bumps_the_project_version_inside_the_lock_file() -> None:
    """The release pull request holds a lock file that matches the version it writes into pyproject.toml.

    The generic TOML updater of Release Please parses the file into values tagged with their positions, so
    a filter compares the `value` of a field, and it writes the new version into every match of the path.
    """
    name = PYPROJECT['project']['name']
    package = json.loads((ROOT / 'release-please-config.json').read_text(encoding='utf-8'))['packages']['.']
    extra_files: list[str | dict[str, str]] = package.get('extra-files', [])
    lock_entries = [entry for entry in extra_files if (entry['path'] if isinstance(entry, dict) else entry) == 'uv.lock']
    lock = tomllib.loads((ROOT / 'uv.lock').read_text(encoding='utf-8'))
    project_entries = [entry for entry in lock['package'] if entry['name'] == name]
    jsonpath = f"$.package[?(@.name.value == '{name}')].version"

    assert lock_entries == [{'type': 'toml', 'path': 'uv.lock', 'jsonpath': jsonpath}]
    assert len(project_entries) == 1
    assert project_entries[0]['version'] == PYPROJECT['project']['version']


def test_a_breaking_change_before_1_0_0_releases_the_next_minor_version() -> None:
    """Release Please gives a breaking change a major bump unless `bump-minor-pre-major` is set.

    With it set, a breaking change after 0.1.0 releases 0.2.0, and 1.0.0 comes only from a commit whose
    message carries a `Release-As: 1.0.0` footer.
    """
    package = json.loads((ROOT / 'release-please-config.json').read_text(encoding='utf-8'))['packages']['.']

    assert package['bump-minor-pre-major'] is True
    assert package['bump-patch-for-minor-pre-major'] is False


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
    """Find the bash that runs the workflow scripts.

    On Windows a `bash` found on PATH can be the WSL launcher in the system directory, which runs the
    script inside a Linux distribution that has neither uv nor the variables the test passes. The bash
    there is the one Git for Windows installs beside `git`, found from the directory that holds `git`.

    Returns:
        The path of the bash executable.
    """
    if sys.platform == 'win32':
        git = shutil.which('git')
        assert git is not None, 'running the workflow scripts needs Git for Windows, whose git.exe is on PATH'
        for directory in Path(git).resolve().parents:
            candidate = directory / 'bin' / 'bash.exe'
            if candidate.is_file():
                return str(candidate)
        pytest.fail(f'running the workflow scripts needs the bash of Git for Windows, which is not found above {git}')
    else:
        path = shutil.which('bash')
        assert path is not None, 'running the workflow scripts needs bash on PATH'
        return path


def on_windows_with(monkeypatch: pytest.MonkeyPatch, found: dict[str, Path]) -> None:
    """Make `bash()` look up programs as on Windows, where PATH finds the given files.

    Args:
        monkeypatch: The test's monkeypatch fixture.
        found: The file PATH finds for each program name.
    """
    for path in found.values():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    monkeypatch.setattr(sys, 'platform', 'win32')
    monkeypatch.setattr(shutil, 'which', lambda name: str(found[name]) if name in found else None)


@pytest.mark.parametrize('git', ['cmd/git.exe', 'bin/git.exe', 'mingw64/bin/git.exe'])
def test_bash_on_windows_is_the_git_bash_and_never_the_wsl_launcher(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, git: str
) -> None:
    install = tmp_path / 'Git'
    git_bash = install / 'bin' / 'bash.exe'
    git_bash.parent.mkdir(parents=True)
    git_bash.touch()
    on_windows_with(monkeypatch, {'bash': tmp_path / 'System32' / 'bash.exe', 'git': install / git})

    assert bash() == str(git_bash.resolve())


def test_bash_on_windows_fails_with_the_reason_when_git_has_no_bash(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    on_windows_with(monkeypatch, {'bash': tmp_path / 'System32' / 'bash.exe', 'git': tmp_path / 'git' / 'git.exe'})

    with pytest.raises(pytest.fail.Exception, match='bash of Git for Windows'):
        bash()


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
    return any('pytest' in step.get('run', '') for step in job_steps(job))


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
    watched = {'src/**', 'benchmark/**', 'pyproject.toml', 'uv.lock', '.github/workflows/benchmark.yml'}

    assert watched <= set(trigger['paths'])
    assert trigger.get('branches', ['main']) == ['main']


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
    assert command == ['uv', 'run', '--locked', 'python', '-m', 'secret_redactor', 'fetch-model', '$MODEL_DIR']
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
        steps = job_steps(job)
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


def write_executable(path: Path, body: str) -> None:
    """Write a shell script that a workflow step runs in place of a real program.

    Args:
        path: Where the script goes; its directory must exist.
        body: The commands of the script.
    """
    path.write_text('#!/bin/sh\n' + body, encoding='utf-8', newline='\n')
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def fake_python(directory: Path) -> None:
    """Write a stand-in for the smoke environment's interpreter that prints its arguments.

    Args:
        directory: The directory the job's step runs in.
    """
    path = directory / 'smoke-venv' / 'bin' / 'python'
    path.parent.mkdir(parents=True)
    write_executable(path, 'echo "$@"\n')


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


INDEX_CACHE_SECONDS = 600
NEVER_SERVED = 10_000
STAND_IN_UV_ERROR = 'stand-in uv: no version of the package matches'
VENV_CALL = 'venv --python 3.14 smoke-venv'
INSTALL_CALL = 'pip install --python smoke-venv --no-cache secret-redactor==1.2.3'


def run_release_install(tmp_path: Path, failures: int) -> tuple[subprocess.CompletedProcess[str], list[str], list[float]]:
    """Run the verify job's install step against a package index that does not serve the release at first.

    A stand-in `uv` fails the first `failures` installs the way uv fails while the index page lacks the
    version, and records every call. A stand-in `sleep` records each pause instead of waiting. Either
    stand-in stops the script once it has been called a hundred times, so a loop that never ends fails
    the test instead of hanging it.
    The script puts the stand-ins first on its own PATH, because the bash of Git for Windows puts its own
    program directory, which holds a real `sleep`, ahead of the PATH it inherits.

    Args:
        tmp_path: The directory the step runs in.
        failures: How many installs fail before one succeeds.

    Returns:
        The finished process, the arguments of each `uv` call, and the requested pauses in seconds.
    """
    programs = tmp_path / 'bin'
    programs.mkdir()
    write_executable(
        programs / 'uv',
        'echo "$*" >> uv-calls\n'
        '[ "$(grep -c "^pip " uv-calls)" -le 100 ] || kill "$PPID"\n'
        'if [ "$1" = pip ] && [ "$(grep -c "^pip " uv-calls)" -le "$FAILURES" ]; then\n'
        f"  echo '{STAND_IN_UV_ERROR}' >&2\n"
        '  exit 1\n'
        'fi\n',
    )
    write_executable(programs / 'sleep', 'echo "$1" >> pauses\n[ "$(wc -l < pauses)" -le 100 ] || exit 99\n')
    step = step_running(load_workflow('publish.yml')['jobs']['verify'], 'uv pip install')

    completed = run_script(f'PATH="$PWD/bin:$PATH"\n{step}', tmp_path, {'TAG': 'v1.2.3', 'FAILURES': str(failures)})

    pauses = [float(pause) for pause in recorded_lines(tmp_path / 'pauses')]
    return completed, recorded_lines(tmp_path / 'uv-calls'), pauses


def recorded_lines(path: Path) -> list[str]:
    return path.read_text(encoding='utf-8').splitlines() if path.exists() else []


def waiting_lines(completed: subprocess.CompletedProcess[str]) -> list[str]:
    return [line for line in (completed.stdout + completed.stderr).splitlines() if line != STAND_IN_UV_ERROR]


def test_the_release_install_succeeds_at_once_when_the_index_serves_the_version(tmp_path: Path) -> None:
    completed, calls, pauses = run_release_install(tmp_path, 0)

    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert calls == [VENV_CALL, INSTALL_CALL]
    assert pauses == []


@pytest.mark.parametrize('failures', [1, 4])
def test_the_release_install_repeats_until_the_index_serves_the_version(tmp_path: Path, failures: int) -> None:
    completed, calls, pauses = run_release_install(tmp_path, failures)

    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert calls == [VENV_CALL] + [INSTALL_CALL] * (failures + 1)
    assert len(pauses) == failures
    assert len(set(pauses)) == 1
    assert pauses[0] > 0


def test_the_release_install_fails_once_its_wait_outlasts_the_index_page_cache(tmp_path: Path) -> None:
    completed, calls, pauses = run_release_install(tmp_path, NEVER_SERVED)

    assert completed.returncode == 1, completed.stdout + completed.stderr
    assert calls[0] == VENV_CALL
    assert set(calls[1:]) == {INSTALL_CALL}
    assert len(calls[1:]) == len(pauses) + 1
    assert len(set(pauses)) == 1
    assert INDEX_CACHE_SECONDS < sum(pauses) <= INDEX_CACHE_SECONDS * 1.2


@pytest.mark.parametrize('failures', [0, 3, NEVER_SERVED])
def test_the_release_install_prints_one_line_per_failed_attempt_naming_the_attempt(tmp_path: Path, failures: int) -> None:
    completed, calls, _ = run_release_install(tmp_path, failures)
    failed = min(failures, len(calls) - 1)

    lines = waiting_lines(completed)

    assert len(lines) == failed
    for number, line in enumerate(lines, start=1):
        assert '1.2.3' in line
        first_number = re.search(r'\d+', line.replace('1.2.3', ''))
        assert first_number is not None, line
        assert int(first_number.group()) == number, line

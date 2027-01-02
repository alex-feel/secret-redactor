"""Tests of the workflows that hold issues and pull requests to the contribution rules.

The two gates run in the shared repository `alex-feel/contribution-gate`: its reusable workflows hold the
gate's code, its steps and their tests. This repository calls them with the two short workflows the
shared repository's README gives, so the tests pin that each caller is exactly that form, with its
triggers, permissions and `uses:` line, and that only the pull request gate runs on an event that hands a
write token to untrusted input. The title check runs here and is tested here in full.
"""

import os
import re
import stat
from pathlib import Path
from typing import Any

import pytest

from tests.test_workflows import CALLED_WORKFLOWS
from tests.test_workflows import all_workflow_names
from tests.test_workflows import job_steps
from tests.test_workflows import load_workflow
from tests.test_workflows import parse_workflow
from tests.test_workflows import run_script
from tests.test_workflows import step_running

GATE_WORKFLOWS = ['issue-gate.yml', 'pr-gate.yml']
TITLE_WORKFLOW = 'pr-title.yml'
EXPRESSION = re.compile(r'\$\{\{')
UNTRUSTED_TRIGGERS = {'pull_request_target', 'workflow_run'}

CALLER_WORKFLOWS = {
    'pr-gate.yml': """\
name: Pull Request Gate

on:
  pull_request_target:
    types: [opened, edited, reopened]
  issues:
    types: [assigned]

permissions:
  contents: read

jobs:
  pr-gate:
    name: Pull request gate
    permissions:
      contents: read
      issues: write
      pull-requests: write
    uses: alex-feel/contribution-gate/.github/workflows/pr-gate.yml@main
""",
    'issue-gate.yml': """\
name: Issue Gate

on:
  issues:
    types: [opened]

permissions:
  contents: read

jobs:
  issue-gate:
    name: Issue gate
    permissions:
      contents: read
      issues: write
    uses: alex-feel/contribution-gate/.github/workflows/issue-gate.yml@main
""",
}
"""The two caller workflows as the shared repository's README gives them, each under the name of the workflow it calls."""


def only_job(name: str) -> dict[str, Any]:
    jobs: dict[str, dict[str, Any]] = load_workflow(name)['jobs']
    assert len(jobs) == 1, f'{name} should hold one job'
    return next(iter(jobs.values()))


def action_refs(names: list[str]) -> dict[str, set[str]]:
    """Map each action the workflows use to the refs they pin it to.

    Args:
        names: The workflow files to read.

    Returns:
        For each action, the set of refs it is pinned to across those files.
    """
    refs: dict[str, set[str]] = {}
    for name in names:
        for job in load_workflow(name)['jobs'].values():
            for step in job_steps(job):
                if 'uses' in step and not step['uses'].startswith('./'):
                    action, _, ref = step['uses'].partition('@')
                    refs.setdefault(action, set()).add(ref)
    return refs


def test_the_gate_workflows_and_the_title_check_exist() -> None:
    assert {*GATE_WORKFLOWS, TITLE_WORKFLOW} <= set(all_workflow_names())


@pytest.mark.parametrize('name', GATE_WORKFLOWS)
def test_each_gate_workflow_is_the_caller_workflow_the_shared_repository_gives(name: str) -> None:
    assert load_workflow(name) == parse_workflow(CALLER_WORKFLOWS[name])


def test_the_callers_call_the_two_gates_the_workflow_rules_allow() -> None:
    calls = {job['uses'] for name in GATE_WORKFLOWS for job in parse_workflow(CALLER_WORKFLOWS[name])['jobs'].values()}

    assert calls == CALLED_WORKFLOWS


def test_the_issue_gate_runs_on_opened_issues_with_the_least_permissions() -> None:
    workflow = load_workflow('issue-gate.yml')
    job = only_job('issue-gate.yml')

    assert workflow['on'] == {'issues': {'types': ['opened']}}
    assert job['permissions'] == {'contents': 'read', 'issues': 'write'}


def test_the_pull_request_gate_runs_on_pull_request_events_and_assignments_with_the_least_permissions() -> None:
    workflow = load_workflow('pr-gate.yml')
    job = only_job('pr-gate.yml')

    assert workflow['on'] == {
        'pull_request_target': {'types': ['opened', 'edited', 'reopened']},
        'issues': {'types': ['assigned']},
    }
    assert job['permissions'] == {'contents': 'read', 'issues': 'write', 'pull-requests': 'write'}


def test_the_title_check_pins_its_actions_to_the_tags_the_other_workflows_use() -> None:
    others = action_refs([name for name in all_workflow_names() if name != TITLE_WORKFLOW])
    ours = action_refs([TITLE_WORKFLOW])

    assert ours
    for action, refs in ours.items():
        assert refs == others[action], action


def test_no_run_block_of_the_title_check_expands_an_expression() -> None:
    runs = [step['run'] for step in only_job(TITLE_WORKFLOW)['steps'] if 'run' in step]

    assert runs
    assert [run for run in runs if EXPRESSION.search(run)] == []


def test_the_expression_search_finds_an_expression_in_a_run_block() -> None:
    assert EXPRESSION.search('echo "${{ github.event.pull_request.title }}"')
    assert not EXPRESSION.search('echo "$TITLE"')


def test_only_the_pull_request_gate_runs_on_an_event_that_carries_a_write_token_to_untrusted_input() -> None:
    using = {name: set(load_workflow(name)['on']) & UNTRUSTED_TRIGGERS for name in all_workflow_names()}

    assert {name: triggers for name, triggers in using.items() if triggers} == {'pr-gate.yml': {'pull_request_target'}}


def test_the_title_check_runs_on_every_change_to_a_pull_request_title_or_head() -> None:
    workflow = load_workflow('pr-title.yml')
    jobs = workflow['jobs']

    assert workflow['on'] == {'pull_request': {'types': ['opened', 'edited', 'reopened', 'synchronize']}}
    assert len(jobs) == 1
    assert next(iter(jobs.values()))['name'] == 'Pull request title'
    assert only_job('pr-title.yml')['permissions'] == {'contents': 'read'}


def test_the_title_check_installs_the_project_the_way_the_quality_gate_does() -> None:
    title_job = only_job('pr-title.yml')
    gate_job = load_workflow('test.yml')['jobs']['check-code']

    def setup(job: dict[str, Any]) -> dict[str, Any]:
        step: dict[str, Any] = next(step for step in job['steps'] if step.get('uses', '').startswith('astral-sh/setup-uv@'))
        return step

    assert setup(title_job)['with'] == setup(gate_job)['with']
    assert step_running(title_job, 'uv sync') == step_running(gate_job, 'uv sync')


def title_step(job: dict[str, Any]) -> dict[str, Any]:
    step: dict[str, Any] = next(step for step in job['steps'] if 'pre-commit' in step.get('run', ''))
    return step


def test_the_title_check_passes_the_title_through_the_environment_to_the_commit_message_hook() -> None:
    step = title_step(only_job('pr-title.yml'))

    assert step['env'] == {'TITLE': '${{ github.event.pull_request.title }}'}
    assert '--hook-stage commit-msg' in step['run']
    assert 'uv run --frozen pre-commit run' in step['run']


def fake_uv(directory: Path) -> None:
    """Write a stand-in for uv that prints its arguments and the commit message file it is given.

    Args:
        directory: The directory to hold it.
    """
    path = directory / 'uv'
    path.write_text(
        '#!/bin/sh\n'
        'for argument in "$@"; do printf "argument: %s\\n" "$argument"; done\n'
        'while [ "$#" -gt 0 ]; do\n'
        '  if [ "$1" = --commit-msg-filename ]; then printf "message: "; cat "$2"; fi\n'
        '  shift\n'
        'done\n',
        encoding='utf-8',
        newline='\n',
    )
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def test_the_title_step_hands_the_hook_the_title_as_written_and_runs_none_of_it(tmp_path: Path) -> None:
    title = 'feat: add "$(touch ran)" and `touch ran` ; touch ran'
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    fake_uv(bin_dir)
    runner_temp = tmp_path / 'runner'
    runner_temp.mkdir()
    environment = {
        'TITLE': title,
        'RUNNER_TEMP': str(runner_temp),
        'PATH': str(bin_dir) + os.pathsep + os.environ['PATH'],
    }

    completed = run_script(title_step(only_job('pr-title.yml'))['run'], tmp_path, environment)

    assert completed.returncode == 0, completed.stderr
    assert f'message: {title}\n' in completed.stdout
    assert 'argument: --hook-stage' in completed.stdout
    assert not (tmp_path / 'ran').exists()
    assert not (runner_temp / 'ran').exists()

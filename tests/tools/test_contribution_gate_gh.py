"""Tests of `tools/contribution_gate.py` where it meets gh: the calls of `GhCli` and the command line."""

import json
import subprocess
import sys
from dataclasses import dataclass
from dataclasses import field
from pathlib import Path
from typing import Any

import pytest

from tests.tools.test_contribution_gate import AUTHOR
from tests.tools.test_contribution_gate import FORM_BODY
from tests.tools.test_contribution_gate import REPOSITORY
from tests.tools.test_contribution_gate import issue_event
from tests.tools.test_contribution_gate import open_issue
from tests.tools.test_contribution_gate import pull
from tools import contribution_gate
from tools.contribution_gate import AUTO_CLOSED
from tools.contribution_gate import BranchRewrittenError
from tools.contribution_gate import Comment
from tools.contribution_gate import GhCli
from tools.contribution_gate import GitHubError
from tools.contribution_gate import Issue

REWRITTEN = 'state cannot be changed. The topic branch was force-pushed or recreated.'
"""What GitHub says when it refuses to reopen a pull request whose branch was rewritten while it was closed."""


@dataclass
class Recorder:
    """Stands in for `subprocess.run`, answering every call with one canned result."""

    stdout: str = ''
    returncode: int = 0
    stderr: str = ''
    calls: list[tuple[list[str], str | None]] = field(default_factory=list)

    def record(self, command: list[str], options: dict[str, object]) -> None:
        assert 'shell' not in options
        stdin = options.get('input')
        assert stdin is None or isinstance(stdin, str)
        self.calls.append((command, stdin))

    def __call__(self, command: list[str], **options: object) -> subprocess.CompletedProcess[str]:
        self.record(command, options)
        return subprocess.CompletedProcess(command, self.returncode, self.stdout, self.stderr)


@pytest.fixture
def recorder(monkeypatch: pytest.MonkeyPatch) -> Recorder:
    fake = Recorder()
    monkeypatch.setattr(subprocess, 'run', fake)
    return fake


# The gh calls.


def test_a_comment_travels_as_json_on_standard_input_never_in_the_arguments(recorder: Recorder) -> None:
    body = 'Text with "quotes", $(command) and `ticks`'

    GhCli(REPOSITORY).create_comment(5, body)

    [(command, stdin)] = recorder.calls
    assert command == ['gh', 'api', '--method', 'POST', f'repos/{REPOSITORY}/issues/5/comments', '--input', '-']
    assert json.loads(stdin or '') == {'body': body}


def test_each_write_names_its_method_path_and_body(recorder: Recorder) -> None:
    gh = GhCli(REPOSITORY)

    gh.close_issue_as_not_planned(3)
    gh.set_pull_request_state(20, 'open')
    gh.add_label(20, AUTO_CLOSED)
    gh.remove_label(20, AUTO_CLOSED)
    gh.edit_comment(77, 'new')

    assert [(command[2:5], json.loads(stdin) if stdin else None) for command, stdin in recorder.calls] == [
        (['--method', 'PATCH', f'repos/{REPOSITORY}/issues/3'], {'state': 'closed', 'state_reason': 'not_planned'}),
        (['--method', 'PATCH', f'repos/{REPOSITORY}/pulls/20'], {'state': 'open'}),
        (['--method', 'POST', f'repos/{REPOSITORY}/issues/20/labels'], {'labels': [AUTO_CLOSED]}),
        (['--method', 'DELETE', f'repos/{REPOSITORY}/issues/20/labels/{AUTO_CLOSED}'], None),
        (['--method', 'PATCH', f'repos/{REPOSITORY}/issues/comments/77'], {'body': 'new'}),
    ]


def test_the_lookups_read_what_github_returns(recorder: Recorder) -> None:
    gh = GhCli(REPOSITORY)
    recorder.stdout = json.dumps({'permission': 'write', 'role_name': 'maintain'})
    assert gh.permission(AUTHOR) == 'write'
    recorder.stdout = json.dumps({'number': 7, 'state': 'open', 'assignees': [{'login': AUTHOR}]})
    assert gh.issue(7) == open_issue()
    recorder.stdout = json.dumps({'number': 8, 'state': 'open', 'assignees': [], 'pull_request': {}})
    assert gh.issue(8) == Issue(number=8, state='open', is_pull_request=True, assignees=frozenset())
    recorder.stdout = json.dumps({'number': 20, 'user': {'login': AUTHOR}, 'body': None, 'state': 'closed', 'labels': []})
    assert gh.pull_request(20) == pull(body='', state='closed')
    recorder.stdout = json.dumps([[{'number': 20, 'pull_request': {}}, {'number': 21}], [{'number': 22, 'pull_request': {}}]])
    assert gh.closed_pull_requests(AUTHOR, AUTO_CLOSED) == [20, 22]
    recorder.stdout = json.dumps([[{'id': 1, 'body': 'a'}], [{'id': 2, 'body': None}]])
    assert gh.comments(20) == [Comment(1, 'a'), Comment(2, '')]

    commands = [command for command, _ in recorder.calls]
    assert commands[0] == ['gh', 'api', f'repos/{REPOSITORY}/collaborators/{AUTHOR}/permission']
    query = ['-f', 'state=closed', '-f', f'labels={AUTO_CLOSED}', '-f', f'creator={AUTHOR}']
    assert commands[4][2:] == ['--method', 'GET', f'repos/{REPOSITORY}/issues', *query, '--paginate', '--slurp']
    assert commands[5][2:] == [f'repos/{REPOSITORY}/issues/20/comments', '--paginate', '--slurp']


def test_a_missing_issue_reads_as_none_and_any_other_error_fails(recorder: Recorder) -> None:
    recorder.returncode, recorder.stderr = 1, 'gh: Not Found (HTTP 404)'
    assert GhCli(REPOSITORY).issue(99) is None

    recorder.stderr = 'gh: Server Error (HTTP 502)'
    with pytest.raises(GitHubError, match=r'HTTP 502'):
        GhCli(REPOSITORY).issue(99)
    with pytest.raises(GitHubError, match=r'HTTP 502'):
        GhCli(REPOSITORY).create_comment(99, 'x')


def test_a_failed_call_carries_the_status_and_the_response_github_gave(recorder: Recorder) -> None:
    response = json.dumps({'message': 'Server Error'})
    recorder.returncode, recorder.stderr, recorder.stdout = 1, 'gh: Server Error (HTTP 502)', response

    with pytest.raises(GitHubError) as raised:
        GhCli(REPOSITORY).add_label(20, AUTO_CLOSED)

    assert raised.value.status == 502
    assert raised.value.response == response
    assert response not in str(raised.value)


def test_a_failed_call_without_an_error_line_carries_the_response_in_its_message(recorder: Recorder) -> None:
    response = json.dumps({'message': 'Server Error'})
    recorder.returncode, recorder.stderr, recorder.stdout = 1, '', response

    with pytest.raises(GitHubError) as raised:
        GhCli(REPOSITORY).add_label(20, AUTO_CLOSED)

    assert raised.value.status is None
    assert raised.value.response == response
    assert str(raised.value).endswith(f'failed: {response}')


@pytest.mark.parametrize(
    ('stderr', 'response'),
    [
        (
            'gh: Validation Failed (HTTP 422)',
            {'message': 'Validation Failed', 'errors': [{'resource': 'PullRequest', 'code': 'custom', 'message': REWRITTEN}]},
        ),
        (f'gh: {REWRITTEN} (HTTP 422)', {'message': REWRITTEN}),
    ],
    ids=['in-the-errors', 'as-the-message'],
)
def test_a_reopen_refused_for_a_rewritten_branch_raises_its_own_error(
    recorder: Recorder, stderr: str, response: dict[str, Any]
) -> None:
    recorder.returncode, recorder.stderr, recorder.stdout = 1, stderr, json.dumps(response)

    with pytest.raises(BranchRewrittenError) as raised:
        GhCli(REPOSITORY).set_pull_request_state(20, 'open')

    assert raised.value.status == 422


@pytest.mark.parametrize(
    ('state', 'stderr', 'response'),
    [
        ('open', 'gh: Validation Failed (HTTP 422)', {'message': 'Validation Failed', 'errors': [{'message': 'other'}]}),
        ('open', f'gh: {REWRITTEN} (HTTP 403)', {'message': REWRITTEN}),
        ('closed', f'gh: {REWRITTEN} (HTTP 422)', {'message': REWRITTEN}),
    ],
    ids=['other-422', 'other-status', 'closing'],
)
def test_any_other_refusal_of_a_state_change_is_a_plain_error(
    recorder: Recorder, state: str, stderr: str, response: dict[str, Any]
) -> None:
    recorder.returncode, recorder.stderr, recorder.stdout = 1, stderr, json.dumps(response)

    with pytest.raises(GitHubError) as raised:
        GhCli(REPOSITORY).set_pull_request_state(20, state)

    assert not isinstance(raised.value, BranchRewrittenError)


# The command line.


def run_main(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, event: dict[str, Any]) -> int:
    event_path = tmp_path / 'event.json'
    event_path.write_text(json.dumps(event), encoding='utf-8')
    monkeypatch.setenv('GITHUB_EVENT_PATH', str(event_path))
    monkeypatch.setenv('GITHUB_REPOSITORY', REPOSITORY)
    return contribution_gate.main([command])


def test_the_issue_command_reads_the_event_file_and_closes_the_issue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, recorder: Recorder, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder.stdout = json.dumps({'permission': 'read'})

    assert run_main(tmp_path, monkeypatch, 'issue', issue_event('It broke.')) == 0

    assert [command[2:5] for command, _ in recorder.calls] == [
        [f'repos/{REPOSITORY}/collaborators/{AUTHOR}/permission'],
        ['--method', 'POST', f'repos/{REPOSITORY}/issues/3/comments'],
        ['--method', 'PATCH', f'repos/{REPOSITORY}/issues/3'],
    ]
    assert 'commented and closed it' in capsys.readouterr().out


def test_a_failed_request_makes_the_command_fail_with_the_error_github_gave(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, recorder: Recorder, capsys: pytest.CaptureFixture[str]
) -> None:
    recorder.returncode, recorder.stderr = 1, 'gh: Resource not accessible by integration (HTTP 403)'
    recorder.stdout = json.dumps({'message': 'Resource not accessible by integration', 'documentation_url': 'response-body'})

    assert run_main(tmp_path, monkeypatch, 'issue', issue_event('It broke.')) == 1

    assert len(recorder.calls) == 1
    output = capsys.readouterr()
    assert output.err.startswith('gate failed: ')
    assert 'Resource not accessible by integration (HTTP 403)' in output.err
    assert 'response-body' not in output.err + output.out


def test_the_pull_request_command_reads_the_template_of_the_checkout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, recorder: Recorder
) -> None:
    template = tmp_path / 'template.md'
    template.write_text('- [ ] I read the change.\n- [ ] The tests pass.\n', encoding='utf-8')
    monkeypatch.setattr(contribution_gate, 'TEMPLATE', template)
    body = 'Fixes #7\n- [x] I read the change.'
    answers = iter(
        [
            json.dumps({'number': 20, 'user': {'login': AUTHOR}, 'body': body, 'state': 'open', 'labels': []}),
            json.dumps({'permission': 'read'}),
            json.dumps({'number': 7, 'state': 'open', 'assignees': [{'login': AUTHOR}]}),
            json.dumps([[]]),
        ]
    )

    def answer(command: list[str], **options: object) -> subprocess.CompletedProcess[str]:
        recorder.record(command, options)
        return subprocess.CompletedProcess(command, 0, next(answers, ''), '')

    monkeypatch.setattr(subprocess, 'run', answer)

    assert run_main(tmp_path, monkeypatch, 'pull-request', {'pull_request': {'number': 20}}) == 0
    comment = next(stdin for command, stdin in recorder.calls if command[2:4] == ['--method', 'POST'])
    assert '  - The tests pass.' in json.loads(comment or '')['body']


def test_a_reopen_refused_for_a_rewritten_branch_ends_the_command_normally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, recorder: Recorder, capsys: pytest.CaptureFixture[str]
) -> None:
    template = tmp_path / 'template.md'
    template.write_text('- [ ] I read the change.\n', encoding='utf-8')
    monkeypatch.setattr(contribution_gate, 'TEMPLATE', template)
    closed = {'number': 20, 'user': {'login': AUTHOR}, 'body': 'Fixes #7\n- [x] I read the change.', 'state': 'closed'}
    issue = {'number': 7, 'state': 'open', 'assignees': [{'login': AUTHOR}]}
    refused = subprocess.CompletedProcess([], 1, json.dumps({'message': REWRITTEN}), f'gh: {REWRITTEN} (HTTP 422)')
    answers = iter(
        [
            subprocess.CompletedProcess([], 0, json.dumps(closed | {'labels': [{'name': AUTO_CLOSED}]}), ''),
            subprocess.CompletedProcess([], 0, json.dumps({'permission': 'read'}), ''),
            subprocess.CompletedProcess([], 0, json.dumps(issue), ''),
            refused,
        ]
    )

    def answer(command: list[str], **options: object) -> subprocess.CompletedProcess[str]:
        recorder.record(command, options)
        return next(answers, subprocess.CompletedProcess(command, 0, json.dumps([[]]), ''))

    monkeypatch.setattr(subprocess, 'run', answer)

    assert run_main(tmp_path, monkeypatch, 'pull-request', {'pull_request': {'number': 20}}) == 0

    assert [command[2:5] for command, _ in recorder.calls][3:] == [
        ['--method', 'PATCH', f'repos/{REPOSITORY}/pulls/20'],
        [f'repos/{REPOSITORY}/issues/20/comments', '--paginate', '--slurp'],
        ['--method', 'POST', f'repos/{REPOSITORY}/issues/20/comments'],
        ['--method', 'DELETE', f'repos/{REPOSITORY}/issues/20/labels/{AUTO_CLOSED}'],
    ]
    assert 'cannot reopen' in capsys.readouterr().out


def test_the_script_runs_in_an_isolated_interpreter_with_the_standard_library_alone(tmp_path: Path) -> None:
    """The workflows run the script with the runner's Python and nothing installed, as this test does."""
    event_path = tmp_path / 'event.json'
    event_path.write_text(json.dumps(issue_event(FORM_BODY)), encoding='utf-8')
    environment = {'GITHUB_EVENT_PATH': str(event_path), 'GITHUB_REPOSITORY': REPOSITORY, 'PATH': ''}
    script = Path(contribution_gate.__file__)

    completed = subprocess.run(
        [sys.executable, '-I', str(script), 'issue'], capture_output=True, text=True, env=environment, check=False
    )

    assert completed.returncode == 0, completed.stderr
    assert completed.stdout == 'issue #3 came through a form\n'

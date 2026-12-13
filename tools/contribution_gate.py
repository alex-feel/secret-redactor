"""Hold issues and pull requests to the contribution rules of CONTRIBUTING.md.

Usage: `python -I tools/contribution_gate.py issue|pull-request|assigned`, run by the workflows
`issue-gate.yml` and `pr-gate.yml` on a checkout of the default branch. Each subcommand reads the
event from the file `GITHUB_EVENT_PATH` names and the repository from `GITHUB_REPOSITORY`, and talks to
GitHub through `gh api`, which takes its token from `GH_TOKEN`.

- `issue` (an issue was opened): an issue passes when its body holds the `Pre-submission Checks`
  heading followed by a task list of at least two boxes, all ticked, which is what every issue form
  writes. Otherwise the gate comments once, pointing at the forms, and closes the issue as not planned.
- `pull-request` (a pull request was opened, edited or reopened): a pull request passes when its
  description holds a closing reference such as `Fixes #12` to an open issue of the repository to which
  its author is assigned, and every box of `.github/PULL_REQUEST_TEMPLATE.md` appears ticked. Otherwise
  the gate writes one comment that names what is missing, labels the pull request `auto-closed` and
  closes it. A pull request with that label that passes is reopened, its label removed and its comment
  edited. GitHub cannot reopen a pull request whose branch was force-pushed or recreated while it was
  closed; for such a pull request the gate edits its comment to say so and to ask for a new pull request
  that references the same issue, and removes the label, so later runs leave it alone.
- `assigned` (an issue was assigned): every closed pull request with the label `auto-closed` that the
  new assignee opened and that references the issue is checked again as above.

Neither gate touches an issue or pull request whose author has write or admin permission on the
repository, nor a pull request with the label `gate-exempt`. A closed pull request without the
`auto-closed` label was closed by a person and is left alone. Apart from the refused reopen above, a
failed lookup or write ends the run with the error GitHub gave and changes nothing further; nothing is
ever closed on an error.

Only the standard library is used, because the workflows run the script without installing the project.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from typing import Protocol

FORM_CHECKS_HEADING = 'Pre-submission Checks'
"""The label of the checkbox group that opens every issue form; a submitted form renders it as a heading."""

MIN_FORM_BOXES = 2
"""The fewest boxes the group holds in any form, so a body with fewer did not come from a form."""

TEMPLATE = Path(__file__).resolve().parent.parent / '.github' / 'PULL_REQUEST_TEMPLATE.md'
"""The pull request template of the checkout, whose boxes a description has to tick."""

AUTO_CLOSED = 'auto-closed'
"""The label the gate puts on a pull request it closed."""

GATE_EXEMPT = 'gate-exempt'
"""The label that exempts a pull request from the gate."""

SKIPPED_PERMISSIONS = frozenset({'admin', 'write'})
"""Author permissions the gates skip; the permission endpoint reports the maintain role as write."""

MARKER = '<!-- contribution-gate -->'
"""The hidden first line of the gate's comment on a pull request, by which the comment is found again."""

TASK_ITEM = re.compile(r'^\s*[-*+]\s+\[([ xX])\]\s+(.*\S)\s*$')
CLOSING_REFERENCE = re.compile(r'\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?):?\s+#(\d+)\b', re.IGNORECASE)


HTTP_STATUS = re.compile(r'\bHTTP (\d{3})\b')
"""How gh names the status of a failed request in its error line."""

BRANCH_REWRITTEN = 'force-pushed or recreated'
"""The words by which GitHub says it cannot reopen a pull request whose branch changed while it was closed."""


class GitHubError(Exception):
    """A request to GitHub failed.

    Attributes:
        status: The HTTP status GitHub answered with, or None when none is known.
        response: The response body GitHub sent, kept for the caller. The message carries the error line gh
            printed and leaves the body out; only when gh printed no error line does the body stand in for it.
    """

    def __init__(self, message: str, status: int | None = None, response: str = '') -> None:
        super().__init__(message)
        self.status = status
        self.response = response


class BranchRewrittenError(GitHubError):
    """GitHub refused to reopen a pull request, because its branch was force-pushed or recreated while it was closed."""


@dataclass(frozen=True)
class Issue:
    """The state of an issue or pull request, as the issues endpoint reports it."""

    number: int
    state: str
    is_pull_request: bool
    assignees: frozenset[str]


@dataclass(frozen=True)
class PullRequest:
    """The state of a pull request that the gate reads."""

    number: int
    author: str
    body: str
    state: str
    labels: frozenset[str]


@dataclass(frozen=True)
class Comment:
    """A comment on an issue or pull request."""

    id: int
    body: str


class GitHub(Protocol):
    """The requests the gates make of GitHub, for one repository."""

    def permission(self, login: str) -> str:
        """Return the base permission of a user on the repository: admin, write, read or none."""
        ...

    def issue(self, number: int) -> Issue | None:
        """Return an issue or pull request by number, or None when the repository has none of that number."""
        ...

    def pull_request(self, number: int) -> PullRequest:
        """Return a pull request by number."""
        ...

    def closed_pull_requests(self, author: str, label: str) -> list[int]:
        """Return the numbers of the closed pull requests that a user opened and that carry a label."""
        ...

    def comments(self, number: int) -> list[Comment]:
        """Return every comment on an issue or pull request, oldest first."""
        ...

    def create_comment(self, number: int, body: str) -> None:
        """Post a comment on an issue or pull request."""
        ...

    def edit_comment(self, comment_id: int, body: str) -> None:
        """Replace the text of a comment."""
        ...

    def close_issue_as_not_planned(self, number: int) -> None:
        """Close an issue with the reason not planned."""
        ...

    def set_pull_request_state(self, number: int, state: str) -> None:
        """Open or close a pull request.

        Raises:
            BranchRewrittenError: When GitHub cannot reopen the pull request, because its branch was
                force-pushed or recreated while it was closed.
        """
        ...

    def add_label(self, number: int, label: str) -> None:
        """Add a label to an issue or pull request."""
        ...

    def remove_label(self, number: int, label: str) -> None:
        """Remove a label from an issue or pull request."""
        ...


def task_items(lines: Sequence[str]) -> list[tuple[bool, str]]:
    """Read the task list items of some lines, with whether each is ticked and its text.

    Args:
        lines: The lines to read.

    Returns:
        One pair per task list item, in order.
    """
    items: list[tuple[bool, str]] = []
    for line in lines:
        match = TASK_ITEM.match(line)
        if match:
            items.append((match.group(1) != ' ', ' '.join(match.group(2).split())))
    return items


def form_checks_ticked(body: str) -> bool:
    """Tell whether an issue body holds the checkbox group of a form with every box ticked.

    A submitted form writes each field as a level-three heading, so the group reads as the heading
    `### Pre-submission Checks`, an empty line, and one task list item per option.

    Args:
        body: The issue body.

    Returns:
        Whether the heading is there and followed by at least two task list items, all ticked.
    """
    lines = body.splitlines()
    heading = f'### {FORM_CHECKS_HEADING}'
    for index, line in enumerate(lines):
        if line.strip() != heading:
            continue
        rest = lines[index + 1 :]
        while rest and not rest[0].strip():
            rest = rest[1:]
        block: list[str] = []
        for following in rest:
            if not TASK_ITEM.match(following):
                break
            block.append(following)
        items = task_items(block)
        return len(items) >= MIN_FORM_BOXES and all(ticked for ticked, _ in items)
    return False


def closing_references(body: str) -> list[int]:
    """Return the issue numbers a description closes, in the order of their first reference.

    A closing reference is one of GitHub's closing keywords, in any case and with an optional colon,
    followed by `#` and a number of this repository.

    Args:
        body: The pull request description.

    Returns:
        The referenced numbers, each once.
    """
    return list(dict.fromkeys(int(number) for number in CLOSING_REFERENCE.findall(body)))


def template_boxes(template: str) -> list[str]:
    """Return the text of every checkbox of the pull request template.

    Args:
        template: The text of the template.

    Returns:
        The box texts, in order, with runs of white space collapsed.
    """
    return [text for _, text in task_items(template.splitlines())]


def unticked_boxes(description: str, boxes: Sequence[str]) -> list[str]:
    """Return the template boxes that a description does not show ticked.

    Args:
        description: The pull request description.
        boxes: The box texts of the template.

    Returns:
        The boxes with no ticked task list item of the same text in the description.
    """
    ticked = {text for is_ticked, text in task_items(description.splitlines()) if is_ticked}
    return [box for box in boxes if box not in ticked]


def reference_problem(issue: Issue | None, number: int, author: str) -> str | None:
    """Say why a referenced number does not let a pull request pass, or None when it does.

    Args:
        issue: What the repository holds under the number, or None for nothing.
        number: The referenced number.
        author: The login of the pull request's author.

    Returns:
        A sentence naming the problem, or None.
    """
    if issue is None:
        return f'#{number} is not an issue of this repository.'
    if issue.is_pull_request:
        return f'#{number} is a pull request; the reference has to name an issue.'
    if issue.state != 'open':
        return f'#{number} is closed; the reference has to name an open issue.'
    if author.lower() not in {login.lower() for login in issue.assignees}:
        return (
            f'#{number} is not assigned to @{author}. Comment on the issue to ask for it; this pull request '
            'reopens by itself once the issue is assigned to you.'
        )
    return None


def pull_request_problems(github: GitHub, pull: PullRequest, boxes: Sequence[str]) -> list[str]:
    """Return what keeps a pull request from passing the gate, one sentence each.

    Args:
        github: The repository.
        pull: The pull request.
        boxes: The box texts of the template.

    Returns:
        The problems, empty when the pull request passes.
    """
    problems: list[str] = []
    references = closing_references(pull.body)
    if not references:
        problems.append(
            'The description names no issue. Add a line such as `Fixes #123` that names the open issue assigned to you.'
        )
    else:
        found = [reference_problem(github.issue(number), number, pull.author) for number in references]
        if all(problem is not None for problem in found):
            problems.extend(problem for problem in found if problem is not None)
    missing = unticked_boxes(pull.body, boxes)
    if missing:
        problems.append('These checklist boxes of the template are not ticked in the description:')
        problems.extend(f'  - {box}' for box in missing)
    return problems


def closing_comment(problems: Sequence[str]) -> str:
    lines = [
        MARKER,
        'This pull request was closed automatically because it does not meet the rules in CONTRIBUTING.md yet:',
        '',
        *(problem if problem.startswith('  - ') else f'- {problem}' for problem in problems),
        '',
        'Edit the description to fix what is listed, and this pull request reopens by itself once nothing is missing.',
    ]
    return '\n'.join(lines)


PASSED_COMMENT = f'{MARKER}\nThe requirements are met now, so this pull request was reopened.'

REOPEN_REFUSED_COMMENT = (
    f'{MARKER}\nThe requirements are met now, but GitHub cannot reopen this pull request: its branch was '
    'force-pushed or recreated while the pull request was closed. Please open a new pull request that references '
    'the same issue.'
)


def issue_closing_comment(repository: str) -> str:
    return (
        'Thank you for opening an issue. Issues here are accepted through the issue forms only, so this one was '
        'closed automatically. Each form asks for what is needed to act on a report. A new issue through a form '
        f'is welcome: https://github.com/{repository}/issues/new/choose'
    )


def is_skipped_author(github: GitHub, login: str) -> bool:
    return github.permission(login) in SKIPPED_PERMISSIONS


def check_issue(github: GitHub, event: Mapping[str, Any], repository: str) -> str:
    """Hold a newly opened issue to the forms.

    Args:
        github: The repository.
        event: The payload of the issues event.
        repository: The repository as owner/name.

    Returns:
        What the gate did, for the log.
    """
    issue = event['issue']
    number: int = issue['number']
    if issue['state'] != 'open':
        return f'issue #{number} is closed already; nothing to do'
    if form_checks_ticked(issue.get('body') or ''):
        return f'issue #{number} came through a form'
    author: str = issue['user']['login']
    if is_skipped_author(github, author):
        return f'issue #{number} is by @{author}, who has write permission; skipped'
    github.create_comment(number, issue_closing_comment(repository))
    github.close_issue_as_not_planned(number)
    return f'issue #{number} did not come through a form; commented and closed it'


def find_gate_comment(github: GitHub, number: int) -> Comment | None:
    return next((comment for comment in github.comments(number) if MARKER in comment.body), None)


def write_gate_comment(github: GitHub, number: int, body: str) -> None:
    """Post the gate's comment on a pull request, or edit the one it posted before.

    Args:
        github: The repository.
        number: The pull request.
        body: The text of the comment.
    """
    existing = find_gate_comment(github, number)
    if existing is None:
        github.create_comment(number, body)
    elif existing.body != body:
        github.edit_comment(existing.id, body)


def check_pull_request(github: GitHub, number: int, boxes: Sequence[str]) -> str:
    """Hold a pull request to the rules, closing or reopening it as they require.

    Args:
        github: The repository.
        number: The pull request.
        boxes: The box texts of the template.

    Returns:
        What the gate did, for the log.
    """
    pull = github.pull_request(number)
    if GATE_EXEMPT in pull.labels:
        return f'pull request #{number} carries {GATE_EXEMPT}; skipped'
    closed_by_gate = AUTO_CLOSED in pull.labels
    if pull.state != 'open' and not closed_by_gate:
        return f'pull request #{number} was closed by a person; left alone'
    if is_skipped_author(github, pull.author):
        return f'pull request #{number} is by @{pull.author}, who has write permission; skipped'
    problems = pull_request_problems(github, pull, boxes)
    if not problems:
        if not closed_by_gate:
            return f'pull request #{number} meets the rules'
        if pull.state != 'open':
            try:
                github.set_pull_request_state(number, 'open')
            except BranchRewrittenError:
                write_gate_comment(github, number, REOPEN_REFUSED_COMMENT)
                github.remove_label(number, AUTO_CLOSED)
                return f'pull request #{number} meets the rules now, but GitHub cannot reopen it; commented and unlabeled it'
        github.remove_label(number, AUTO_CLOSED)
        write_gate_comment(github, number, PASSED_COMMENT)
        return f'pull request #{number} meets the rules now; reopened it'
    write_gate_comment(github, number, closing_comment(problems))
    if not closed_by_gate:
        github.add_label(number, AUTO_CLOSED)
    if pull.state == 'open':
        github.set_pull_request_state(number, 'closed')
    return f'pull request #{number} does not meet the rules; commented and closed it'


def check_assignment(github: GitHub, event: Mapping[str, Any], boxes: Sequence[str]) -> list[str]:
    """Check again the pull requests the gate closed that a new assignment of their issue may let pass.

    Args:
        github: The repository.
        event: The payload of the issues event.
        boxes: The box texts of the template.

    Returns:
        What the gate did, one line per pull request it checked.
    """
    assignee = event.get('assignee')
    if not assignee:
        return []
    issue_number: int = event['issue']['number']
    return [
        check_pull_request(github, number, boxes)
        for number in github.closed_pull_requests(assignee['login'], AUTO_CLOSED)
        if issue_number in closing_references(github.pull_request(number).body)
    ]


class GhCli:
    """The requests of `GitHub`, made through `gh api` for one repository.

    Every call passes an argument list to `subprocess.run`, never a shell, and every request body
    travels as JSON on standard input.
    """

    def __init__(self, repository: str) -> None:
        self.repository = repository

    def call(self, *arguments: str, payload: Mapping[str, Any] | None = None) -> str:
        """Run `gh api` and return what it printed.

        Args:
            arguments: The arguments after `gh api`.
            payload: The request body, sent on standard input.

        Returns:
            The standard output of gh, the response body as JSON or nothing.

        Raises:
            GitHubError: When gh exits with an error, with the status gh names and the response body.
        """
        command = ['gh', 'api', *arguments]
        stdin = None
        if payload is not None:
            command += ['--input', '-']
            stdin = json.dumps(payload)
        completed = subprocess.run(command, input=stdin, capture_output=True, text=True, encoding='utf-8', check=False)
        if completed.returncode != 0:
            error = completed.stderr.strip()
            status = HTTP_STATUS.search(error)
            raise GitHubError(
                f'gh api {" ".join(arguments)} failed: {error or completed.stdout.strip()}',
                status=int(status.group(1)) if status else None,
                response=completed.stdout,
            )
        return completed.stdout

    def path(self, tail: str) -> str:
        return f'repos/{self.repository}/{tail}'

    def permission(self, login: str) -> str:
        permission: str = json.loads(self.call(self.path(f'collaborators/{login}/permission')))['permission']
        return permission

    def issue(self, number: int) -> Issue | None:
        try:
            data = json.loads(self.call(self.path(f'issues/{number}')))
        except GitHubError as error:
            if error.status == 404:
                return None
            raise
        return Issue(
            number=data['number'],
            state=data['state'],
            is_pull_request='pull_request' in data,
            assignees=frozenset(user['login'] for user in data.get('assignees') or []),
        )

    def pull_request(self, number: int) -> PullRequest:
        data = json.loads(self.call(self.path(f'pulls/{number}')))
        return PullRequest(
            number=data['number'],
            author=data['user']['login'],
            body=data.get('body') or '',
            state=data['state'],
            labels=frozenset(label['name'] for label in data.get('labels') or []),
        )

    def closed_pull_requests(self, author: str, label: str) -> list[int]:
        query = ['-f', 'state=closed', '-f', f'labels={label}', '-f', f'creator={author}']
        pages = json.loads(self.call('--method', 'GET', self.path('issues'), *query, '--paginate', '--slurp'))
        return [item['number'] for page in pages for item in page if 'pull_request' in item]

    def comments(self, number: int) -> list[Comment]:
        pages = json.loads(self.call(self.path(f'issues/{number}/comments'), '--paginate', '--slurp'))
        return [Comment(id=item['id'], body=item.get('body') or '') for page in pages for item in page]

    def create_comment(self, number: int, body: str) -> None:
        self.call('--method', 'POST', self.path(f'issues/{number}/comments'), payload={'body': body})

    def edit_comment(self, comment_id: int, body: str) -> None:
        self.call('--method', 'PATCH', self.path(f'issues/comments/{comment_id}'), payload={'body': body})

    def close_issue_as_not_planned(self, number: int) -> None:
        payload = {'state': 'closed', 'state_reason': 'not_planned'}
        self.call('--method', 'PATCH', self.path(f'issues/{number}'), payload=payload)

    def set_pull_request_state(self, number: int, state: str) -> None:
        try:
            self.call('--method', 'PATCH', self.path(f'pulls/{number}'), payload={'state': state})
        except GitHubError as error:
            refused = state == 'open' and error.status == 422 and BRANCH_REWRITTEN in f'{error}\n{error.response}'
            if refused:
                raise BranchRewrittenError(str(error), status=error.status, response=error.response) from error
            raise

    def add_label(self, number: int, label: str) -> None:
        self.call('--method', 'POST', self.path(f'issues/{number}/labels'), payload={'labels': [label]})

    def remove_label(self, number: int, label: str) -> None:
        self.call('--method', 'DELETE', self.path(f'issues/{number}/labels/{label}'))


def read_event(environ: Mapping[str, str]) -> dict[str, Any]:
    event: dict[str, Any] = json.loads(Path(environ['GITHUB_EVENT_PATH']).read_text(encoding='utf-8'))
    return event


def run(command: str, github: GitHub, event: Mapping[str, Any], repository: str, template: str) -> list[str]:
    """Run one subcommand.

    Args:
        command: `issue`, `pull-request` or `assigned`.
        github: The repository.
        event: The event payload.
        repository: The repository as owner/name.
        template: The text of the pull request template.

    Returns:
        What the gate did, one line per item it checked.
    """
    if command == 'issue':
        return [check_issue(github, event, repository)]
    boxes = template_boxes(template)
    if command == 'pull-request':
        return [check_pull_request(github, event['pull_request']['number'], boxes)]
    return check_assignment(github, event, boxes)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the subcommand the arguments name against the event of the environment.

    Args:
        argv: The command-line arguments, or None for those of the process.

    Returns:
        0 when the gate ran to its end, 1 when a request to GitHub failed.
    """
    parser = argparse.ArgumentParser(description='Hold issues and pull requests to the contribution rules.')
    parser.add_argument('command', choices=['issue', 'pull-request', 'assigned'])
    arguments = parser.parse_args(argv)
    repository = os.environ['GITHUB_REPOSITORY']
    try:
        outcomes = run(
            arguments.command,
            GhCli(repository),
            read_event(os.environ),
            repository,
            TEMPLATE.read_text(encoding='utf-8'),
        )
    except GitHubError as error:
        print(f'gate failed: {error}', file=sys.stderr)
        return 1
    for outcome in outcomes:
        print(outcome)
    return 0


if __name__ == '__main__':
    sys.exit(main())

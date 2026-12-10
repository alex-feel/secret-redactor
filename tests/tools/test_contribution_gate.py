"""Tests of `tools/contribution_gate.py`: its decisions, run against a fake of GitHub."""

from collections.abc import Sequence
from dataclasses import dataclass
from dataclasses import field
from dataclasses import replace
from typing import Any

import pytest

from tools import contribution_gate
from tools.contribution_gate import AUTO_CLOSED
from tools.contribution_gate import GATE_EXEMPT
from tools.contribution_gate import MARKER
from tools.contribution_gate import BranchRewrittenError
from tools.contribution_gate import Comment
from tools.contribution_gate import GitHubError
from tools.contribution_gate import Issue
from tools.contribution_gate import PullRequest

REPOSITORY = 'octo/project'
AUTHOR = 'contributor'
BOXES = ['I read the change.', 'The tests pass.']
TICKED = '- [x] I read the change.\n- [x] The tests pass.'
FORM_BODY = (
    '### Pre-submission Checks\n\n- [x] I am using the latest version\n- [x] I searched existing issues\n'
    '- [x] This issue contains no real secret\n\n### Bug Description\n\nIt broke.'
)


@dataclass
class FakeGitHub:
    """A repository held in memory that records every write the gate makes."""

    permissions: dict[str, str] = field(default_factory=dict)
    issues: dict[int, Issue] = field(default_factory=dict)
    pulls: dict[int, PullRequest] = field(default_factory=dict)
    posted: dict[int, list[Comment]] = field(default_factory=dict)
    writes: list[tuple[Any, ...]] = field(default_factory=list)
    fail_on: str | None = None
    rewritten: set[int] = field(default_factory=set)

    def check(self, request: str) -> None:
        if request == self.fail_on:
            raise GitHubError(f'{request} failed: HTTP 502', status=502)

    def permission(self, login: str) -> str:
        self.check('permission')
        return self.permissions.get(login, 'read')

    def issue(self, number: int) -> Issue | None:
        self.check('issue')
        return self.issues.get(number)

    def pull_request(self, number: int) -> PullRequest:
        self.check('pull_request')
        return self.pulls[number]

    def closed_pull_requests(self, author: str, label: str) -> list[int]:
        closed = [(number, pull) for number, pull in self.pulls.items() if pull.state == 'closed']
        return [number for number, pull in closed if pull.author == author and label in pull.labels]

    def comments(self, number: int) -> list[Comment]:
        return list(self.posted.get(number, []))

    def create_comment(self, number: int, body: str) -> None:
        self.check('create_comment')
        self.writes.append(('comment', number, body))
        comments = self.posted.setdefault(number, [])
        comments.append(Comment(id=1000 + len(comments), body=body))

    def edit_comment(self, comment_id: int, body: str) -> None:
        self.check('edit_comment')
        self.writes.append(('edit', comment_id, body))
        for number, comments in self.posted.items():
            self.posted[number] = [Comment(comment.id, body) if comment.id == comment_id else comment for comment in comments]

    def close_issue_as_not_planned(self, number: int) -> None:
        self.check('close_issue')
        self.writes.append(('close-issue', number))

    def set_pull_request_state(self, number: int, state: str) -> None:
        self.check('set_state')
        if state == 'open' and number in self.rewritten:
            raise BranchRewrittenError(f'reopening #{number} failed: HTTP 422', status=422)
        self.writes.append(('state', number, state))
        self.pulls[number] = replace(self.pulls[number], state=state)

    def add_label(self, number: int, label: str) -> None:
        self.check('add_label')
        self.writes.append(('label', number, label))
        self.pulls[number] = replace(self.pulls[number], labels=self.pulls[number].labels | {label})

    def remove_label(self, number: int, label: str) -> None:
        self.check('remove_label')
        self.writes.append(('unlabel', number, label))
        self.pulls[number] = replace(self.pulls[number], labels=self.pulls[number].labels - {label})

    def kinds(self) -> list[str]:
        return [write[0] for write in self.writes]


def open_issue(number: int = 7, assignees: Sequence[str] = (AUTHOR,), state: str = 'open') -> Issue:
    return Issue(number=number, state=state, is_pull_request=False, assignees=frozenset(assignees))


def pull(body: str = f'Fixes #7\n\n{TICKED}', state: str = 'open', labels: Sequence[str] = ()) -> PullRequest:
    return PullRequest(number=20, author=AUTHOR, body=body, state=state, labels=frozenset(labels))


def repository(pull_request: PullRequest | None = None, **issues: Issue) -> FakeGitHub:
    github = FakeGitHub(issues={7: open_issue()} | {int(key.removeprefix('n')): value for key, value in issues.items()})
    github.pulls[20] = pull_request or pull()
    return github


def issue_event(body: str | None, state: str = 'open', author: str = AUTHOR) -> dict[str, Any]:
    return {'issue': {'number': 3, 'state': state, 'body': body, 'user': {'login': author}}}


# The issue gate.


def test_a_body_a_form_wrote_passes_the_issue_gate() -> None:
    assert contribution_gate.form_checks_ticked(FORM_BODY)
    assert contribution_gate.form_checks_ticked(FORM_BODY.replace('[x]', '[X]'))


@pytest.mark.parametrize(
    'body',
    [
        '',
        'It broke.',
        FORM_BODY.replace('- [x] I searched', '- [ ] I searched'),
        '### Pre-submission Checks\n\n- [x] I am using the latest version\n\n### Bug Description',
        '### Pre-submission Checks\n\nI checked everything.\n- [x] one\n- [x] two',
        '## Pre-submission Checks\n\n- [x] one\n- [x] two',
        '- [x] one\n- [x] two\n### Pre-submission Checks',
    ],
    ids=['empty', 'no-heading', 'one-unticked', 'one-box', 'text-before-boxes', 'other-level', 'boxes-before-heading'],
)
def test_a_body_without_the_ticked_group_fails_the_issue_gate(body: str) -> None:
    assert not contribution_gate.form_checks_ticked(body)


@pytest.mark.parametrize('body', ['', 'It broke.', None, FORM_BODY.replace('[x] This', '[ ] This')])
def test_an_issue_that_did_not_come_through_a_form_gets_one_comment_and_is_closed_as_not_planned(body: str | None) -> None:
    github = FakeGitHub()

    contribution_gate.check_issue(github, issue_event(body), REPOSITORY)

    assert github.kinds() == ['comment', 'close-issue']
    comment = github.writes[0][2]
    assert f'https://github.com/{REPOSITORY}/issues/new/choose' in comment
    assert 'through the issue forms only' in comment
    assert 'welcome' in comment


def test_an_issue_from_a_form_is_left_open() -> None:
    github = FakeGitHub()

    contribution_gate.check_issue(github, issue_event(FORM_BODY), REPOSITORY)

    assert github.writes == []


@pytest.mark.parametrize(('permission', 'closed'), [('admin', False), ('write', False), ('read', True), ('none', True)])
def test_the_issue_gate_skips_authors_with_write_permission_only(permission: str, closed: bool) -> None:
    github = FakeGitHub(permissions={AUTHOR: permission})

    contribution_gate.check_issue(github, issue_event('It broke.'), REPOSITORY)

    assert (github.kinds() == ['comment', 'close-issue']) is closed


def test_the_issue_gate_does_nothing_to_a_closed_issue() -> None:
    github = FakeGitHub()

    contribution_gate.check_issue(github, issue_event('It broke.', state='closed'), REPOSITORY)

    assert github.writes == []


@pytest.mark.parametrize('failing', ['permission', 'create_comment'])
def test_a_failed_request_ends_the_issue_gate_before_it_closes_anything(failing: str) -> None:
    github = FakeGitHub(fail_on=failing)

    with pytest.raises(GitHubError):
        contribution_gate.check_issue(github, issue_event('It broke.'), REPOSITORY)

    assert 'close-issue' not in github.kinds()


# Reading a pull request description.


@pytest.mark.parametrize(
    'keyword', ['close', 'closes', 'closed', 'fix', 'fixes', 'fixed', 'resolve', 'resolves', 'resolved', 'FIXES', 'Closes:']
)
def test_every_closing_keyword_names_the_issue(keyword: str) -> None:
    assert contribution_gate.closing_references(f'This {keyword} #42 for good.') == [42]


@pytest.mark.parametrize('body', ['Fixes #', 'Refers to #42', 'prefixes #42', 'Fixes octo/other#42', 'Fixes 42'])
def test_text_that_is_no_closing_reference_names_no_issue(body: str) -> None:
    assert contribution_gate.closing_references(body) == []


def test_the_references_come_once_each_in_order() -> None:
    assert contribution_gate.closing_references('Fixes #9, closes #4 and resolves #9') == [9, 4]


def test_the_template_boxes_are_read_from_its_task_list_and_ticked_boxes_from_the_description() -> None:
    template = '# Summary\n\nFixes #\n\n## Checklist\n\n- [ ] I read the change.\n- [ ]   The tests   pass.\n'
    boxes = contribution_gate.template_boxes(template)

    assert boxes == BOXES
    assert contribution_gate.unticked_boxes('* [X] I read the change.\n- [x] The tests pass.', boxes) == []
    assert contribution_gate.unticked_boxes('- [x] I read the change.\n- [ ] The tests pass.', boxes) == ['The tests pass.']
    assert contribution_gate.unticked_boxes('- [x] I read the change. - [x] The tests pass.', boxes) == boxes


# The pull request gate.


def test_a_pull_request_that_meets_the_rules_is_left_as_it_is() -> None:
    github = repository()

    assert contribution_gate.check_pull_request(github, 20, BOXES) == 'pull request #20 meets the rules'
    assert github.writes == []


def assert_closed_with(github: FakeGitHub, *sentences: str) -> None:
    assert github.kinds() == ['comment', 'label', 'state']
    assert github.writes[1:] == [('label', 20, AUTO_CLOSED), ('state', 20, 'closed')]
    comment: str = github.writes[0][2]
    assert comment.startswith(MARKER)
    for sentence in sentences:
        assert sentence in comment


def test_a_pull_request_with_no_closing_reference_is_commented_labeled_and_closed() -> None:
    github = repository(pull(body=TICKED))

    contribution_gate.check_pull_request(github, 20, BOXES)

    assert_closed_with(github, 'The description names no issue.', '`Fixes #123`')


@pytest.mark.parametrize(
    ('issue', 'sentence'),
    [
        (None, '#7 is not an issue of this repository.'),
        (open_issue(state='closed'), '#7 is closed'),
        (Issue(number=7, state='open', is_pull_request=True, assignees=frozenset({AUTHOR})), '#7 is a pull request'),
        (open_issue(assignees=['someone-else']), '#7 is not assigned to @contributor.'),
        (open_issue(assignees=[]), '#7 is not assigned to @contributor.'),
    ],
    ids=['missing', 'closed', 'pull-request', 'assigned-to-another', 'unassigned'],
)
def test_a_pull_request_whose_reference_does_not_qualify_is_closed_with_the_reason(issue: Issue | None, sentence: str) -> None:
    github = repository()
    if issue is None:
        del github.issues[7]
    else:
        github.issues[7] = issue

    contribution_gate.check_pull_request(github, 20, BOXES)

    assert_closed_with(github, sentence)


def test_one_qualifying_reference_among_others_is_enough() -> None:
    github = repository(pull(body=f'Fixes #5 and fixes #7\n\n{TICKED}'))

    contribution_gate.check_pull_request(github, 20, BOXES)

    assert github.writes == []


def test_the_assignee_is_matched_without_regard_to_case() -> None:
    github = repository()
    github.issues[7] = open_issue(assignees=['Contributor'])

    contribution_gate.check_pull_request(github, 20, BOXES)

    assert github.writes == []


def test_a_pull_request_with_an_unticked_box_is_closed_naming_the_box() -> None:
    github = repository(pull(body='Fixes #7\n\n- [x] I read the change.\n- [ ] The tests pass.'))

    contribution_gate.check_pull_request(github, 20, BOXES)

    assert_closed_with(github, 'These checklist boxes of the template are not ticked', '  - The tests pass.')
    assert 'I read the change.' not in github.writes[0][2]


def test_the_comment_lists_every_problem_at_once() -> None:
    github = repository(pull(body='- [x] I read the change.'))

    contribution_gate.check_pull_request(github, 20, BOXES)

    assert_closed_with(github, 'The description names no issue.', '  - The tests pass.')


@pytest.mark.parametrize('permission', ['admin', 'write'])
def test_the_pull_request_gate_skips_authors_with_write_permission(permission: str) -> None:
    github = repository(pull(body='nothing'))
    github.permissions[AUTHOR] = permission

    contribution_gate.check_pull_request(github, 20, BOXES)

    assert github.writes == []


@pytest.mark.parametrize('state', ['open', 'closed'])
def test_a_pull_request_labeled_gate_exempt_is_skipped(state: str) -> None:
    github = repository(pull(body='nothing', state=state, labels=[GATE_EXEMPT, AUTO_CLOSED]))
    github.fail_on = 'permission'

    assert 'skipped' in contribution_gate.check_pull_request(github, 20, BOXES)
    assert github.writes == []


def test_a_closed_pull_request_without_the_gate_label_is_left_alone() -> None:
    github = repository(pull(body='nothing', state='closed'))
    github.fail_on = 'permission'

    assert 'left alone' in contribution_gate.check_pull_request(github, 20, BOXES)
    assert github.writes == []


def test_a_closed_pull_request_that_now_passes_is_reopened_unlabeled_and_its_comment_edited() -> None:
    github = repository(pull(body='nothing'))
    contribution_gate.check_pull_request(github, 20, BOXES)
    github.pulls[20] = replace(github.pulls[20], body=f'Fixes #7\n\n{TICKED}')
    github.writes.clear()

    contribution_gate.check_pull_request(github, 20, BOXES)

    passed = contribution_gate.PASSED_COMMENT
    assert github.writes == [('state', 20, 'open'), ('unlabel', 20, AUTO_CLOSED), ('edit', 1000, passed)]
    assert [comment.body for comment in github.posted[20]] == [contribution_gate.PASSED_COMMENT]


def test_a_closed_pull_request_that_still_fails_gets_its_one_comment_edited() -> None:
    github = repository(pull(body='nothing'))
    contribution_gate.check_pull_request(github, 20, BOXES)
    github.pulls[20] = replace(github.pulls[20], body='Fixes #7\n\n- [x] I read the change.')
    github.writes.clear()

    contribution_gate.check_pull_request(github, 20, BOXES)

    assert github.kinds() == ['edit']
    assert len(github.posted[20]) == 1
    assert 'The description names no issue.' not in github.posted[20][0].body
    assert '  - The tests pass.' in github.posted[20][0].body


def test_an_unchanged_failure_writes_nothing_more() -> None:
    github = repository(pull(body='nothing'))
    contribution_gate.check_pull_request(github, 20, BOXES)
    github.writes.clear()

    contribution_gate.check_pull_request(github, 20, BOXES)

    assert github.writes == []


def test_the_gate_finds_its_comment_by_the_marker_among_others() -> None:
    github = repository(pull(body='nothing'))
    github.posted[20] = [Comment(id=5, body='A question from a reviewer.')]
    contribution_gate.check_pull_request(github, 20, BOXES)
    github.pulls[20] = replace(github.pulls[20], body=f'Fixes #7\n\n{TICKED}')

    contribution_gate.check_pull_request(github, 20, BOXES)

    assert [comment.body for comment in github.posted[20]] == ['A question from a reviewer.', contribution_gate.PASSED_COMMENT]


@pytest.mark.parametrize('failing', ['permission', 'issue', 'pull_request'])
def test_a_failed_lookup_ends_the_pull_request_gate_with_nothing_written(failing: str) -> None:
    github = repository(pull(body='Fixes #7'))
    github.fail_on = failing

    with pytest.raises(GitHubError):
        contribution_gate.check_pull_request(github, 20, BOXES)

    assert github.writes == []


def test_a_failed_comment_leaves_the_pull_request_open_and_unlabeled() -> None:
    github = repository(pull(body='nothing'))
    github.fail_on = 'create_comment'

    with pytest.raises(GitHubError):
        contribution_gate.check_pull_request(github, 20, BOXES)

    assert github.writes == []
    assert github.pulls[20].state == 'open'


# A new assignment.


def assignment(issue: int = 7, login: str | None = AUTHOR) -> dict[str, Any]:
    return {'issue': {'number': issue}, 'assignee': {'login': login} if login else None}


def test_assigning_the_issue_reopens_the_pull_request_the_gate_closed() -> None:
    github = repository(pull(body=f'Fixes #7\n\n{TICKED}', state='closed', labels=[AUTO_CLOSED]))
    github.posted[20] = [Comment(id=1000, body=f'{MARKER}\nold')]

    outcomes = contribution_gate.check_assignment(github, assignment(), BOXES)

    assert outcomes == ['pull request #20 meets the rules now; reopened it']
    assert github.pulls[20].state == 'open'
    assert AUTO_CLOSED not in github.pulls[20].labels


def test_assigning_another_issue_or_another_person_reopens_nothing() -> None:
    github = repository(pull(body=f'Fixes #7\n\n{TICKED}', state='closed', labels=[AUTO_CLOSED]))

    assert contribution_gate.check_assignment(github, assignment(issue=8), BOXES) == []
    assert contribution_gate.check_assignment(github, assignment(login='someone-else'), BOXES) == []
    assert contribution_gate.check_assignment(github, assignment(login=None), BOXES) == []
    assert github.writes == []


def test_an_assignment_leaves_a_pull_request_closed_by_a_person_alone() -> None:
    github = repository(pull(body=f'Fixes #7\n\n{TICKED}', state='closed'))

    assert contribution_gate.check_assignment(github, assignment(), BOXES) == []
    assert github.writes == []


# A pull request GitHub cannot reopen, because its branch was force-pushed or recreated while it was closed.


def rewritten_repository(*numbers: int) -> FakeGitHub:
    github = repository()
    del github.pulls[20]
    for number in numbers:
        github.pulls[number] = replace(pull(state='closed', labels=[AUTO_CLOSED]), number=number)
        github.posted[number] = [Comment(id=100 * number, body=f'{MARKER}\nold')]
    github.rewritten = {numbers[0]}
    return github


def test_a_refused_reopen_edits_the_comment_to_say_so_and_drops_the_label() -> None:
    github = rewritten_repository(5)

    outcome = contribution_gate.check_pull_request(github, 5, BOXES)

    comment = contribution_gate.REOPEN_REFUSED_COMMENT
    assert github.writes == [('edit', 500, comment), ('unlabel', 5, AUTO_CLOSED)]
    assert github.pulls[5].state == 'closed'
    assert 'cannot reopen' in outcome
    assert comment.startswith(MARKER)
    for sentence in ('GitHub cannot reopen this pull request', 'force-pushed', 'open a new pull request', 'same issue'):
        assert sentence in comment


def test_a_pull_request_whose_reopen_was_refused_is_left_alone_after() -> None:
    github = rewritten_repository(5)
    contribution_gate.check_pull_request(github, 5, BOXES)
    github.writes.clear()

    assert 'left alone' in contribution_gate.check_pull_request(github, 5, BOXES)
    assert contribution_gate.check_assignment(github, assignment(), BOXES) == []
    assert github.writes == []


def test_an_assignment_goes_on_to_the_next_pull_request_after_a_refused_reopen() -> None:
    github = rewritten_repository(5, 6)

    outcomes = contribution_gate.check_assignment(github, assignment(), BOXES)

    assert len(outcomes) == 2
    assert 'cannot reopen' in outcomes[0]
    assert outcomes[1] == 'pull request #6 meets the rules now; reopened it'
    assert github.pulls[6].state == 'open'
    assert AUTO_CLOSED not in github.pulls[5].labels | github.pulls[6].labels


def test_a_failed_comment_after_a_refused_reopen_keeps_the_label_for_the_next_run() -> None:
    github = rewritten_repository(5)
    github.fail_on = 'edit_comment'

    with pytest.raises(GitHubError):
        contribution_gate.check_pull_request(github, 5, BOXES)

    assert AUTO_CLOSED in github.pulls[5].labels


def test_any_other_error_on_reopening_still_fails_the_run() -> None:
    github = rewritten_repository(5, 6)
    github.rewritten = set()
    github.fail_on = 'set_state'

    with pytest.raises(GitHubError):
        contribution_gate.check_assignment(github, assignment(), BOXES)

    assert github.writes == []

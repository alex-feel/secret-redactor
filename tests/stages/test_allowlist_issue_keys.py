"""Tests of the allowlist's mark on an issue key right after a link phrase, and of the bounds of its reading."""

import time
from collections.abc import Callable
from collections.abc import Collection
from typing import cast

import pytest

from secret_redactor import ConfigurationError
from secret_redactor.stages import DEFAULT_LINK_PHRASES
from secret_redactor.stages import Allowlist
from secret_redactor.stages._link_phrases import link_phrase_pattern
from secret_redactor.stages._link_phrases import linked_issue_keys
from secret_redactor.stages._text import TextView
from tests.stages.allowlist_marks import marked
from tests.stages.pattern_lint import lint_violations

KIND = 'issue key'
KEY = 'cBilling-37'
UPPER = 'PROJ-12'
PASSWORD = 'Falcon-' + '5512'
PLACEHOLDER = '[redacted secret 1]'
LONG_KEY = 'P' * 40 + '-' + '9' * 20
MEGABYTE = 1 << 20
SLOWDOWN = 5
"""How many times longer the reading of a line of links may take than the reading of short lines without a phrase."""

PHRASES = (
    'relates to',
    'depends on',
    'is required for',
    'duplicates',
    'is duplicated by',
    'subtask of',
    'parent for',
    'blocks',
    'is blocked by',
    'clones',
    'is cloned by',
)


def key_marks(text: str, stage: Allowlist | None = None) -> list[str]:
    return [value for value, kind in marked(text, stage or Allowlist()) if kind == KIND]


MARKS = [
    # the phrases, their case, and where they stand on the line
    *((f'{phrase} {KEY}', [KEY]) for phrase in PHRASES),
    (f'relates to {UPPER}', [UPPER]),
    (f'Relates To {KEY}', [KEY]),
    (f'RELATES TO {KEY}', [KEY]),
    (f'rELATES tO {KEY}', [KEY]),
    (f'State Fixed relates to {KEY}', [KEY]),
    (f'This task relates to {KEY}.', [KEY]),
    (f'Please check: it depends on {UPPER}, then merge.', [UPPER]),
    (f'(relates to {UPPER})', [UPPER]),
    (f'[blocks {UPPER}]', [UPPER]),
    (f'first line\n  relates to {KEY}\nlast line', [KEY]),
    (f'- relates to {KEY}', [KEY]),
    (f'> relates to {KEY}', [KEY]),
    (f'1. relates to {KEY}', [KEY]),
    (f'Links: relates to {KEY}', [KEY]),
    (f'x\u00a0relates to {KEY}', [KEY]),
    (f'\trelates to {KEY}', [KEY]),
    (f'first\r\nrelates to {KEY}\r\nlast', [KEY]),
    (f'{PLACEHOLDER} relates to {KEY}', [KEY]),
    (f'relates to depends on {KEY}', [KEY]),
    (f'xrelates to {KEY}', []),
    (f'it correlates to {KEY}', []),
    (f'see {KEY}', []),
    (f'{KEY} relates to nothing', []),
    (f'"relates to {KEY}"', []),
    (f'`relates to {KEY}`', []),
    (f"'relates to {KEY}'", []),
    (f'run the command "relates to {KEY}" there', []),
    (f'run the command `relates to {KEY}` there', []),
    (f'**relates to** {KEY}', []),
    (f'*relates to {KEY}*', []),
    (f'{{relates to {KEY}}}', []),
    (f'<relates to {KEY}>', []),
    (f'/relates to {KEY}', []),
    (f'Links:relates to {KEY}', []),
    (f'command=relates to {KEY}', []),
    (f'{PLACEHOLDER}relates to {KEY}', []),
    # what stands between the phrase and the key
    (f'relates to\t{KEY}', [KEY]),
    (f'relates to    {KEY}', [KEY]),
    (f'relates to \t {KEY}', [KEY]),
    (f'relates  to {KEY}', []),
    (f'relates to: {KEY}', []),
    (f'relates to "{KEY}"', []),
    (f'relates to `{KEY}`', []),
    (f'relates to the {KEY}', []),
    (f'relates to\n{KEY}', []),
    (f'relates to\r\n{KEY}', []),
    (f'relates to\u00a0{KEY}', []),
    (f'relates\u00a0to {KEY}', []),
    (f'relates\tto {KEY}', []),
    (f'relates to {PLACEHOLDER} {KEY}', []),
    (f'relates to {PLACEHOLDER}{KEY}', []),
    (f'relates to ({KEY})', []),
    (f'relates to [{KEY}]', []),
    (f'relates to <{KEY}>', []),
    (f'relates to #{KEY}', []),
    (f'relates to \u201c{KEY}\u201d', []),
    (f'relates to [{KEY}](https://tracker.example.com/issue/{KEY})', []),
    (f'relates to https://tracker.example.com/issue/{KEY}', []),
    (f'relates to {UPPER} and {KEY}', [UPPER]),
    (f'relates to {UPPER}, PROJ-13', [UPPER]),
    (f'relates to {UPPER},PROJ-13', []),
    # the key form
    ('relates to AB-1', ['AB-1']),
    ('relates to PROJ_X-7', ['PROJ_X-7']),
    ('relates to utf-8', ['utf-8']),
    (f'relates to {LONG_KEY}', [LONG_KEY]),
    ('relates to ab-1', ['ab-1']),
    ('relates to a1-1', ['a1-1']),
    ('relates to A_-1', ['A_-1']),
    ('relates to x86-64', ['x86-64']),
    ('relates to COVID-19', ['COVID-19']),
    ('relates to A-1', []),
    ('relates to 4DM-123', []),
    ('relates to ПРОЕКТ-12', []),
    ('relates to PROJ-12a', []),
    ('relates to my-project-12', []),
    ('relates to PROJ-12-3', []),
    ('relates to PROJ--12', []),
    ('relates to PROJ-', []),
    ('relates to PROJ-12/x', []),
    ('relates to 2024-12', []),
    ('relates to PROJ-١٢', []),
    ('relates to PROJ\u201112', []),
    # what stands after the key
    (f'relates to {UPPER}.', [UPPER]),
    (f'relates to {UPPER}),', [UPPER]),
    (f'relates to {UPPER}:', [UPPER]),
    (f'relates to {KEY};', [KEY]),
    (f'relates to {KEY}!', [KEY]),
    (f'relates to {KEY}?', [KEY]),
    (f'relates to {KEY}\u2026', [KEY]),
    (f"relates to {KEY}'s parent", [KEY]),
    (f'relates to {KEY}{PLACEHOLDER}', [KEY]),
    (f'relates to {KEY} State In Progress', [KEY]),
    (f'relates to {KEY}.,', []),
    (f'relates to {KEY}...', []),
    (f'relates to {KEY}\u2019s parent', []),
    (f'he wrote "it relates to {KEY}."', []),
    # an assignment, a naming word, and what a rule stage reports
    (f'"command": "relates to {KEY}"', []),
    (f'{{"command": "relates to {KEY}"}}', []),
    (f'command: "relates to {KEY}"', []),
    (f'query = "State Fixed relates to {KEY}"', []),
    (f'command: relates to {KEY}', [KEY]),
    (f'Note: this task relates to {KEY}', [KEY]),
    (f'[12:01] alice: it relates to {KEY}', [KEY]),
    (f'relates to {KEY} = done', [KEY]),
    (f'password = "relates to {PASSWORD}"', []),
    (f'password: relates to {PASSWORD}', [PASSWORD]),
    (f'the password relates to {PASSWORD}', [PASSWORD]),
    (f'password relates to {PASSWORD}', [PASSWORD]),
    (f'password = relates to {PASSWORD}', [PASSWORD]),
    (f'token: blocks {PASSWORD}', [PASSWORD]),
    (f'The new admin password duplicates {PASSWORD} now', [PASSWORD]),
    (f'blocks {PASSWORD}', [PASSWORD]),
    (f'password: {PASSWORD} relates to {PASSWORD}', [PASSWORD]),
    # copies of the key
    (f'relates to {KEY} (see {KEY})', [KEY]),
    (f'relates to {KEY}\nduplicates {KEY}', [KEY, KEY]),
    (f'{KEY} is open\nrelates to {KEY}', [KEY]),
    ('the bucket relates to metrics-12', ['metrics-12']),
]


@pytest.mark.parametrize(('text', 'expected'), MARKS)
def test_the_issue_key_marks_are_the_key_right_after_a_link_phrase(text: str, expected: list[str]) -> None:
    assert key_marks(text) == expected


def test_an_issue_key_and_an_issue_reference_leave_each_other_alone() -> None:
    marks = marked('relates to acme/widgets#7')

    assert ('acme/widgets#7', 'issue reference') in marks
    assert [value for value, kind in marks if kind == KIND] == []


def test_an_issue_key_and_a_bucket_name_each_keep_their_own_mark() -> None:
    marks = marked(f'the key for the bucket ab3cdef7-metrics-backups relates to {UPPER}')

    assert ('ab3cdef7-metrics-backups', 'resource name') in marks
    assert (UPPER, KIND) in marks


def test_the_default_phrases_are_the_eleven_link_names() -> None:
    assert set(PHRASES) == DEFAULT_LINK_PHRASES
    assert len(DEFAULT_LINK_PHRASES) == 11
    assert Allowlist().link_phrases == DEFAULT_LINK_PHRASES
    assert isinstance(Allowlist().link_phrases, frozenset)


SETTING_LINES = (f'relates to {KEY}', f'fixes {KEY}', f'see also {UPPER}')


@pytest.mark.parametrize(
    ('phrases', 'marks', 'attribute'),
    [
        (DEFAULT_LINK_PHRASES, [[KEY], [], []], DEFAULT_LINK_PHRASES),
        (DEFAULT_LINK_PHRASES | {'fixes', 'see also'}, [[KEY], [KEY], [UPPER]], DEFAULT_LINK_PHRASES | {'fixes', 'see also'}),
        ({'fixes'}, [[], [KEY], []], {'fixes'}),
        ([], [[], [], []], set()),
        (['  Relates   To  '], [[KEY], [], []], {'relates to'}),
        (['Fixes', 'fixes'], [[], [KEY], []], {'fixes'}),
    ],
    ids=['default', 'extended', 'replaced', 'empty', 'spaced', 'twice in two cases'],
)
def test_the_phrases_given_decide_after_which_phrase_a_key_is_marked(
    phrases: Collection[str], marks: list[list[str]], attribute: set[str]
) -> None:
    stage = Allowlist(link_phrases=phrases)

    assert [key_marks(line, stage) for line in SETTING_LINES] == marks
    assert stage.link_phrases == attribute


@pytest.mark.parametrize(
    ('text', 'marks'),
    [
        (f'is sub-task of {KEY}', [KEY]),
        (f'State Fixed relates to: {KEY}', []),
        (f'Das schließt {UPPER} ab', [UPPER]),
        (f'SCHLIEßT {UPPER}', [UPPER]),
        (f'step 2 of {UPPER}', [UPPER]),
        (f'see a+b (c) {UPPER}', [UPPER]),
        (f'see axb (c) {UPPER}', []),
        (f'relates to {KEY}', []),
    ],
)
def test_a_phrase_may_hold_any_character_and_each_matches_itself(text: str, marks: list[str]) -> None:
    stage = Allowlist(link_phrases=['is sub-task of', 'Relates to:', 'schließt', 'step 2 of', 'a+b (c)'])

    assert key_marks(text, stage) == marks
    assert stage.link_phrases == {'is sub-task of', 'relates to:', 'schließt', 'step 2 of', 'a+b (c)'}


@pytest.mark.parametrize(
    'phrases',
    ['relates to', [''], ['   '], [1], 3, ['relates to', 7]],
    ids=['single string', 'empty entry', 'blanks', 'number entry', 'number', 'list with a number'],
)
def test_a_setting_that_holds_no_phrase_is_refused(phrases: object) -> None:
    with pytest.raises(ConfigurationError, match='link_phrases'):
        Allowlist(link_phrases=cast('Collection[str]', phrases))


def test_the_pattern_of_the_default_phrases_passes_the_shape_lint_and_an_empty_set_has_none() -> None:
    built = link_phrase_pattern(DEFAULT_LINK_PHRASES)

    assert built is not None
    assert lint_violations(built[0].pattern) == []
    assert link_phrase_pattern(frozenset()) is None


def fewest_seconds(read: Callable[[], object]) -> float:
    """Return the fewest seconds of three calls, so a pause of the machine does not count."""
    timings = []
    for _ in range(3):
        started = time.perf_counter()
        read()
        timings.append(time.perf_counter() - started)
    return min(timings)


def test_a_megabyte_line_of_links_is_read_in_time_close_to_short_lines_of_keys_after_no_phrase() -> None:
    phrases = link_phrase_pattern(DEFAULT_LINK_PHRASES)
    link = f'State Fixed relates to {KEY} '
    count = MEGABYTE // len(link)
    links = TextView(link * count)
    plain = f'State Fixed related to {KEY}'
    lines = TextView('\n'.join([plain] * (MEGABYTE // (len(plain) + 1))))

    assert len(list(linked_issue_keys(links, phrases))) == count
    assert list(linked_issue_keys(lines, phrases)) == []
    assert fewest_seconds(lambda: list(linked_issue_keys(links, phrases))) < SLOWDOWN * fewest_seconds(
        lambda: list(linked_issue_keys(lines, phrases))
    )

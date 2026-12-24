"""Tests of the allowlist mark on a Markdown link label that is the start of the hex id its own target ends in."""

import functools
import random
import time
from collections.abc import Callable
from collections.abc import Iterable

import pytest
from hypothesis import given
from hypothesis import settings
from hypothesis import strategies as st

from benchmark import synth
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from secret_redactor.stages._allowlist_regions import commit_labels
from secret_redactor.stages._candidates import link_targets
from secret_redactor.stages._text import TextView
from tests.stages.allowlist_marks import hex_value
from tests.stages.allowlist_marks import marked
from tests.stages.allowlist_marks import marked_characters

RULES = default_rules()
ID = hex_value(20261224)
"""A commit id of 40 hex digits."""
OTHER = hex_value(20261225)
LONG = hex_value(20261226, 64)
REPO = 'https://git.example.com/team/app'
PLACEHOLDER = '[redacted secret 1]'


def label_marked(text: str, label: str) -> bool:
    start = text.index(f'[{label}]') + 1
    return (label, 'hex id') in marked(text) and set(range(start, start + len(label))) <= marked_characters(text)


def label_unmarked(text: str, label: str) -> bool:
    start = text.index(f'{label}]')
    return not set(range(start, start + len(label))) <= marked_characters(text)


def target_marked(text: str, target: str) -> bool:
    start = text.index(target, text.index(']('))
    marks = marked_characters(text)
    return any(offset in marks for offset in range(start, start + len(target)))


@pytest.mark.parametrize(
    ('label', 'target'),
    [
        (ID[:7], f'{REPO}/commit/{ID}'),
        (ID[:8], f'{REPO}/-/tree/{ID}'),
        (ID[:12], f'{REPO}/commit/{ID}'),
        (ID, f'{REPO}/commit/{ID}'),
        (LONG, f'{REPO}/blob/{LONG}'),
        (LONG[:63], f'{REPO}/blob/{LONG}'),
        (ID[:7].upper(), f'{REPO}/commit/{ID}'),
        (ID[:7], f'{REPO}/commit/{ID.upper()}'),
        (ID[:7], f'{REPO}/commit/{ID}?w=1'),
        (ID[:7], f'{REPO}/commit/{ID}#diff-1'),
        (ID[:7], f'{REPO}/commit/{ID}?a=b#c'),
        (ID[:7], f'{REPO}/commit/{ID}/'),
        (ID[:7], f'{REPO}/commit/{ID}//'),
        (ID[:7], f'{REPO}/commit/{ID} "the fix"'),
        (ID[:7], f'../commit/{ID}'),
        (ID[:7], ID),
    ],
)
def test_a_label_that_starts_the_id_its_target_ends_in_is_a_hex_id(label: str, target: str) -> None:
    text = f'Fixed in [{label}]({target}).'

    assert label_marked(text, label), text
    assert target_marked(text, target.split()[0]), text


@pytest.mark.parametrize('before', ['(', 'Fixes:\n', '- ', '| ', '\t'])
def test_a_label_after_an_opener_is_a_hex_id(before: str) -> None:
    text = f'{before}[{ID[:7]}]({REPO}/commit/{ID})'

    assert label_marked(text, ID[:7]), text


SHORT = ID[:7]


@pytest.mark.parametrize(
    ('text', 'label'),
    [
        (f'[{ID[:6]}]({REPO}/commit/{ID})', ID[:6]),
        (f'[{LONG}a]({REPO}/blob/{LONG})', LONG + 'a'),
        (f'[{ID[1:8]}]({REPO}/commit/{ID})', ID[1:8]),
        (f'[{OTHER[:7]}]({REPO}/commit/{ID})', OTHER[:7]),
        (f'[{SHORT}]({REPO}/commit/{OTHER})', SHORT),
        (f'[{SHORT}]({REPO}/commit/{ID}-backup)', SHORT),
        (f'[{SHORT}]({REPO}/commit/{ID}.patch)', SHORT),
        (f'[{SHORT}]({REPO}/commit/{ID}/files)', SHORT),
        (f'[{SHORT}]({REPO}/show?id={ID})', SHORT),
        (f'[{SHORT}](<{REPO}/commit/{ID}>)', SHORT),
        (f'[{SHORT}]({REPO}/commit/\n{ID})', SHORT),
        (f'![{SHORT}]({REPO}/commit/{ID})', SHORT),
        (f'NOTE=[{SHORT}]({REPO}/commit/{ID})', SHORT),
        (f'x[{SHORT}]({REPO}/commit/{ID})', SHORT),
        (f'-[{SHORT}]({REPO}/commit/{ID})', SHORT),
        (f'*[{SHORT}]({REPO}/commit/{ID})', SHORT),
        (f'**[{SHORT}]({REPO}/commit/{ID})', SHORT),
        (f'>[{SHORT}]({REPO}/commit/{ID})', SHORT),
        (f'|[{SHORT}]({REPO}/commit/{ID})', SHORT),
        (f'[[{SHORT}]({REPO}/commit/{ID})', SHORT),
        (f'"[{SHORT}]({REPO}/commit/{ID})', SHORT),
        (f'`[{SHORT}]({REPO}/commit/{ID})', SHORT),
        (f'a\u00a0[{SHORT}]({REPO}/commit/{ID})', SHORT),
        (f'{PLACEHOLDER}[{SHORT}]({REPO}/commit/{ID})', SHORT),
        (f'[{SHORT}](https://git.example.com/{PLACEHOLDER}/commit/{ID})', SHORT),
        (f'[{SHORT}]({REPO}/commit/{PLACEHOLDER})', SHORT),
        (f'key: [{ID[:12]}]({REPO}/commit/{ID})', ID[:12]),
        (f'token [{ID[:12]}]({REPO}/commit/{ID})', ID[:12]),
    ],
)
def test_a_label_outside_the_bounds_is_not_marked(text: str, label: str) -> None:
    assert label_unmarked(text, label), text


@pytest.mark.parametrize(
    'text',
    [
        f'[{SHORT} x]({REPO}/commit/{ID})',
        f'[`{SHORT}`]({REPO}/commit/{ID})',
        f'[{SHORT}][1]\n\n[1]: {REPO}/commit/{ID}',
    ],
)
def test_a_label_with_more_than_hex_digits_or_without_its_own_target_is_not_marked(text: str) -> None:
    start = text.index(SHORT)

    assert not set(range(start, start + 7)) <= marked_characters(text), text


def test_a_placeholder_behind_the_id_leaves_the_label_marked() -> None:
    text = f'[{SHORT}]({REPO}/commit/{ID}?t={PLACEHOLDER})'

    assert label_marked(text, SHORT)


def commit_link_line(seed: int) -> tuple[str, int, int, bool]:
    """Draw a link with a hex label of 6 to 65 digits before a target ending in its id, another id or the id with a tail.

    Returns:
        The line, the offset and length of the label, and whether the stage marks the label: a link standing alone
        whose target ends in the id that the label of 7 to 64 digits starts.
    """
    rng = random.Random(seed)
    identifier = synth.make_hex(rng, rng.choice([32, 40, 64]))
    length = rng.randint(6, 65)
    label = identifier[:length] if length <= len(identifier) else synth.make_hex(rng, length)
    ending = rng.choice(['same', 'other', 'tail'])
    if ending == 'same':
        target = f'{REPO}/commit/{identifier}'
    elif ending == 'other':
        target = f'{REPO}/commit/{synth.make_hex(rng, len(identifier))}'
    else:
        target = f'{REPO}/commit/{identifier}{rng.choice(["-backup", ".patch", "/files"])}'
    head = rng.choice(['', 'See ', 'token ', 'password: '])
    line = f'{head}[{label}]({target})'
    expected = head in {'', 'See '} and ending == 'same' and 7 <= length <= len(identifier)
    return line, len(head) + 1, length, expected


@settings(max_examples=200, deadline=None)
@given(seed=st.integers(0, 2**32))
def test_no_rule_reports_what_the_allowlist_marks_as_a_commit_label(seed: int) -> None:
    text, start, length, expected = commit_link_line(seed)
    label = set(range(start, start + length))
    reported = {offset for stage in RULES for span in stage.detect(text) for offset in range(span.start, span.end)}
    marks = marked_characters(text)

    if expected:
        assert label <= marks, text
    elif length not in {32, 40, 64} and not text.startswith(('token', 'password')):
        assert not label <= marks, text
    assert marks.isdisjoint(reported), text


LINKS = 200_000
SLOWDOWN = 5
"""How many times longer the label reading may take than the link reading on the same view."""


def fewest_seconds(read: Callable[[TextView], Iterable[object]], view: TextView) -> float:
    """Return the fewest seconds of three readings of a view, so a pause of the machine does not count."""
    timings = []
    for _ in range(3):
        started = time.perf_counter()
        list(read(view))
        timings.append(time.perf_counter() - started)
    return min(timings)


@functools.cache
def many_links() -> TextView:
    return TextView(PLACEHOLDER + '](x)' * LINKS)


def test_the_label_reading_on_many_links_takes_about_as_long_as_the_link_reading() -> None:
    view = many_links()

    assert fewest_seconds(commit_labels, view) < SLOWDOWN * fewest_seconds(link_targets, view)


@functools.cache
def allowlist(min_hex_label_length: int) -> Allowlist:
    return Allowlist(min_hex_label_length=min_hex_label_length)


def link(label: str, target: str = f'{REPO}/commit/{ID}') -> str:
    return f'Fixed in [{label}]({target}).'


def label_marked_by(stage: Allowlist, text: str, label: str) -> bool:
    start = text.index(f'[{label}]') + 1
    return (label, 'hex id') in marked(text, stage) and set(range(start, start + len(label))) <= marked_characters(text, stage)


def test_the_fewest_hex_digits_of_a_commit_label_is_seven_by_default() -> None:
    assert Allowlist().min_hex_label_length == 7


@pytest.mark.parametrize('bound', [None, 7], ids=['default', 'seven'])
def test_seven_hex_digits_are_a_commit_label_and_six_are_not_by_default(bound: int | None) -> None:
    stage = Allowlist() if bound is None else allowlist(bound)

    assert label_marked_by(stage, link(ID[:7]), ID[:7])
    assert not label_marked_by(stage, link(ID[:6]), ID[:6])


@pytest.mark.parametrize(('bound', 'shortest'), [(6, 6), (8, 8)])
def test_the_fewest_hex_digits_of_a_commit_label_can_be_set(bound: int, shortest: int) -> None:
    stage = allowlist(bound)

    assert label_marked_by(stage, link(ID[:shortest]), ID[:shortest])
    assert not label_marked_by(stage, link(ID[: shortest - 1]), ID[: shortest - 1])


def test_a_bound_above_sixty_four_turns_the_commit_label_reading_off() -> None:
    stage = allowlist(65)
    whole = f'[{ID}]({REPO}/commit/{ID})'

    assert not label_marked_by(stage, link(SHORT), SHORT)
    assert not label_marked_by(stage, link(LONG[:63], f'{REPO}/blob/{LONG}'), LONG[:63])
    assert label_marked_by(stage, whole, ID)


def test_a_bound_of_sixty_four_marks_only_a_whole_sixty_four_digit_label() -> None:
    stage = allowlist(64)

    assert label_marked_by(stage, f'([{LONG}]({REPO}/blob/{LONG}))', LONG)
    assert not label_marked_by(stage, f'([{LONG[:63]}]({REPO}/blob/{LONG}))', LONG[:63])


def test_the_label_reader_takes_the_fewest_digits_it_is_given() -> None:
    view = TextView(link(ID[:6]))
    label = (len('Fixed in ['), len('Fixed in [') + 6)

    assert label in list(commit_labels(view, min_length=6))
    assert label not in list(commit_labels(view))


@pytest.mark.parametrize('bound', [0, -1])
def test_a_hex_digit_bound_below_one_is_refused(bound: int) -> None:
    with pytest.raises(ConfigurationError, match=r'^min_hex_label_length must be at least 1$'):
        Allowlist(min_hex_label_length=bound)

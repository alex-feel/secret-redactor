"""Tests of how the free copies of found values are found, against the plain statement of the rule."""

import random
import re
import string
import sys
import time

import pytest
from hypothesis import example
from hypothesis import given
from hypothesis import strategies as st

from secret_redactor._combine import Pipeline
from secret_redactor._combine import Region
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._types import Kind
from secret_redactor._types import Span
from tests.helpers import FakeStage

PIECES = ('a', 'b', '1', '-', '_', ' ', '\n', 'ж', DEFAULT_PLACEHOLDER.render('token', 1))
KINDS = (Kind.SECRET, Kind.PASSWORD, Kind.TOKEN)
OPTION_OPENERS = '"\'`([{'
"""The characters besides whitespace that may stand right before the `-` of a one-letter option."""


def option_before(text: str, at: int) -> bool:
    """Tell whether a one-letter option stands right before a position: a `-` and one ASCII letter at a token start.

    Returns:
        Whether the two characters before `at` are a `-` and an ASCII letter, and that `-` starts the
        text or follows whitespace or one of the openers.
    """
    if at < 2 or text[at - 2] != '-' or text[at - 1] not in string.ascii_letters:
        return False
    return at == 2 or text[at - 3].isspace() or text[at - 3] in OPTION_OPENERS


def pieces_outside(text: str, span: Span, placeholders: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Cut the placeholders out of a span.

    Returns:
        The span whole when no placeholder overlaps it; otherwise the parts left over that hold a
        letter or digit.
    """
    parts = [(span.start, span.end)]
    for start, end in placeholders:
        cut: list[tuple[int, int]] = []
        for left, right in parts:
            if end <= left or right <= start:
                cut.append((left, right))
                continue
            if left < start:
                cut.append((left, start))
            if end < right:
                cut.append((end, right))
        parts = cut
    if parts == [(span.start, span.end)]:
        return parts
    return [(start, end) for start, end in parts if any(character.isalnum() for character in text[start:end])]


def inner_values(text: str, spans: list[Span]) -> dict[str, Region]:
    """Find the values that single findings give, each with its entry, as the rule states them.

    A piece of a span outside the placeholders that starts and ends with a letter or digit gives its
    text as a value. The entry starts where the leftmost piece with that text starts, and its kind is
    that of the piece the kind rule ranks first: a kind other than `secret` before `secret`, then the
    leftmost piece, then the kind word.

    Returns:
        The values in the order of their entries' starts.
    """
    placeholders = [(start, end) for start, end, _, _ in DEFAULT_PLACEHOLDER.finditer(text)]
    pieces: dict[str, list[tuple[int, int, str]]] = {}
    for span in spans:
        for start, end in pieces_outside(text, span, placeholders):
            if text[start].isalnum() and text[end - 1].isalnum():
                pieces.setdefault(text[start:end], []).append((start, end, str(span.kind)))
    entries: list[tuple[int, int, str, str]] = []
    for value, found in pieces.items():
        start, end, _ = min(found)
        kind = min(found, key=lambda piece: (piece[2] == Kind.SECRET, piece[0], piece[2]))[2]
        entries.append((start, end, value, kind))
    return {value: Region(start, end, kind, ()) for start, end, value, kind in sorted(entries)}


def stated_copies(text: str, found: list[Region], spans: list[Span], min_repeat_length: int) -> list[tuple[int, int, str]]:
    """Find the copies the way the rule states them, one value and one search at a time.

    The values are the texts of the regions in the order of their starts, then the inner values of
    the single findings; the first entry of a text is kept.

    Returns:
        The start, end and kind of each copy, sorted by start.
    """
    occupied = [(start, end) for start, end, _, _ in DEFAULT_PLACEHOLDER.finditer(text)]
    occupied += [(region.start, region.end) for region in found]
    values: dict[str, Region] = {}
    for region in sorted(found, key=lambda region: region.start):
        values.setdefault(text[region.start : region.end], region)
    for value, entry in inner_values(text, spans).items():
        values.setdefault(value, entry)
    copies: list[tuple[int, int, str]] = []
    for value, first in sorted(values.items(), key=lambda item: (-len(item[0]), item[1].start)):
        if len(value) < min_repeat_length:
            continue
        at = text.find(value)
        while at >= 0:
            end = at + len(value)
            glued = (at > 0 and text[at - 1].isalnum() and not option_before(text, at)) or (
                end < len(text) and text[end].isalnum()
            )
            if glued or any(start < end and at < stop for start, stop in occupied):
                at = text.find(value, at + 1)
                continue
            occupied.append((at, end))
            copies.append((at, end, first.kind))
            at = text.find(value, end)
    return sorted(copies)


@st.composite
def texts_with_findings(draw: st.DrawFn) -> tuple[str, list[Span]]:
    text = ''.join(draw(st.lists(st.sampled_from(PIECES), max_size=40)))
    spans: list[Span] = []
    if text:
        for _ in range(draw(st.integers(0, 6))):
            start = draw(st.integers(0, len(text) - 1))
            end = draw(st.integers(start + 1, min(len(text), start + 6)))
            spans.append(Span(start, end, draw(st.sampled_from(KINDS))))
    return text, spans


@given(texts_with_findings(), st.integers(1, 4))
@example(('ab1b -aab1b', [Span(0, 4, Kind.PASSWORD)]), 4)
@example(('-a-', [Span(0, 1, Kind.PASSWORD)]), 1)
@example(('K="abcd" then abcd', [Span(0, 8, Kind.SECRET), Span(3, 7, Kind.TOKEN)]), 4)
@example(('0:0', [Span(0, 1, Kind.PASSWORD), Span(0, 2, Kind.PASSWORD)]), 1)
def test_the_copies_are_the_ones_the_rule_states(case: tuple[str, list[Span]], min_repeat_length: int) -> None:
    text, spans = case
    pipeline = Pipeline([FakeStage('s', spans=spans)], placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=min_repeat_length)

    regions = pipeline.combine(text).regions

    found = [region for region in regions if region.stages]
    copies = [(region.start, region.end, region.kind) for region in regions if not region.stages]
    assert copies == stated_copies(text, found, spans, min_repeat_length)


def regions_of(text: str, stages: list[FakeStage], min_repeat_length: int) -> list[tuple[str, int, int, str, tuple[str, ...]]]:
    """Combine a text through one top-level step per stage.

    Returns:
        The text, start, end, kind and stages of every region, sorted by start.
    """
    regions = Pipeline(stages, placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=min_repeat_length).combine(text).regions
    return [(text[region.start : region.end], region.start, region.end, region.kind, region.stages) for region in regions]


def wider_and_inner(wider: list[Span], inner: list[Span]) -> list[FakeStage]:
    return [FakeStage('w', spans=wider), FakeStage('i', spans=inner)]


def test_a_later_occurrence_of_a_value_found_inside_a_longer_finding_is_a_copy() -> None:
    text = 'K="abcd" then abcd and abc'
    stages = wider_and_inner([Span(0, 8, Kind.SECRET)], [Span(3, 7, Kind.TOKEN)])

    assert regions_of(text, stages, 4) == [('K="abcd"', 0, 8, 'token', ('w', 'i')), ('abcd', 14, 18, 'token', ())]


def test_an_inner_value_shorter_than_the_repeat_length_takes_no_copy() -> None:
    text = 'K="abc" then abc'
    stages = wider_and_inner([Span(0, 7, Kind.SECRET)], [Span(3, 6, Kind.TOKEN)])

    assert regions_of(text, stages, 4) == [('K="abc"', 0, 7, 'token', ('w', 'i'))]
    assert regions_of(text, stages, 3) == [('K="abc"', 0, 7, 'token', ('w', 'i')), ('abc', 13, 16, 'token', ())]


def test_an_inner_value_that_shares_its_region_start_is_a_value() -> None:
    text = 'abcd-x then abcd'
    stages = wider_and_inner([Span(0, 6, Kind.SECRET)], [Span(0, 4, Kind.TOKEN)])

    assert regions_of(text, stages, 4) == [('abcd-x', 0, 6, 'token', ('w', 'i')), ('abcd', 12, 16, 'token', ())]


@pytest.mark.parametrize(
    ('text', 'wider', 'inner'),
    [
        ('K="[abcd]" then [abcd] abcd', (0, 10), (3, 9)),
        ('K="-abcd" then -abcd abcd', (0, 9), (3, 8)),
        ('K="abcd-" then abcd- abcd', (0, 9), (3, 8)),
    ],
    ids=['both edges', 'first edge', 'last edge'],
)
def test_an_inner_value_with_a_mark_at_its_edge_is_no_value(text: str, wider: tuple[int, int], inner: tuple[int, int]) -> None:
    stages = wider_and_inner([Span(*wider, Kind.SECRET)], [Span(*inner, Kind.TOKEN)])

    assert regions_of(text, stages, 4) == [(text[slice(*wider)], *wider, 'token', ('w', 'i'))]


@pytest.mark.parametrize('kind', [Kind.PASSWORD, Kind.SECRET])
def test_the_entry_of_a_region_wins_over_an_inner_value_of_the_same_text(kind: Kind) -> None:
    text = 'K="abcd" P=abcd then abcd'
    stages = wider_and_inner([Span(0, 8, Kind.SECRET), Span(11, 15, kind)], [Span(3, 7, Kind.TOKEN)])

    assert [region for region in regions_of(text, stages, 4) if not region[4]] == [('abcd', 21, 25, str(kind), ())]


def test_inner_values_take_their_copies_longest_first_each_with_its_own_kind() -> None:
    text = 'K="ab-cd" x ab-cd ab'
    stages = wider_and_inner([Span(0, 9, Kind.SECRET)], [Span(3, 8, Kind.TOKEN), Span(3, 5, Kind.PASSWORD)])

    assert [region for region in regions_of(text, stages, 2) if not region[4]] == [
        ('ab-cd', 12, 17, 'token', ()),
        ('ab', 18, 20, 'password', ()),
    ]


@pytest.mark.parametrize('reverse', [False, True], ids=['as returned', 'reversed'])
def test_the_kind_of_an_inner_value_never_depends_on_the_order_of_a_stages_spans(reverse: bool) -> None:
    text = 'abcx.z abcx'
    spans = [Span(0, 6, Kind.TOKEN), Span(0, 4, Kind.SECRET), Span(0, 4, Kind.PASSWORD)]
    stage = FakeStage('s', spans=spans[::-1] if reverse else spans)

    assert regions_of(text, [stage], 4) == [('abcx.z', 0, 6, 'token', ('s',)), ('abcx', 7, 11, 'password', ())]


def test_a_specific_kind_of_an_inner_value_beats_secret_from_an_earlier_step() -> None:
    text = 'abcx.z abcx'
    stages = [
        FakeStage('w', spans=[Span(0, 6, Kind.SECRET)]),
        FakeStage('e', spans=[Span(0, 4, Kind.SECRET)]),
        FakeStage('h', spans=[Span(0, 4, Kind.TOKEN)]),
    ]

    assert [region for region in regions_of(text, stages, 4) if not region[4]] == [('abcx', 7, 11, 'token', ())]


def test_the_kind_of_an_inner_value_is_chosen_over_every_place_it_is_found() -> None:
    text = 'abcx.z y abcx-q abcx'
    spans = [Span(0, 6, Kind.SECRET), Span(0, 4, Kind.SECRET), Span(9, 15, Kind.SECRET), Span(9, 13, Kind.TOKEN)]

    assert [region for region in regions_of(text, [FakeStage('s', spans=spans)], 4) if not region[4]] == [
        ('abcx', 16, 20, 'token', ())
    ]


def test_an_inner_value_takes_its_copies_in_the_order_of_its_leftmost_finding() -> None:
    text = 'a-b-a x q:b-a y r:a-b z s:b-a'
    stages = wider_and_inner(
        [Span(8, 13, Kind.SECRET), Span(16, 21, Kind.SECRET), Span(24, 29, Kind.SECRET)],
        [Span(10, 13, Kind.SECRET), Span(18, 21, Kind.TOKEN), Span(26, 29, Kind.PASSWORD)],
    )

    assert [region for region in regions_of(text, stages, 3) if not region[4]] == [('b-a', 2, 5, 'password', ())]


def test_the_occurrence_right_after_a_one_letter_option_is_a_copy_of_the_finding() -> None:
    text = 'x -pab-1 and ab-1'
    stage = FakeStage('s', spans=[Span(13, 17, Kind.PASSWORD)])

    regions = Pipeline([stage], placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4).combine(text).regions

    assert [(region.start, region.end, region.kind, region.stages) for region in regions] == [
        (4, 8, 'password', ()),
        (13, 17, 'password', ('s',)),
    ]


WORD = 'pass' + 'word'


def test_a_value_under_its_own_name_takes_no_copy() -> None:
    text = f'{WORD}={WORD}\nThe {WORD} is read.'
    assert regions_of(text, [FakeStage('s', spans=[Span(9, 17, Kind.PASSWORD)])], 4) == [(WORD, 9, 17, 'password', ('s',))]


def test_a_value_under_its_own_name_takes_its_copy_right_after_a_one_letter_option() -> None:
    text = f'{WORD}={WORD}\nmysql -u root -p{WORD}'
    stage = FakeStage('s', spans=[Span(9, 17, Kind.PASSWORD)])
    assert regions_of(text, [stage], 4) == [(WORD, 9, 17, 'password', ('s',)), (WORD, 34, 42, 'password', ())]


def test_a_value_under_another_name_takes_its_copies() -> None:
    """A control: the copy step reads such a value as on every tree."""
    text = f'pwd={WORD}\nThe {WORD} is read.'
    assert regions_of(text, [FakeStage('s', spans=[Span(4, 12, Kind.PASSWORD)])], 4) == [
        (WORD, 4, 12, 'password', ('s',)),
        (WORD, 17, 25, 'password', ()),
    ]


def header_stages(text: str, assignment: str) -> list[FakeStage]:
    """Build a stage that reports a header value whole and one that reports the value after its `=`.

    Returns:
        The two stages.
    """
    start = text.index(assignment)
    end = start + len(assignment)
    value = start + assignment.index('=') + 1
    return wider_and_inner([Span(start, end, Kind.SECRET)], [Span(value, end, Kind.PASSWORD)])


def test_an_inner_value_under_its_own_name_takes_no_copy() -> None:
    assignment = f'{WORD}={WORD}'
    text = f'Authorization: Bearer {assignment}\nThe {WORD} is read.'
    assert regions_of(text, header_stages(text, assignment), 4) == [(assignment, 22, 39, 'password', ('w', 'i'))]


def test_an_inner_value_under_its_own_name_takes_its_copy_right_after_a_one_letter_option() -> None:
    assignment = f'{WORD}={WORD}'
    text = f'Authorization: Bearer {assignment}\nrun -p{WORD} now'
    assert regions_of(text, header_stages(text, assignment), 4) == [
        (assignment, 22, 39, 'password', ('w', 'i')),
        (WORD, 46, 54, 'password', ()),
    ]


def test_an_inner_value_under_another_name_takes_its_copy() -> None:
    """A control: the copy step reads such an inner value as on every tree."""
    assignment = f'pwd={WORD}'
    text = f'Authorization: Bearer {assignment}\nThe {WORD} is read.'
    assert regions_of(text, header_stages(text, assignment), 4) == [
        (assignment, 22, 34, 'password', ('w', 'i')),
        (WORD, 39, 47, 'password', ()),
    ]


def test_a_value_under_its_own_name_only_inside_a_longer_finding_takes_its_copies() -> None:
    """A value is named only by a region or a single finding that gives it, never by text inside a longer finding."""
    assignment = f'{WORD}={WORD}'
    text = f'Authorization: Bearer {assignment}\npwd={WORD}\nThe {WORD} is read.'
    stages = [FakeStage('w', spans=[Span(22, 39, Kind.SECRET)]), FakeStage('s', spans=[Span(44, 52, Kind.PASSWORD)])]
    assert regions_of(text, stages, 4) == [
        (assignment, 22, 39, 'secret', ('w',)),
        (WORD, 44, 52, 'password', ('s',)),
        (WORD, 57, 65, 'password', ()),
    ]


def test_a_value_after_a_name_longer_than_the_window_takes_its_copies() -> None:
    """A control: a name that with its sign takes more than 80 characters is not read, as on every tree."""
    name = 'n' * (80 - len('_' + WORD)) + '_' + WORD
    text = f'{name}={name}\nthe {name} is read.'
    regions = regions_of(text, [FakeStage('s', spans=[Span(81, 161, Kind.PASSWORD)])], 4)
    assert [(start, end, stages) for _, start, end, _, stages in regions] == [(0, 80, ()), (81, 161, ('s',)), (166, 246, ())]


def test_values_of_one_length_take_their_copies_in_the_order_of_their_first_regions() -> None:
    text = 'a-b-a x b-a y a-b'
    stage = FakeStage('s', spans=[Span(8, 11, Kind.PASSWORD), Span(14, 17, Kind.TOKEN)])

    regions = Pipeline([stage], placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=3).combine(text).regions

    assert [(region.start, region.end, region.kind, region.stages) for region in regions] == [
        (2, 5, 'password', ()),
        (8, 11, 'password', ('s',)),
        (14, 17, 'token', ('s',)),
    ]


def test_values_that_start_alike_and_differ_in_length_each_take_their_copies() -> None:
    text = 'k ab-1 t ab-1-b x ab-1-b y ab-1'
    stage = FakeStage('s', spans=[Span(2, 6, Kind.PASSWORD), Span(9, 15, Kind.TOKEN)])

    regions = Pipeline([stage], placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4).combine(text).regions

    assert [(text[region.start : region.end], region.kind, region.stages) for region in regions] == [
        ('ab-1', 'password', ('s',)),
        ('ab-1-b', 'token', ('s',)),
        ('ab-1-b', 'token', ()),
        ('ab-1', 'password', ()),
    ]


def test_a_letter_or_digit_is_exactly_what_the_copy_search_skips_a_start_after() -> None:
    every = ''.join(chr(point) for point in range(sys.maxunicode + 1))
    skipped = {match.start() for match in re.finditer(r'[^\W_]', every)}

    assert skipped == {index for index, character in enumerate(every) if character.isalnum()}


def seconds_to_combine_a_log(values: list[str]) -> float:
    """Combine a log that holds, on a line for each value, the value as a finding and one free copy of it.

    Returns:
        The seconds the combination took.
    """
    text = ''.join(f'api_key={value} seen {value}\n' for value in values)
    stage = FakeStage('s', find=lambda text: (Span(m.start(), m.end(), Kind.TOKEN) for m in re.finditer(r'(?<==)\w+', text)))
    pipeline = Pipeline([stage], placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4)

    started = time.perf_counter()
    regions = pipeline.combine(text).regions
    elapsed = time.perf_counter() - started

    assert len(regions) == 2 * len(values)
    assert all(text[region.start : region.end] == values[index // 2] for index, region in enumerate(regions))
    return elapsed


def test_a_log_with_a_distinct_value_on_every_line_is_combined_about_as_fast_as_one_that_repeats_one_value() -> None:
    rng = random.Random(11)
    alphabet = string.ascii_letters + string.digits
    distinct = [''.join(rng.choice(alphabet) for _ in range(40)) for _ in range(20_000)]
    repeated = [distinct[0]] * len(distinct)

    one_value: list[float] = []
    own_values: list[float] = []
    for _ in range(3):
        one_value.append(seconds_to_combine_a_log(repeated))
        own_values.append(seconds_to_combine_a_log(distinct))

    # The two logs have one length and one number of regions, so the machine, its load and the
    # tracing of a coverage run slow both alike. The one-pass search takes up to about three times as
    # long on the distinct values as on the one value, while a search of the whole text for every
    # distinct value takes more than fifteen times as long at this size.
    assert min(own_values) < 8 * min(one_value)

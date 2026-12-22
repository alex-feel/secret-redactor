"""Tests of how the free copies of found values are found, against the plain statement of the rule."""

import random
import re
import string
import sys
import time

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


def stated_copies(text: str, found: list[Region], min_repeat_length: int) -> list[tuple[int, int, str]]:
    """Find the copies the way the rule states them, one value and one search at a time.

    Returns:
        The start, end and kind of each copy, sorted by start.
    """
    occupied = [(start, end) for start, end, _, _ in DEFAULT_PLACEHOLDER.finditer(text)]
    occupied += [(region.start, region.end) for region in found]
    values: dict[str, Region] = {}
    for region in sorted(found, key=lambda region: region.start):
        values.setdefault(text[region.start : region.end], region)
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
def test_the_copies_are_the_ones_the_rule_states(case: tuple[str, list[Span]], min_repeat_length: int) -> None:
    text, spans = case
    pipeline = Pipeline([FakeStage('s', spans=spans)], placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=min_repeat_length)

    regions = pipeline.combine(text).regions

    found = [region for region in regions if region.stages]
    copies = [(region.start, region.end, region.kind) for region in regions if not region.stages]
    assert copies == stated_copies(text, found, min_repeat_length)


def test_the_occurrence_right_after_a_one_letter_option_is_a_copy_of_the_finding() -> None:
    text = 'x -pab-1 and ab-1'
    stage = FakeStage('s', spans=[Span(13, 17, Kind.PASSWORD)])

    regions = Pipeline([stage], placeholder=DEFAULT_PLACEHOLDER, min_repeat_length=4).combine(text).regions

    assert [(region.start, region.end, region.kind, region.stages) for region in regions] == [
        (4, 8, 'password', ()),
        (13, 17, 'password', ('s',)),
    ]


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
    # tracing of a coverage run slow both alike. A search of the whole text for every distinct value
    # makes the log of distinct values many times slower than the log of one value.
    assert min(own_values) < 3 * min(one_value)

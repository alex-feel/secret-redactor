"""Tests of `removes_next_assignment`: when a replacement takes away the next assignment a list comma was set aside for."""

import time

import pytest

from secret_redactor.stages._assignments import removes_next_assignment

LINE = 'a=/srv/app, login=me'


@pytest.mark.parametrize(
    ('text', 'start', 'end', 'expected'),
    [
        pytest.param(LINE, 12, 15, True, id='start-of-the-name'),
        pytest.param(LINE, 14, 16, True, id='inside-the-name'),
        pytest.param(LINE, 17, 18, True, id='the-sign'),
        pytest.param('a=/srv/app, login := me', 18, 20, True, id='colon-equals'),
        pytest.param('a=/srv/app,  login=me', 12, 13, True, id='the-second-blank'),
        pytest.param('a=/srv/app,\tlogin=me', 12, 15, True, id='a-tab-after-the-comma'),
        pytest.param(LINE, 11, 15, False, id='from-the-first-blank'),
        pytest.param(LINE, 10, 15, False, id='from-the-comma'),
        pytest.param(LINE, 5, 15, False, id='from-inside-the-value'),
        pytest.param(LINE, 18, 20, False, id='the-next-value'),
        pytest.param('a=/srv/app , login=me', 13, 16, False, id='a-blank-before-the-comma'),
        pytest.param('a=/srv/app, login me', 12, 15, False, id='no-sign'),
        pytest.param('a=/srv/app, login==me', 12, 15, False, id='a-comparison'),
        pytest.param('a=/srv/app,login=me', 11, 14, False, id='no-blank-after-the-comma'),
        pytest.param('a=/srv/app,\nlogin=me', 12, 15, False, id='a-line-break-after-the-comma'),
    ],
)
def test_a_stretch_that_starts_inside_the_next_assignment_after_a_list_comma_takes_it_away(
    text: str, start: int, end: int, expected: bool
) -> None:
    assert removes_next_assignment(text, [(start, end)]) is expected


def test_a_later_stretch_that_starts_in_the_name_takes_it_away() -> None:
    assert removes_next_assignment(LINE, [(2, 5), (12, 15)]) is True


def test_no_stretch_takes_nothing_away() -> None:
    assert removes_next_assignment(LINE, []) is False


SLOWDOWN = 5
"""How many times longer testing a thousand stretches of a megabyte of lists may take than testing one stretch.

The list commas of the text are found once and each stretch is looked up by bisection, so the work
grows with the text and barely with the number of stretches; finding the list commas again for every
stretch passes the bound.
"""

MEGABYTE = 1 << 20
UNIT = 'login=me, password=pw, region=eu1\n'


def seconds_to_test(text: str, stretches: list[tuple[int, int]]) -> float:
    """Return the fewest seconds of three tests of the stretches."""
    timings = []
    for _ in range(3):
        started = time.perf_counter()
        removes_next_assignment(text, stretches)
        timings.append(time.perf_counter() - started)
    return min(timings)


def test_a_thousand_stretches_of_a_megabyte_of_lists_are_tested_about_as_fast_as_one_stretch() -> None:
    count = MEGABYTE // len(UNIT)
    text = UNIT * count
    at = UNIT.index('pw')
    stretches = [(index * len(UNIT) + at, index * len(UNIT) + at + 2) for index in range(0, count, 30)]

    assert len(stretches) > 1000
    assert removes_next_assignment(text, stretches) is False
    assert seconds_to_test(text, stretches) < SLOWDOWN * seconds_to_test(text, stretches[:1])

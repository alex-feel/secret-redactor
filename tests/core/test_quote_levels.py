"""Tests of the level of a quote that a run of backslashes escapes."""

import pytest

from secret_redactor._quote_levels import quote_level

LEVELS = [
    (0, (0, 0)),
    (1, (1, 1)),
    (2, (0, 0)),
    (3, (2, 3)),
    (4, (0, 0)),
    (5, (1, 1)),
    (6, (0, 0)),
    (7, (3, 7)),
    (8, (0, 0)),
    (9, (1, 1)),
    (10, (0, 0)),
    (11, (2, 3)),
    (12, (0, 0)),
    (13, (1, 1)),
    (14, (0, 0)),
    (15, (4, 15)),
    (31, (5, 31)),
]


@pytest.mark.parametrize(('run', 'expected'), LEVELS, ids=[f'run of {run}' for run, _ in LEVELS])
def test_a_run_of_backslashes_gives_the_level_of_the_quote_after_it_and_the_length_of_its_escape(
    run: int, expected: tuple[int, int]
) -> None:
    assert quote_level(run) == expected

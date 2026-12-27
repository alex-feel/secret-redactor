"""Tests of the index of the round, square and curly brackets open before an offset of a text."""

import random

import pytest

from secret_redactor.stages._open_brackets import OpenBrackets

PAIRS = (('(', ')'), ('[', ']'), ('{', '}'))

SEED = 20261227
"""The fixed seed of the generated lines."""


def generated_lines() -> list[str]:
    """Return made-up texts of brackets, commas, `=`, letters and line breaks."""
    chosen = random.Random(SEED)
    alphabet = '()[]{},=ab \n'
    return [''.join(chosen.choice(alphabet) for _ in range(chosen.randrange(1, 60))) for _ in range(300)]


def counted(text: str, offset: int, opener: str, closer: str) -> int:
    line_start = text.rfind('\n', 0, offset) + 1
    return text.count(opener, line_start, offset) - text.count(closer, line_start, offset)


def test_each_kind_is_counted_for_itself() -> None:
    text = 'a([{b'

    assert OpenBrackets(text).counts(len(text)) == (1, 1, 1)
    assert OpenBrackets(text).counts(2) == (1, 0, 0)


def test_a_line_break_resets_the_counts() -> None:
    text = 'f(a,\nb'

    brackets = OpenBrackets(text)

    assert brackets.count(4, '(') == 1
    assert brackets.count(len(text), '(') == 0
    assert not brackets.any_open(len(text))


def test_an_unmatched_closer_gives_a_negative_count() -> None:
    brackets = OpenBrackets('a) b')

    assert brackets.count(4, '(') == -1
    assert not brackets.any_open(4)


def test_the_counts_take_only_the_characters_before_the_offset() -> None:
    brackets = OpenBrackets('(x')

    assert brackets.counts(0) == (0, 0, 0)
    assert brackets.counts(1) == (1, 0, 0)


@pytest.mark.parametrize('text', generated_lines())
def test_the_counts_agree_with_counting_from_the_start_of_the_line(text: str) -> None:
    brackets = OpenBrackets(text)

    for offset in range(len(text) + 1):
        expected = tuple(counted(text, offset, opener, closer) for opener, closer in PAIRS)
        assert brackets.counts(offset) == expected
        assert brackets.any_open(offset) == (max(expected) > 0)


@pytest.mark.parametrize('text', generated_lines())
def test_the_balance_agrees_with_counting_over_the_stretch(text: str) -> None:
    brackets = OpenBrackets(text)

    for start in range(len(text) + 1):
        for end in range(start, len(text) + 1):
            for opener, closer in PAIRS:
                expected = text.count(opener, start, end) - text.count(closer, start, end)
                assert brackets.balance(start, end, opener) == expected

"""Tests of the ellipsis character as a sentence mark and as the period of a sentence tail."""

import pytest

from secret_redactor.stages import _marks

V = ''.join(['Kq7v', 'R2mZ', '9xW4', 'tLp8'])
"""Made-up random letters and digits."""


def offsets(text: str) -> tuple[int, int]:
    """Return the value and the marks after it up to ` next`, a closing `"` or the end of the text."""
    start = text.index(V)
    for stop in (' next', '"'):
        if stop in text:
            return start, text.index(stop)
    return start, len(text)


@pytest.mark.parametrize(
    ('text', 'mark', 'marks', 'tail'),
    [
        (f'see {V}…', -1, -1, -1),
        (f'see {V}… next', -1, -1, -1),
        (f'see ({V})…', -1, -2, -2),
        (f'see {V}…)', -1, -2, -2),
        (f'see {V}…,', -1, -1, -1),
        (f'see {V}…"', 0, 0, -1),
    ],
)
def test_the_ellipsis_character_is_set_aside_as_one_sentence_mark(text: str, mark: int, marks: int, tail: int) -> None:
    start, end = offsets(text)

    assert _marks.strip_trailing_mark(text, start, end) - end == mark
    assert _marks.strip_trailing_marks(text, start, end) - end == marks
    assert _marks.sentence_tail_start(text, start, end) - end == tail


@pytest.mark.parametrize(('text', 'tail'), [(f'see {V}… next', -1), (f'see {V}…', 0), (f'see {V}…»', 0)])
def test_the_ellipsis_character_is_the_period_of_a_sentence_tail_before_more_words(text: str, tail: int) -> None:
    start, end = offsets(text)

    assert _marks.span_tail_start(text, start, end) - end == tail


def test_a_bracketed_core_before_the_ellipsis_character_is_read() -> None:
    assert _marks.bracketed_core('(abc)…', 0, 6) == (1, 4)


def test_the_ellipsis_character_is_a_sentence_mark() -> None:
    assert '…' in _marks.SENTENCE_MARKS

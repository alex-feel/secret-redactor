"""Tests of how the built-in deterministic stages read the punctuation a sentence puts after a value."""

import pytest

from secret_redactor.stages._marks import sentence_tail_start
from secret_redactor.stages._marks import strip_trailing_mark
from secret_redactor.stages._marks import strip_trailing_marks

# The trailing-mark strip


@pytest.mark.parametrize('mark', ['.', ',', ';', ':', '!', '?'])
def test_one_sentence_mark_before_whitespace_is_stripped(mark: str) -> None:
    text = f'Xy7#mQ2{mark}{mark} next'

    assert strip_trailing_mark(text, 0, 9) == 8


@pytest.mark.parametrize('closer', [')', ']', '}', '>'])
def test_an_unbalanced_closer_at_the_end_of_text_is_stripped(closer: str) -> None:
    text = f'(see Xy7#mQ2{closer}'

    assert strip_trailing_mark(text, 5, len(text)) == len(text) - 1


@pytest.mark.parametrize(('opener', 'closer'), [('(', ')'), ('[', ']'), ('{', '}'), ('<', '>')])
def test_a_balanced_closer_is_kept(opener: str, closer: str) -> None:
    text = f'Xy7{opener}mQ2{closer}'

    assert strip_trailing_mark(text, 0, len(text)) == len(text)


def test_no_mark_is_stripped_before_other_characters() -> None:
    text = 'Xy7#mQ2.`'

    assert strip_trailing_mark(text, 0, 8) == 8


def test_other_trailing_characters_are_kept() -> None:
    text = 'Xy7#mQ2# Xy7#mQ2='

    assert strip_trailing_mark(text, 0, 8) == 8
    assert strip_trailing_mark(text, 9, len(text)) == len(text)


def test_strip_of_an_empty_range_changes_nothing() -> None:
    assert strip_trailing_mark('a', 1, 1) == 1


# The two-character tail: an unbalanced closer and a sentence mark, in either order


@pytest.mark.parametrize('tail', [').', '),', '].', '}!', '>?', '.)', ',]'])
def test_a_closer_and_a_mark_after_a_value_are_both_recognized(tail: str) -> None:
    text = f'Xy7#mQ2{tail} next'

    assert strip_trailing_marks(text, 0, 9) == 7
    assert strip_trailing_marks(f'Xy7#mQ2{tail}', 0, 9) == 7


@pytest.mark.parametrize('tail', ['.,', '))', ',;', ']]'])
def test_two_marks_or_two_closers_lose_one_character_only(tail: str) -> None:
    text = f'Xy7#mQ2{tail} next'

    assert strip_trailing_marks(text, 0, 9) == 8


@pytest.mark.parametrize('tail', ['.', ')', ']', ','])
def test_one_mark_or_one_closer_alone_is_stripped(tail: str) -> None:
    text = f'Xy7#mQ2{tail} next'

    assert strip_trailing_marks(text, 0, 8) == 7


@pytest.mark.parametrize(('opener', 'closer'), [('(', ')'), ('[', ']'), ('{', '}'), ('<', '>')])
def test_a_balanced_closer_before_a_mark_is_kept(opener: str, closer: str) -> None:
    text = f'f{opener}x{closer}. next'

    assert strip_trailing_marks(text, 0, 5) == 4


def test_a_mark_before_a_balanced_closer_strips_nothing() -> None:
    text = 'f(x.) next'

    assert strip_trailing_marks(text, 0, 5) == 5


@pytest.mark.parametrize('after', ['x', '`', '='])
def test_no_tail_is_stripped_before_other_characters(after: str) -> None:
    text = f'Xy7#mQ2).{after}'

    assert strip_trailing_marks(text, 0, 9) == 9


@pytest.mark.parametrize('after', ['x', '`', '"', ' ', ''])
@pytest.mark.parametrize(('tail', 'kept'), [(').', 7), ('.)', 7), ('.', 7), (')', 7), ('.,', 8), ('))', 8), ('f(x).', 11)])
def test_the_sentence_tail_start_reads_the_tail_whatever_follows_it(after: str, tail: str, kept: int) -> None:
    text = f'Xy7#mQ2{tail}{after}'

    assert sentence_tail_start(text, 0, 7 + len(tail)) == kept
    assert strip_trailing_marks(text, 0, 7 + len(tail)) == (kept if after in {' ', ''} else 7 + len(tail))


@pytest.mark.parametrize('quote', ['"', "'", '`'])
@pytest.mark.parametrize('tail', ['.', ')', ').', '.)'])
def test_a_tail_before_a_closing_quote_or_backtick_is_part_of_the_value(quote: str, tail: str) -> None:
    text = f'see {quote}Xy7#mQ2{tail}{quote} next'
    start = len('see ') + 1
    end = start + 7 + len(tail)

    assert strip_trailing_mark(text, start, end) == end
    assert strip_trailing_marks(text, start, end) == end


def test_an_empty_candidate_and_one_made_only_of_the_tail() -> None:
    assert strip_trailing_marks('a', 1, 1) == 1
    assert strip_trailing_marks('see ). next', 4, 6) == 4
    assert strip_trailing_marks('see . next', 4, 5) == 4
    assert strip_trailing_marks('see a.) next', 6, 7) == 6

"""Tests of the candidates of the whole-value rules: tokens split at Markdown links and assignments."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from secret_redactor.stages._candidates import Candidate
from secret_redactor.stages._candidates import TokenCandidates
from secret_redactor.stages._candidates import link_targets
from secret_redactor.stages._candidates import scored_form
from secret_redactor.stages._candidates import token_candidates
from secret_redactor.stages._text import TextView
from secret_redactor.stages._text import find_url

PLACEHOLDER = '[redacted token 1]'


def pieces(text: str) -> list[tuple[str, str | None]]:
    result: list[tuple[str, str | None]] = []
    for token in token_candidates(TextView(text)):
        for candidate in token.pieces:
            value = None if candidate.value is None else text[candidate.value[0] : candidate.value[1]]
            result.append((text[candidate.piece[0] : candidate.piece[1]], value))
    return result


def wholes(text: str) -> list[str]:
    return [text[slice(*token.whole.piece)] for token in token_candidates(TextView(text)) if token.whole is not None]


def links(text: str) -> list[tuple[int, int]]:
    return sorted(link_targets(TextView(text)).items())


def test_candidates_are_the_scanned_tokens() -> None:
    assert pieces('one two `three`') == [('one', None), ('two', None), ('three', None)]


def test_a_piece_with_an_identifier_like_name_carries_its_value() -> None:
    assert pieces('API_TOKEN=Xy7#mQ2 name:=v x:y NAME= 9x=y') == [
        ('API_TOKEN=Xy7#mQ2', 'Xy7#mQ2'),
        ('name:=v', 'v'),
        ('x:y', 'y'),
        ('NAME=', None),
        ('9x=y', None),
    ]


def test_pieces_holding_a_url_are_no_candidates() -> None:
    assert pieces('LINK=https://example.com/x jdbc:mysql://example.org [label](https://example.com/x)') == [('label', None)]


def test_a_link_target_is_no_candidate() -> None:
    assert pieces('[label](docs/notes.md#part-2) (Xy7#mQ2)') == [('label', None), ('Xy7#mQ2)', None)]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('[a b](c)', ['a', 'b']),
        ('![a b](c)', ['![a', 'b']),
        ('(see [a b](c))', ['see', 'a', 'b', ')']),
        ('[a b](c "Title")', ['a', 'b', 'Title', ')']),
        ('[a](b) [c](d)', ['a', 'c']),
        ('x [a](b)y', ['x', 'a', 'y']),
        ('[[a]](b)', ['[a]']),
    ],
)
def test_a_label_may_open_in_an_earlier_token(text: str, expected: list[str]) -> None:
    assert [piece for piece, _ in pieces(text)] == expected
    assert wholes(text) == []


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('a](b)', ['a', 'b']),
        ('a](b', ['a', 'b']),
        ('[a](b', ['a', 'b']),
        ('[a\nb](c)', ['a', 'b', 'c']),
        ('a] [b](c', ['a]', 'b', 'c']),
    ],
)
def test_link_syntax_with_no_link_around_it_splits_and_keeps_the_whole_token(text: str, expected: list[str]) -> None:
    assert [piece for piece, _ in pieces(text)] == expected
    assert wholes(text) == [token[1:] if token[0] in '[(' else token for token in text.split() if '](' in token]


def test_the_whole_token_leaves_out_its_leading_bracket() -> None:
    assert wholes('[ab](cd') == ['ab](cd']
    assert wholes('(ab](cd') == ['ab](cd']


def test_a_placeholder_counts_as_the_opener_of_a_label() -> None:
    text = f'{PLACEHOLDER} more words](notes.md#part-2)'

    assert links(text) == [(text.index(']('), len(text) - 1)]
    assert [piece for piece, _ in pieces(text)] == ['more', 'words']


def test_link_targets_map_each_link_to_the_end_of_its_target() -> None:
    text = 'see [a (b)](c(d)e) and x](y)'

    assert links(text) == [(text.index(']('), text.index('e)') + 1)]


def test_a_placeholder_closes_a_target_open_before_it() -> None:
    text = f'[a](b?token={PLACEHOLDER} more'

    assert links(text) == [(2, text.index(PLACEHOLDER))]


def test_a_placeholder_opens_any_number_of_labels() -> None:
    text = f'{PLACEHOLDER} x](a) ([]y z](b)'

    assert links(text) == [(text.index('](a'), text.index('a)') + 1), (text.index('](b'), len(text) - 1)]


def test_candidates_are_value_objects() -> None:
    assert next(token_candidates(TextView('a=b'))) == TokenCandidates((0, 3), (Candidate((0, 3), (2, 3)),), None)


@pytest.mark.parametrize(
    ('token', 'start', 'expected'),
    [
        ('(abcdef', 1, '(abcdef'),
        ('(abcdef)', 1, 'abcdef'),
        ('[abcdef],', 1, 'abcdef]'),
        ('[abcd](x)', 1, 'abcd'),
        ('[abc](x)', 1, '[abc'),
        ('(abc)', 1, '(abc)'),
        ('abcdef.', 0, 'abcdef'),
    ],
)
def test_the_scored_form_takes_back_a_leading_bracket_that_is_no_punctuation(token: str, start: int, expected: str) -> None:
    end = token.find('](') if '](' in token else len(token)
    form = scored_form(token, (0, len(token)), start, end, min_length=4)

    assert token[slice(*form)] == expected


MEGABYTE = 1 << 20


@pytest.mark.parametrize('unit', ['[', '](', '[a](', '(', ')', '[](', PLACEHOLDER + '](', '[x](y)'])
def test_the_candidate_scan_finishes_on_a_megabyte_of_repetition(unit: str) -> None:
    text = unit * (MEGABYTE // len(unit))

    tokens = list(token_candidates(TextView(text)))

    assert sum(len(token.pieces) for token in tokens) <= len(text)


UNITS = ['a', 'b', '1', '[', ']', '(', ')', '](', ' ', '\n', '=', ':', 'x://', PLACEHOLDER]
hostile_texts = st.lists(st.sampled_from(UNITS), max_size=30).map(''.join)


@given(hostile_texts)
def test_candidates_never_touch_a_url_or_leave_their_token(text: str) -> None:
    for token in token_candidates(TextView(text)):
        start, end = token.token
        for candidate in (*token.pieces, *([token.whole] if token.whole else [])):
            assert start <= candidate.piece[0] < candidate.piece[1] <= end
            assert find_url(text, *candidate.piece) is None
            if candidate.value is not None:
                assert candidate.piece[0] < candidate.value[0] < candidate.value[1] == candidate.piece[1]

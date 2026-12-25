"""Tests of the `TokenShapes` stage on filler: a declared prefix followed by a run of one character stands in for a token."""

import random

import pytest

from benchmark import synth
from secret_redactor._types import Kind
from secret_redactor.stages import TokenShape
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import builtin_token_shapes
from secret_redactor.stages._inert import DEFAULT_INERT_VALUES

is_inert = DEFAULT_INERT_VALUES.is_inert

SHAPES = {shape.id: shape for shape in builtin_token_shapes()}
BUILT_IN = TokenShapes()
UNDERSCORE_PREFIXED = ('github-pat', 'github-oauth', 'github-refresh-token')
"""Built-in shapes whose one prefix ends in `_` and whose body admits a run of `0` or of `x`."""


def found(stage: TokenShapes, text: str) -> tuple[list[str], list[str]]:
    """Return what `detect` and what `matches` find in a text.

    Returns:
        The texts of the spans `detect` reports, and those of the spans `matches` returns.
    """
    return (
        [text[span.start : span.end] for span in stage.detect(text)],
        [text[span.start : span.end] for span in stage.matches(text)],
    )


def body_length(shape_id: str) -> int:
    shape = SHAPES[shape_id]
    return len(synth.make_token(shape, random.Random(shape_id))) - len(shape.prefixes[0])


@pytest.mark.parametrize('shape_id', UNDERSCORE_PREFIXED)
@pytest.mark.parametrize('character', ['0', 'x'])
def test_a_prefix_followed_by_a_run_of_one_character_is_no_token(shape_id: str, character: str) -> None:
    text = f'see {SHAPES[shape_id].prefixes[0]}{character * body_length(shape_id)} now'

    assert found(BUILT_IN, text) == ([], [])


@pytest.mark.parametrize('shape_id', UNDERSCORE_PREFIXED)
def test_a_prefix_followed_by_a_random_body_is_still_a_token(shape_id: str) -> None:
    token = synth.make_token(SHAPES[shape_id], random.Random(f'{shape_id}-filler'))

    assert found(BUILT_IN, f'see {token} now') == ([token], [token])


def test_a_prefix_without_a_separator_followed_by_a_run_is_no_token() -> None:
    value = 'AK' + 'IA' + 'Q' * 16
    text = f'key {value} here'

    assert not is_inert(value)
    assert found(BUILT_IN, text) == ([], [])


def test_a_prefix_that_holds_digits_followed_by_a_run_is_no_token() -> None:
    value = 'GR' + '1348941' + '0' * 20
    text = f'token {value} here'

    assert not is_inert(value)
    assert found(BUILT_IN, text) == ([], [])


def test_a_shape_that_ignores_case_compares_its_prefix_without_regard_to_case() -> None:
    stage = TokenShapes([TokenShape('made-up', r'(?i)zq9[a-z0-9]{16}', Kind.TOKEN, prefixes=('zq9',))])

    assert found(stage, 'ZQ9' + '0' * 16) == ([], [])


def test_a_shape_that_minds_case_compares_its_prefix_letter_for_letter() -> None:
    stage = TokenShapes([TokenShape('made-up', r'[zZ][qQ]9[a-z0-9]{16}', Kind.TOKEN, prefixes=('zq9',))])
    upper = 'ZQ9' + '0' * 16

    assert found(stage, upper) == ([upper], [upper])
    assert found(stage, 'zq9' + '0' * 16) == ([], [])


def test_the_longest_declared_prefix_decides() -> None:
    stage = TokenShapes([TokenShape('made-up', r'ab[A-Za-z0-9]{8,40}', Kind.TOKEN, prefixes=('ab', 'abQ7'))])

    assert found(stage, 'abQ7' + '0' * 16) == ([], [])


def test_a_body_inert_only_after_a_shorter_prefix_keeps_the_match_a_token() -> None:
    stage = TokenShapes([TokenShape('made-up', r'k9[a-z0-9_]{8,40}', Kind.TOKEN, prefixes=('k9', 'k9test_0'))])
    text = 'k9test_0' + '0' * 15

    assert found(stage, text) == ([text], [text])


def test_a_match_that_is_its_longest_prefix_alone_is_a_token() -> None:
    stage = TokenShapes([TokenShape('made-up', r'ab[x]{0,8}', Kind.TOKEN, prefixes=('ab', 'abxx'))])

    assert found(stage, 'abxx') == (['abxx'], ['abxx'])

"""Tests of how the entropy stage reads a short route with a query, and the lower floor of a query value under a code name."""

import pytest

from secret_redactor import ConfigurationError
from secret_redactor import Kind
from secret_redactor.stages import Entropy
from secret_redactor.stages import NamingWords
from secret_redactor.stages._value_shapes import shannon_entropy
from tests.stages.route_values import DIGITS_40
from tests.stages.route_values import HEX_40
from tests.stages.route_values import PART_A
from tests.stages.route_values import PART_B
from tests.stages.route_values import RANDOM_24
from tests.stages.route_values import RANDOM_40
from tests.stages.route_values import UUID_VALUE

AT_EDGE = ''.join(character * 2 for character in 'abcd') + 'efgh1234'
"""A value of 16 characters at exactly 3.5 bits per character."""
BELOW = ''.join(character * 2 for character in 'abcd1') + 'efgh23'
"""A value of 16 characters at 3.375 bits per character."""
PRODUCT = 'GADGET' + '7' + 'BLUE' + 'XL' + '042'
"""A made-up product code of 16 letters and digits."""
LETTERS = 'QwErTyUiOpAsDfGhJkLz'
"""Twenty letters without a digit."""
NO_LETTER = '0123456789' + '+%~=' + '42'
"""Sixteen digits and marks without a letter."""
IDENTIFIER = 'reset_link_word2'
"""An identifier-like value of 16 characters."""
SEGMENT_30 = PART_A + PART_B[:10]
"""A random segment of 30 characters."""
MORE_WORDS = NamingWords(kinds={'password': ['kennwort']}, identifiers={'password': ['kennwort']})
"""One more naming word for passwords."""


def found(text: str, stage: Entropy | None = None) -> list[str]:
    spans = (stage or Entropy()).detect(text)
    assert all(span.kind == Kind.SECRET for span in spans)
    return [text[span.start : span.end] for span in spans]


def line(route: str) -> str:
    return f'Open `{route}` once.'


def letter_and_digit(value: str) -> bool:
    return any(character.isalpha() for character in value) and any(character.isdigit() for character in value)


def test_the_values_have_the_properties_the_tests_rely_on() -> None:
    assert (len(AT_EDGE), shannon_entropy(AT_EDGE), letter_and_digit(AT_EDGE)) == (16, 3.5, True)
    assert (len(BELOW), shannon_entropy(BELOW), letter_and_digit(BELOW)) == (16, 3.375, True)
    assert (len(PRODUCT), shannon_entropy(PRODUCT), letter_and_digit(PRODUCT)) == (16, 3.625, True)
    assert len(PART_A) == 20 and letter_and_digit(PART_A) and 3.5 < shannon_entropy(PART_A) < 4.5
    assert letter_and_digit(PART_A[:15]) and shannon_entropy(PART_A[:15]) >= 3.5
    assert letter_and_digit(HEX_40) and shannon_entropy(HEX_40) >= 3.5
    assert letter_and_digit(UUID_VALUE) and shannon_entropy(UUID_VALUE) >= 3.5
    assert letter_and_digit(IDENTIFIER) and len(IDENTIFIER) == 16 and shannon_entropy(IDENTIFIER) >= 3.5
    assert len(LETTERS) == 20 and LETTERS.isalpha() and shannon_entropy(LETTERS) >= 3.5
    assert len(NO_LETTER) == 16 and not any(character.isalpha() for character in NO_LETTER)
    assert shannon_entropy(NO_LETTER) >= 3.5
    assert len(RANDOM_24) == 24 and letter_and_digit(RANDOM_24) and shannon_entropy(RANDOM_24) >= 3.5
    assert DIGITS_40[:20].isdigit()
    assert len(SEGMENT_30) == 30
    assert found(RANDOM_40) == [RANDOM_40]
    assert found(RANDOM_24) == []


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (line(f'/api/callback?code={PART_A}'), [PART_A]),
        (line(f'/v2/callback?code={PART_A}'), [PART_A]),
        (line(f'/api/callback?Code={PART_A}'), [PART_A]),
        (line(f'/api/callback?CODE={PART_A}'), [PART_A]),
        (line(f'/api/download?sig={PART_A}'), [PART_A]),
        (line(f'/api/callback?state=abc&code={PART_A}'), [PART_A]),
        (line(f'/api/callback?page=2&state=abc&code={PART_A}'), [PART_A]),
        (line(f'/api/callback?a?code={PART_A}'), [PART_A]),
        (line(f'/api/callback?code={AT_EDGE}'), [AT_EDGE]),
        (line(f'/api/session?client_secret={PART_A}'), [PART_A]),
        (line(f'/api/callback?code={PART_A[:8]}={PART_A[8:]}'), [f'{PART_A[:8]}={PART_A[8:]}']),
        (line(f'/api/products?code={PRODUCT}'), [PRODUCT]),
        (line(f'/api/callback?code={PART_A}&sig={RANDOM_24}'), [PART_A, RANDOM_24]),
        (line(f'/reset/{RANDOM_40}?next=home'), [RANDOM_40]),
        (f'See /api/callback?code={PART_A}. Next', [PART_A]),
        (f'Open /api/search?q=(a&code={PART_A}) once.', [PART_A]),
    ],
    ids=[
        'code',
        'led by a version',
        'capitalized name',
        'uppercase name',
        'sig',
        'after another item',
        'the last item decides',
        'question mark inside the item',
        'at the entropy edge',
        'secret name',
        'second equals sign',
        'product code',
        'two values',
        'second segment',
        'sentence period',
        'closer of an earlier opener',
    ],
)
def test_a_short_route_with_a_query_is_read_piece_by_piece(text: str, expected: list[str]) -> None:
    assert found(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [(line(f'/api/v1/callback?code={PART_A}'), [PART_A]), (line(f'/api/v1/products?code={PRODUCT}'), [PRODUCT])],
    ids=['code', 'product code'],
)
def test_the_code_value_floor_holds_in_a_longer_route(text: str, expected: list[str]) -> None:
    assert found(text) == expected


@pytest.mark.parametrize(
    'route',
    [
        '/api/items?filter=active&page=2&sort=name12',
        f'/api/callback?state={PART_A}',
        f'/api/callback?xcode={PART_A}',
        f'/api/callback?codes={PART_A}',
        f'/api/callback?signature={PART_A}',
        f'/api/callback?ref={RANDOM_24}&page=2',
        f'/api/callback?x=1?code={PART_A}',
        f'/api/callback?={PART_A}',
        f'/api/callback?code={PART_A[:15]}',
        f'/api/callback?code={HEX_40}',
        f'/api/callback?code={UUID_VALUE}',
        f'/api/callback?code={DIGITS_40[:20]}',
        f'/api/callback?code={NO_LETTER}',
        f'/api/callback?code={IDENTIFIER}',
        f'/reset/{RANDOM_24}?next=home',
        f'/users/{UUID_VALUE}?expand=all',
        f'/api/{SEGMENT_30}?',
    ],
    ids=[
        'harmless query',
        'state',
        'name with a prefix',
        'name with a suffix',
        'longer name',
        'short value under another name',
        'question mark inside a value',
        'empty name',
        'fifteen characters',
        'hexadecimal digits',
        'uuid',
        'digits',
        'no letter',
        'identifier-like',
        'short second segment',
        'uuid second segment',
        'question mark without a query',
    ],
)
def test_a_piece_that_does_not_pass_is_left(route: str) -> None:
    assert found(line(route)) == []


@pytest.mark.parametrize(
    'route',
    [f'/api/callback?code={BELOW}', f'/api/callback?code={LETTERS}', f'/api/v1/callback/code={PART_A}'],
    ids=['below the entropy floor', 'no digit', 'equals sign in a segment'],
)
def test_a_value_below_the_floor_is_left(route: str) -> None:
    assert found(line(route)) == []


@pytest.mark.parametrize(
    'route',
    [
        f'/callback?code={PART_A}',
        f'/Api/callback?code={PART_A}',
        f'/api//callback?code={PART_A}',
        f'/api/callback/?code={PART_A}',
        f'/2/callback?code={PART_A}',
        f'/v1beta1/callback?code={PART_A}',
    ],
    ids=['first segment alone', 'capital', 'empty segment', 'trailing slash', 'digits', 'version with letters'],
)
def test_a_candidate_that_is_no_route_is_scored_whole(route: str) -> None:
    assert found(line(route)) == [route]


def test_a_question_mark_that_ends_a_sentence_opens_no_query() -> None:
    assert found(f'Open /api/{SEGMENT_30}? Then stop.') == [f'/api/{SEGMENT_30}']


def test_the_code_value_floor_is_set_by_two_settings() -> None:
    text = line(f'/api/callback?code={PART_A}')

    assert found(text, Entropy(code_value_min_length=24)) == []
    assert found(line(f'/api/callback?code={RANDOM_24}'), Entropy(code_value_min_length=24)) == [RANDOM_24]
    assert found(text, Entropy(code_value_min_bits_per_char=4.5)) == []
    assert Entropy().code_value_min_length == 16
    assert Entropy().code_value_min_bits_per_char == 3.5


def test_a_code_value_length_below_one_is_refused() -> None:
    with pytest.raises(ConfigurationError, match='code_value_min_length'):
        Entropy(code_value_min_length=0)


def test_a_negative_code_value_entropy_is_refused() -> None:
    with pytest.raises(ConfigurationError, match='code_value_min_bits_per_char'):
        Entropy(code_value_min_bits_per_char=-1.0)


def test_a_value_the_floor_leaves_is_still_judged_as_any_other_piece() -> None:
    assert found(line(f'/api/callback?code={RANDOM_40}'), Entropy(code_value_min_length=64)) == [RANDOM_40]


def test_the_stage_naming_words_decide_the_secret_names() -> None:
    text = line(f'/api/callback?kennwort={PART_A}')

    assert found(text) == []
    assert found(text, Entropy(naming_words=NamingWords.builtin().merged(MORE_WORDS))) == [PART_A]


DASHED_HEX = '-'.join(['3f9a1c7e', 'b2d48e06', '9c5f1a3d'])
"""Three made-up groups of eight hexadecimal digits joined by `-`, shorter than `min_length`."""


def test_dashed_hexadecimal_groups_under_a_code_name_pass_by_the_lower_floor() -> None:
    assert len(DASHED_HEX) < 32 and letter_and_digit(DASHED_HEX) and shannon_entropy(DASHED_HEX) >= 3.5
    assert set(DASHED_HEX) <= set('0123456789abcdef-')

    assert found(line(f'/api/callback?code={DASHED_HEX}')) == [DASHED_HEX]
    assert found(line(f'/api/callback?state={DASHED_HEX}')) == []

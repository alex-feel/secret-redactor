"""Tests of the Terraform Cloud API token shape of the built-in table.

A Terraform Cloud API token is 14 ASCII letters and digits, `.atlasv1.` in lowercase, then 60 to 70 ASCII letters,
digits, `-`, `_` and `=` named `body`. The shape has no prefix and no guard. Every token here is built at run time
from a seeded generator, and the middle is joined from two parts.
"""

import random
import string

import pytest

from secret_redactor import Kind
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import builtin_token_shapes
from secret_redactor.stages._token_shapes_data import STRUCTURAL_SHAPES
from secret_redactor.stages._token_shapes_data import shape_kind

RNG = random.Random(20261225)
MIDDLE = '.' + 'atlas' + 'v1' + '.'
"""The literal between the head and the tail."""
ALNUM = string.ascii_letters + string.digits
MARKS = '-_='
"""The tail characters besides letters and digits."""


def run(alphabet: str, length: int, required: tuple[str, ...]) -> str:
    """Draw a random run that holds a character of every required set.

    Returns:
        A run of the given length over the alphabet.
    """
    while True:
        value = ''.join(RNG.choice(alphabet) for _ in range(length))
        if all(any(c in chars for c in value) for chars in required):
            return value


def head(length: int = 14) -> str:
    return run(ALNUM, length, (string.ascii_uppercase, string.ascii_lowercase, string.digits))


def tail(length: int = 64) -> str:
    return run(ALNUM + MARKS, length, (string.ascii_uppercase, string.ascii_lowercase, string.digits, *MARKS))


def tok(head_length: int = 14, tail_length: int = 64) -> str:
    return head(head_length) + MIDDLE + tail(tail_length)


def letters_and_digits(length: int) -> str:
    return ''.join(RNG.choice(ALNUM) for _ in range(length))


def spans(text: str) -> list[tuple[str, str]]:
    return [(text[span.start : span.end], span.kind) for span in TokenShapes().detect(text)]


@pytest.mark.parametrize('line', ['use {t} now', '{t}', 'Rotate {t}.', 'Set it to `{t}` today.'])
def test_a_token_is_found_whole_as_a_token(line: str) -> None:
    value = tok()
    assert spans(line.format(t=value)) == [(value, Kind.TOKEN)]


def test_the_head_is_fourteen_letters_and_digits() -> None:
    short, exact, long = tok(head_length=13), tok(), tok(head_length=15)

    assert spans(f'use {short} now') == []
    assert spans(f'use {exact} now') == [(exact, Kind.TOKEN)]
    assert spans(f'use {long} now') == [(long[1:], Kind.TOKEN)]


def test_the_tail_is_sixty_to_seventy_characters() -> None:
    short, low, high, long = tok(tail_length=59), tok(tail_length=60), tok(tail_length=70), tok(tail_length=71)

    assert spans(f'use {short} now') == []
    assert spans(f'use {low} now') == [(low, Kind.TOKEN)]
    assert spans(f'use {high} now') == [(high, Kind.TOKEN)]
    assert spans(f'use {long} now') == [(long[:-1], Kind.TOKEN)]


@pytest.mark.parametrize('middle', ['.ATLASV1.', '.Atlasv1.', '.' + 'atlas' + 'v2' + '.'])
def test_the_middle_is_lowercase_atlasv1(middle: str) -> None:
    assert spans(f'use {head()}{middle}{tail()} now') == []


@pytest.mark.parametrize('mark', ['-', '_', '=', '~'])
def test_a_mark_in_the_head_gives_no_match(mark: str) -> None:
    value = tok()
    assert spans(f'use {value[:5]}{mark}{value[6:]} now') == []


def test_a_character_outside_the_tail_alphabet_ends_the_tail() -> None:
    first, sixtieth, late = tok(), tok(), tok()
    start = 14 + len(MIDDLE)

    def with_tilde(value: str, position: int) -> str:
        index = start + position - 1
        return value[:index] + '~' + value[index + 1 :]

    assert spans(f'use {with_tilde(first, 31)} now') == []
    assert spans(f'use {with_tilde(sixtieth, 60)} now') == []
    late_line = f'use {with_tilde(late, 61)} now'
    assert spans(late_line) == [(late[: start + 60], Kind.TOKEN)]


def test_a_token_glued_to_letters_and_digits_is_read_without_a_guard() -> None:
    after_letter = tok()
    full, before, after = tok(tail_length=70), letters_and_digits(6), letters_and_digits(4)
    middle_tail = tok()
    ten = letters_and_digits(10)
    short_tail = tok()

    assert spans(f'usex{after_letter} now') == [(after_letter, Kind.TOKEN)]
    assert spans(f'{before}{full}{after}') == [(full, Kind.TOKEN)]
    assert spans(f'{before}{middle_tail}{after}') == [(middle_tail + after, Kind.TOKEN)]
    assert spans(f'use {short_tail}{ten} now') == [(short_tail + ten[:6], Kind.TOKEN)]


@pytest.mark.parametrize('filler', ['x', 'X', '0'])
def test_a_tail_of_one_repeated_stand_in_character_is_left(filler: str) -> None:
    assert spans(f'use {head()}{MIDDLE}{filler * 64} now') == []


def test_a_placeholder_of_x_throughout_is_left() -> None:
    assert spans(f'use {"x" * 14}{MIDDLE}{"x" * 64} now') == []


def test_a_tail_naming_a_placeholder_word_between_dashes_is_left() -> None:
    phrase = ('replace-with-your-own-token-' * 3)[:64]
    assert spans(f'use {head()}{MIDDLE}{phrase} now') == []


def test_a_placeholder_tail_of_words_written_together_is_reported() -> None:
    value = 'yourtokenvalue' + MIDDLE + ('replacewithyourowntoken-' * 3)[:64]
    assert spans(f'use {value} now') == [(value, Kind.TOKEN)]


def test_the_shape_is_structural_with_kind_token() -> None:
    shape = next(shape for shape in builtin_token_shapes() if shape.id == 'hashicorp-tf-api-token')

    assert 'hashicorp-tf-api-token' in STRUCTURAL_SHAPES
    assert shape.prefixes == ()
    assert shape.kind == Kind.TOKEN
    assert shape_kind('hashicorp-tf-api-token') == Kind.TOKEN

"""Tests of the curly apostrophe inside a word, as `is_word` reads it."""

import pytest

from secret_redactor.stages._name_values import is_word

RSQ = '\u2019'


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'shouldn{RSQ}t', True),
        (f'немед{RSQ}ленно', True),
        ("shouldn't", False),
        (f'ab1{RSQ}c', False),
        (f'abc{RSQ}', False),
        (f'{RSQ}abc', False),
        (f'a{RSQ}{RSQ}b', False),
    ],
)
def test_letters_joined_by_the_curly_apostrophe_are_a_word(text: str, expected: bool) -> None:
    assert is_word(text, 0, len(text)) is expected

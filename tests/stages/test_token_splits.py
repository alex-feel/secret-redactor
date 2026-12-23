"""Tests of where a token splits: Markdown link syntax and the assignment separator."""

import pytest

from secret_redactor.stages._token_splits import split_assignment
from secret_redactor.stages._token_splits import split_markdown
from tests.stages.text_reading import texts

# Markdown link splitting


@pytest.mark.parametrize(
    ('token', 'expected'),
    [
        ('[docs](guide/setup.md)', ['docs', 'guide/setup.md']),
        ('[docs](https://example.com/a_(b))', ['docs', 'https://example.com/a_(b)']),
        ('[docs](guide.md).', ['docs', 'guide.md', '.']),
        ('[a](b)[c](d)', ['a', 'b', 'c', 'd']),
        ('[label](target', ['label', 'target']),
        ('(Xy7#mQ2)', ['Xy7#mQ2)']),
        ('[Xy7#mQ2]', ['Xy7#mQ2]']),
        ('plain', ['plain']),
        ('[](x)', ['x']),
        ('[', []),
    ],
)
def test_split_markdown(token: str, expected: list[str]) -> None:
    text = f'say {token} now'
    start = text.index(token)

    assert texts(text, split_markdown(text, start, start + len(token))) == expected


# The assignment split


@pytest.mark.parametrize(
    ('token', 'name', 'value'),
    [
        ('NAME=value', 'NAME', 'value'),
        ('db.pass-word_1=a=b', 'db.pass-word_1', 'a=b'),
        ('_x:value', '_x', 'value'),
        ('NAME:=value', 'NAME', 'value'),
        ('NAME=', 'NAME', ''),
        ('user:Xy7#mQ2', 'user', 'Xy7#mQ2'),
        ('-flag=x', 'flag', 'x'),
        ('--flag=x', 'flag', 'x'),
    ],
)
def test_split_assignment(token: str, name: str, value: str) -> None:
    text = f' {token} '
    result = split_assignment(text, 1, 1 + len(token))

    assert result is not None
    assert texts(text, list(result)) == [name, value]


@pytest.mark.parametrize('token', ['1abc=x', 'a+b=x', '=x', ':x', 'plain', 'a b', '---flag=x', '-flag:x'])
def test_no_assignment_split_without_an_identifier_like_name(token: str) -> None:
    assert split_assignment(token, 0, len(token)) is None

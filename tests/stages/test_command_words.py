"""Tests of the words of a shell command and of a value an escaped quote opens."""

import pytest

from secret_redactor.stages._command_words import COMMAND_ENDS
from secret_redactor.stages._command_words import command_words
from secret_redactor.stages._command_words import escaped_quote_value


def words(text: str) -> list[str]:
    return [text[start:end] for start, end in command_words(text, 0, len(text))]


def test_the_control_characters_end_a_command() -> None:
    assert COMMAND_ENDS == ';&|'


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ("mysql -e 'CREATE DATABASE shop;' -u root", ['mysql', '-e', "'CREATE DATABASE shop;'", '-u', 'root']),
        ('sqlcmd -Q "a -- b" -P x', ['sqlcmd', '-Q', '"a -- b"', '-P', 'x']),
        ('-e"a b"c d', ['-e"a b"c', 'd']),
        ('mysql -e "a\nb', ['mysql', '-e', '"a', 'b']),
        ('sqlcmd -S db \\\n  -U sa', ['sqlcmd', '-S', 'db', '-U', 'sa']),
        ('sqlcmd -S db \\\r\n  -U sa', ['sqlcmd', '-S', 'db', '-U', 'sa']),
    ],
    ids=[
        'quoted argument with blanks and a semicolon',
        'quoted dash dash',
        'quote inside a word',
        'quote not closed on its line',
        'line continuation',
        'line continuation with a carriage return',
    ],
)
def test_the_words_of_a_command(text: str, expected: list[str]) -> None:
    assert words(text) == expected


def test_the_words_are_read_between_two_offsets() -> None:
    text = 'mysql -u root -p'
    assert [text[start:end] for start, end in command_words(text, 6, 13)] == ['-u', 'root']


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('-a \\"PASS\\" ping', (5, 9)),
        ("-a \\'PASS\\' ping", (5, 9)),
        ('-a \\"PASS\\\' ping', (5, 5)),
        ('-a \\"PASS\nx\\" ping', (5, 5)),
        ('-a \\"PASS', (5, 5)),
    ],
    ids=['double', 'single', 'other kind after', 'next on another line', 'none after'],
)
def test_an_escaped_quote_opens_the_value_up_to_the_same_escaped_quote_on_its_line(
    text: str, expected: tuple[int, int]
) -> None:
    assert escaped_quote_value(text, 3) == expected


@pytest.mark.parametrize('text', ['-a "PASS"', '-a PASS', '-a \\', '-a \\x'])
def test_nothing_is_opened_where_no_escaped_quote_stands(text: str) -> None:
    assert escaped_quote_value(text, 3) is None

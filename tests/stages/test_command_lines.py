"""Tests of the shell command line clause of the value-shape test."""

import time

import pytest

from secret_redactor.stages import _value_shapes
from secret_redactor.stages._command_lines import HTTP_METHODS
from secret_redactor.stages._command_lines import is_command_line

HOME_RU = '\u0434\u043e\u043c'
"""The Russian word for 'home', written with escapes so the source holds only ASCII."""
LS_RU = '\u043b\u0441'
"""Two Cyrillic letters in the place of the command word `ls`."""
LA_RU = '\u043b\u0430'
"""Two Cyrillic letters in the place of the option letters `la`."""
FIFTY_ARABIC_INDIC = '\u0665\u0660'
"""The number fifty written in Arabic-Indic digits."""
PASSWORD = 'Hunter' + 'pass9'
"""A made-up password for a long option."""


def command_line(value: str) -> bool:
    """Return the verdict on the whole text, after asserting the same verdict on the value inside a longer text."""
    text = f'see `{value}` here'
    start = text.index(value)
    inside = is_command_line(text, start, start + len(value))
    assert is_command_line(value, 0, len(value)) is inside, value
    return inside


@pytest.mark.parametrize(
    'value',
    [
        'du -sh /data /backup',
        'ls -la /var/log /opt',
        'df -h / /tmp /workspace',
        'cat ~/.bashrc',
        'cd ../build',
        'get -v /api/v1/widgets',
        'getent /etc/hosts',
        'tail -n 50 /a',
        'du -sh',
        'du --max-depth=1 /srv',
        'blue -moon /rising',
        'du --max-depth=1',
        'tail -n 50',
        'ls -la ./',
        'ls -la C:/data',
        'ls -R /a',
        'ls --j8 /a',
        'ls --a-b=c /a',
        'ls --a=-b /a',
        f'ls /{HOME_RU}',
        'c++ -o /tmp/a',
        'get -v',
        'get /x -v',
        'head -n 5 /x',
        'trace /x',
        'fetch /api/v1/widgets',
        f'mysql --password={PASSWORD} --host=/db',
    ],
)
def test_a_command_word_and_options_paths_or_numbers_are_a_command_line(value: str) -> None:
    assert command_line(value)


@pytest.mark.parametrize(
    'value',
    ['du -sh', 'du --max-depth=1', 'du /data', 'cd ./build', 'cd ../build', 'cat ~/.bashrc', 'ls C:/data', 'tail -n 50'],
    ids=[
        'short option',
        'long option with a value',
        'absolute path',
        'relative path',
        'parent path',
        'home path',
        'drive path',
        'number after an option',
    ],
)
def test_each_kind_of_part_makes_a_command_line_on_its_own(value: str) -> None:
    assert command_line(value)


@pytest.mark.parametrize(
    'value',
    [
        'kill -9 1234',
        'tail 50 /a',
        'du',
        'du --max-depth=x y /srv',
        'GET /x',
        'ls  /x',
        'ls /x ',
        'Cat /x',
        '7z -x /a',
        'du -x=1 /a',
        'du --max-depth= /srv',
        'cat - /a',
        'rm -- /tmp/x',
        'ls --9 /a',
        'ls --a--b /a',
        'ls --a- /a',
        'ls --a=b=c /a',
        'app --user=root:pw /srv',
        'tail -n 50 60 /a',
        'tail -n /x 5',
        'tail -n -5 /a',
        'sleep -x 0.5',
        'cd ..',
        'cd ~',
        'ls -la /a b',
        'ls /a?x=1',
        'ls /a:b',
        'ls -la\t/var',
        'ls /a\t/b',
        'ls /a\n/b',
        'ls\n-la',
        ' ls /a',
        'ls',
        'ls ',
        f'{LS_RU} -la /a',
        f'ls -{LA_RU} /a',
        f'tail -n {FIFTY_ARABIC_INDIC} /a',
        'git status --short',
        'make build -j8',
        'ls -la | grep conf',
        'cat $HOME/.netrc',
        'cat src/main.py',
        'ls -1 /tmp',
        'correct horse battery staple',
        'mysql -u root -pS3cret9',
    ],
)
def test_a_value_with_any_other_part_is_no_command_line(value: str) -> None:
    assert not command_line(value)


@pytest.mark.parametrize('lone', ['.', '..', '~'])
def test_a_lone_part_beside_an_option_or_a_path_is_a_path_part(lone: str) -> None:
    assert command_line(f'ls -la {lone}')
    assert command_line(f'ls {lone} /tmp')


@pytest.mark.parametrize('value', ['du -sh . /tmp', 'cp -r . /backup', 'tail -n . /x', 'tail -n 5 . /x'])
def test_a_command_line_may_hold_a_lone_part_among_options_paths_and_numbers(value: str) -> None:
    assert command_line(value)


@pytest.mark.parametrize(
    'value',
    ['ls .', 'ls ..', 'ls ~', 'cd .', 'nautilus .', 'winter . ..'],
)
def test_a_value_whose_later_parts_are_lone_parts_alone_is_no_command_line(value: str) -> None:
    assert not command_line(value)


@pytest.mark.parametrize(
    'value',
    ['ls -la . 5', 'find . -name x', 'ls -la ...', 'ls -la .env', 'ls -la ~user'],
    ids=['number after a lone part', 'plain word', 'three dots', 'dot file name', 'tilde and a user name'],
)
def test_a_lone_part_lifts_no_other_bound(value: str) -> None:
    assert not command_line(value)


def test_the_method_words_are_the_http_methods_in_capitals() -> None:
    assert HTTP_METHODS == ('GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS')
    assert _value_shapes._METHOD.pattern == '(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS) '


@pytest.mark.parametrize('method', HTTP_METHODS)
def test_a_lowercase_method_word_before_paths_alone_is_no_command_line(method: str) -> None:
    word = method.lower()

    assert not command_line(f'{word} /x')
    assert not command_line(f'{word} /a /b')
    assert not command_line(f'{word} ./a')
    assert not command_line(f'{word} ~/x')
    assert not command_line(f'{word} C:/x')
    assert not command_line(f'{word} . /x')


@pytest.mark.parametrize('method', HTTP_METHODS)
def test_a_lowercase_method_word_with_an_option_is_a_command_line(method: str) -> None:
    word = method.lower()

    assert command_line(f'{word} -v /x')
    assert command_line(f'{word} /x -v')
    assert command_line(f'{word} -v')
    assert command_line(f'{word} -v . /x')


def test_a_longer_word_that_opens_with_a_method_word_is_a_command_word() -> None:
    assert command_line('getent /etc/hosts')
    assert command_line('options2 /x')


def test_the_function_reads_only_the_given_range() -> None:
    text = 'x du -sh /data y'

    assert is_command_line(text, 2, 14)
    assert not is_command_line(text, 0, 14)
    assert not is_command_line(text, 2, 16)


@pytest.mark.parametrize(('tail', 'expected'), [('', True), (' x', False)], ids=['all paths', 'a last plain word'])
def test_a_megabyte_command_line_is_judged_in_linear_time(tail: str, expected: bool) -> None:
    value = 'ls -la' + ' /a' * 333_333 + tail
    started = time.perf_counter()

    assert is_command_line(value, 0, len(value)) is expected
    assert time.perf_counter() - started < 5

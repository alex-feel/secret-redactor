"""Tests of the private key block recognizer and of the shell-command reading across a key block.

Armor lines are assembled at run time, so the source holds no private key block.
"""

import functools
import time

import pytest
from hypothesis import given
from hypothesis import settings

from secret_redactor.stages import PrivateKeys
from secret_redactor.stages._key_blocks import find_blocks
from secret_redactor.stages._key_blocks import holds_begin_line
from secret_redactor.stages._text import TextView
from tests.stages.chat_texts import chat_texts

DASHES = '-' * 5
LABEL = 'RSA PRIVATE KEY'
BEGIN = f'{DASHES}BEGIN {LABEL}{DASHES}'
END = f'{DASHES}END {LABEL}{DASHES}'
BODY = ('QUJDREVGR0hJSktM', 'TU5PUFFSU1RVVldY', 'WVo' + 'xMjM=')
PLACEHOLDER = '[redacted token 1]'


def block(newline: str = '\n', *, terminated: bool = True) -> str:
    return newline.join([BEGIN, *BODY, *([END] if terminated else [])])


# The recognizer


def test_every_begin_line_opens_a_block_that_runs_to_the_next_end_line_of_its_label() -> None:
    text = f'a {BEGIN}\n{BODY[0]}\n{BEGIN}\n{BODY[1]}\n{END} b'

    assert find_blocks(text) == [(2, len(text) - 2), (text.index(BEGIN, 3), len(text) - 2)]


def test_a_begin_line_without_its_end_line_covers_its_body_lines() -> None:
    text = f'{block(terminated=False)}\nthat is all'

    assert find_blocks(text) == [(0, len(block(terminated=False)))]


def test_a_text_without_a_begin_line_holds_no_block() -> None:
    assert not holds_begin_line(f'{END}\n{BODY[0]}')
    assert find_blocks(f'{END}\n{BODY[0]}') == []
    assert holds_begin_line(BEGIN)


# Where a shell command starts


@pytest.mark.parametrize('newline', ['\n', '\r\n'])
def test_a_private_key_block_counts_as_one_line_where_a_command_starts(newline: str) -> None:
    text = f'curl https://api.example.com {block(newline)} -u admin:pw{newline}next'
    view = TextView(text)

    assert view.key_blocks == ((text.index(BEGIN), text.index(END) + len(END)),)
    assert view.command_start(text.index('-u')) == 0
    assert view.command_start(text.index('next')) == text.index('next')


def test_a_block_without_its_end_line_counts_as_one_line_through_its_body_lines() -> None:
    text = f'curl https://api.example.com {block(terminated=False)}\n-u admin:pw'
    view = TextView(text)

    assert view.command_start(text.index(BODY[-1])) == 0
    assert view.command_start(text.index('-u')) == text.index('-u')


def test_a_line_before_the_begin_line_stays_a_line_of_its_own() -> None:
    text = f'curl https://api.example.com\n{block()} -u admin:pw'

    assert TextView(text).command_start(text.index('-u')) == text.index(BEGIN)


def test_a_block_whose_begin_line_a_placeholder_borders_keeps_its_line_breaks() -> None:
    text = f'curl https://api.example.com {PLACEHOLDER}{block()} -u admin:pw'
    view = TextView(text)

    assert view.key_blocks == ()
    assert view.command_start(text.index('-u')) == text.index(END)


def test_a_text_without_a_key_block_breaks_commands_at_every_line_break() -> None:
    text = f'curl https://api.example.com\n{BODY[0]}\n{END} -u admin:pw'
    view = TextView(text)

    assert view.key_blocks == ()
    assert view.command_start(text.index('-u')) == text.index(END)


# What the text scan treats as one line holds every span of several lines that PrivateKeys reports


def assert_every_reported_span_lies_on_one_command_line(text: str) -> int:
    """Assert that no line break the command reading honors falls inside a span that PrivateKeys reports.

    Returns:
        How many of the reported spans hold a line break.
    """
    view = TextView(text)
    spans = [span for span in PrivateKeys().detect(text) if '\n' in text[span.start : span.end]]
    for span in spans:
        assert view.command_start(span.end) <= span.start, (span, text)
    return len(spans)


@pytest.mark.parametrize(
    'text',
    [
        f'curl https://api.example.com {block()} -u admin:pw',
        f'curl https://api.example.com {block(terminated=False)}\n-u admin:pw',
        f'curl https://api.example.com --key "{block(chr(13) + chr(10))}" -u admin:pw',
        f'{BEGIN}\n{BODY[0]}\n{PLACEHOLDER}\n{BODY[1]}\n{BODY[2]}\n{END}',
        f'{BEGIN}\n{BODY[0]}\n{BODY[1]}{PLACEHOLDER}\n{BODY[2]}\n{END}',
        f'{BEGIN}\n{BODY[0]}\n{BODY[1]}\n{BODY[2]}\n{END}{PLACEHOLDER} -u admin:pw',
        f'{BEGIN}\n{BODY[0]}\n{PLACEHOLDER}{BODY[1]}\n{BODY[2]}',
    ],
)
def test_every_span_of_several_lines_lies_inside_one_command_line(text: str) -> None:
    assert assert_every_reported_span_lies_on_one_command_line(text) >= 1


@settings(max_examples=200, deadline=None)
@given(text=chat_texts(key_blocks=True))
def test_every_span_of_several_lines_lies_inside_one_command_line_of_any_chat_text(text: str) -> None:
    assert_every_reported_span_lies_on_one_command_line(text)


# Linear time on hostile inputs

MEGABYTE = 1 << 20
SLOWDOWN = 20
"""How many times longer a megabyte of repeated blocks may take to read than a megabyte of plain lines.

A reading that is linear in the text stays within a small factor of the plain megabyte; one that
rereads earlier blocks for each new one grows with the square of their number and passes it.
"""


def seconds_to_read(text: str) -> float:
    """Read a text as the rule stages do: scan it, find where its last command starts and detect its key blocks.

    Returns:
        The fewest seconds of three readings, so a pause of the machine does not count.
    """
    timings = []
    for _ in range(3):
        started = time.perf_counter()
        view = TextView(text)
        view.command_start(len(text))
        PrivateKeys().detect(text)
        timings.append(time.perf_counter() - started)
    return min(timings)


@functools.cache
def seconds_to_read_plain_lines() -> float:
    line = 'the build finished on the second try\n'
    return seconds_to_read(line * (MEGABYTE // len(line)))


@pytest.mark.parametrize(
    'unit',
    [
        f'{BEGIN}\n',
        f'{BEGIN}\n{BODY[0]}\n',
        f'{BEGIN}{BODY[0]}\n',
        f'{BEGIN}\n{BODY[0]}\n{END}\n',
        f'{PLACEHOLDER}{BEGIN}\n{BODY[0]}\n',
        f'curl -u a:b {BEGIN}\n',
    ],
)
def test_a_megabyte_of_repeated_blocks_is_read_about_as_fast_as_plain_lines(unit: str) -> None:
    text = unit * (MEGABYTE // len(unit))
    view = TextView(text)

    assert all(start < end for start, end in view.key_blocks)
    assert view.command_start(len(text)) <= len(text)
    assert len(PrivateKeys().detect(text)) <= text.count(BEGIN)
    assert seconds_to_read(text) < SLOWDOWN * seconds_to_read_plain_lines()

"""Tests that a megabyte of escaped quotes is read in time linear in its length."""

import functools
import gc
import random
import re
import time

import pytest

from secret_redactor import Stage
from secret_redactor.stages import Entropy
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages._escaped_quotes import unescaped_quotes

MEGABYTE = 1 << 20
SLOWDOWN = 5
"""How many times longer a stage may take on escaped quotes than on the same text with every escape left out.

A reading linear in the text stays within a small factor; one that counts the lines from the head of the
text for every escaped quote grows with the square of the number of quotes and passes it.
"""
_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'


def _word(rng: random.Random, length: int) -> str:
    return ''.join(rng.choice(_ALPHABET) for _ in range(length))


def _uuid(rng: random.Random) -> str:
    return '-'.join(''.join(rng.choice('0123456789abcdef') for _ in range(n)) for n in (8, 4, 4, 4, 12))


def _document(rng: random.Random, run: str) -> str:
    quote = run + '"'
    return (
        f'INFO body={{{quote}token{quote}:{quote}{_word(rng, 24)}{quote},{quote}id{quote}:{quote}{_uuid(rng)}{quote},'
        f'{quote}status{quote}:{quote}deployed{quote}}} sent'
    )


@functools.cache
def megabyte(form: str) -> str:
    """Return about a megabyte of one form of escaped quotes, made up from a seeded generator."""
    rng = random.Random(27)
    lines: list[str] = []
    size = 0
    while size < MEGABYTE:
        if form == 'level 1':
            line = _document(rng, '\\')
        elif form == 'levels 2 and 3':
            line = '"' + _document(rng, '\\' * (3 if len(lines) % 2 == 0 else 7)) + '"'
        else:
            line = '"cmd": "redis-cli -a \\"' + _word(rng, 20) + ' ping"'
        lines.append(line)
        size += len(line) + 1
    return (' ' if form == 'after a password option' else '\n').join(lines)


def without_escapes(text: str) -> str:
    return re.sub(r'\\+"', '"', text)


def seconds_to_detect(stage: Stage, text: str) -> float:
    """Return the fewest seconds of three readings of a text, each right after a collection, so a pause does not count."""
    timings = []
    for _ in range(3):
        gc.collect()
        started = time.perf_counter()
        stage.detect(text)
        timings.append(time.perf_counter() - started)
    return min(timings)


@pytest.mark.parametrize('form', ['level 1', 'levels 2 and 3', 'after a password option'])
@pytest.mark.parametrize('stage', [KeyValues(), Keywords(), Entropy()], ids=lambda stage: type(stage).__name__)
def test_a_megabyte_of_escaped_quotes_is_read_about_as_fast_as_its_plain_twin(stage: Stage, form: str) -> None:
    text = megabyte(form)

    assert len(text) > 1_000_000
    assert unescaped_quotes(text) is not None
    assert seconds_to_detect(stage, text) < SLOWDOWN * seconds_to_detect(stage, without_escapes(text))


def test_a_megabyte_run_of_backslashes_before_one_quote_is_read_in_linear_time() -> None:
    text = 'value=' + '\\' * (MEGABYTE - 1) + '" end'

    started = time.perf_counter()
    view = unescaped_quotes(text)

    assert time.perf_counter() - started < 5
    assert view is None


def test_a_megabyte_line_of_escaped_quotes_of_alternating_levels_is_read_in_linear_time() -> None:
    runs = ['\\' if index % 2 == 0 else '\\' * 3 for index in range(MEGABYTE // 12)]
    text = ''.join(f'{run}"v{run}" ' for run in runs)

    started = time.perf_counter()
    view = unescaped_quotes(text)

    assert time.perf_counter() - started < 5
    assert view is not None
    assert len(text) - len(view.text) == sum(2 * len(run) for run in runs)

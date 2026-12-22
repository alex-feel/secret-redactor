"""Tests of a time field between bars, as the head of a log line writes it, in the candidates of the entropy rule.

The time of day, with a level name after a leading time, is cut out of a piece together with its bars, so the digits
of the time no longer carry the logger or a short value glued to it over the score. Random values come from the
seeded maker at run time; the logger names are made up.
"""

import random

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor.stages import Entropy
from secret_redactor.stages import PasswordShapes
from secret_redactor.stages._text import shannon_entropy
from tests.stages.allowlist_marks import marked

RNG = random.Random(20261222)
L = 'Northwind.Billing.Scheduler'
"""A made-up logger name with no digit."""
L1 = 'Northwind.Billing.Scheduler1'
L2 = 'Northwind.Billing.Scheduler2'
"""Made-up logger names with a digit."""
SESSION = 'Northwind.Billing.Api.Gateway.Session#4412'
"""A made-up logger name with a connection number."""


def rand(length: int) -> str:
    return synth.random_string(RNG, synth.ALNUM, length)


def found(text: str) -> list[str]:
    spans = Entropy().detect(text)
    assert all(span.kind == Kind.SECRET for span in spans)
    return [text[span.start : span.end] for span in spans]


def shaped(text: str) -> list[str]:
    return [text[span.start : span.end] for span in PasswordShapes().detect(text)]


def reaches_the_floors(token: str) -> bool:
    """Tell whether a whole token passes the entropy rule's default floors, as the token with its time did.

    Returns:
        Whether the token has 32 characters or more, a letter, a digit and 4 bits per character or more.
    """
    letter = any(character.isalpha() for character in token)
    digit = any(character.isdigit() for character in token)
    return len(token) >= 32 and letter and digit and shannon_entropy(token) >= 4.0


LEVELS = ['INFO', 'Warn', 'warning', 'CRITICAL', 'fatal', 'Trace', 'DEBUG']
TIMES = [
    '2026-12-22T08:15:02.0141Z',
    '2026-12-22T08:15:02.014+02:00',
    '2026-12-22T08:15:02.014+0200',
    '08:15:02,014',
    '08:15:02',
    '08:15:02.123456789',
    '08:15:02Z',
    '08:15:02-0500',
    '9999-99-99T08:15:02',
]
LEFT = [
    f'2026-12-22 23:59:59.9990|ERROR|{L}|job 4412 failed',
    f'2026-12-22 23:59:59.9990|ERROR|{L}: job failed',
    *(f'2026-12-22 08:15:02.0141|{level}|{L}|started' for level in LEVELS),
    *(f'2026-12-22 {time}|INFO|{L}|started' for time in TIMES),
    f'2026-12-22 08:15:02.014|ERR|{L}|failed',
    f'{L}|ERROR|2026-12-22T08:15:02.014Z',
    f'ledger|{L}|08:15:02.014|failed',
    f'2026-12-22 08:15:02.014|2026-12-22T08:15:03.000|{L2} failed',
    f'2026-12-22 [08:15:02.014|ERROR|{L}] failed',
    f'2026-12-22 `08:15:02.014|ERROR|{L2}:` failed',
]


@pytest.mark.parametrize('line', LEFT)
def test_a_log_head_with_a_time_between_bars_is_left_as_written(line: str) -> None:
    assert found(line) == []
    assert shaped(line) == []


@pytest.mark.parametrize(
    'head',
    [
        f'08:15:02.1234567890|INFO|{L}|started',
        f'24:00:00.000|INFO|{L}|started',
        f'08:60:02.014|INFO|{L}|started',
        f'08:15:60.014|INFO|{L}|started',
        f'08:15:02.|INFO|{L}|started',
        f'08:15|INFO|{L1}|started',
        f'8:15:02|INFO|{L}|started',
        f'2026-12-22t08:15:02.0141|INFO|{L}|started',
        f'2026-12-22T08:15:02z|INFO|{L}|started',
        f'08:15:02.014+02|INFO|{L}|started',
    ],
)
def test_a_field_that_is_no_time_is_not_cut(head: str) -> None:
    assert found(f'2026-12-22 {head} now') == [head]


@pytest.mark.parametrize(
    ('line', 'expected'),
    [
        (f'08:15:02.014|NOTICE|{L2}|failed', f'NOTICE|{L2}|failed'),
        (f'08:15:02.014|ERR|{L2}|failed', f'ERR|{L2}|failed'),
        (f'08:15:02.014|Information|{L2}|failed', f'Information|{L2}|failed'),
        (f'08:15:02.0141|Warn|{L2}|started', f'{L2}|started'),
        (f'ledger|08:15:02.014|ERROR|{L2}|failed', f'ERROR|{L2}|failed'),
        (f'08:15:02.014|ERROR|{SESSION}: failed', SESSION),
        (f'08:15:02.014|17|{L}|failed', f'17|{L}|failed'),
        (f'08:15:02.014||ERROR|{L2} failed', f'|ERROR|{L2}'),
    ],
)
def test_what_is_left_of_a_head_with_a_digit_is_still_reported_without_the_time(line: str, expected: str) -> None:
    assert found(line) == [expected]


def test_a_logger_with_a_connection_number_is_no_password_shape_once_the_time_is_cut() -> None:
    assert shaped(f'08:15:02.014|ERROR|{SESSION}: failed') == []


def test_a_long_random_value_after_the_head_is_reported_without_it() -> None:
    first, second, third, fourth = rand(40), rand(40), rand(32), rand(32)

    assert found(f'14:03:22|{first}') == [first]
    assert found(f'14:03:22|ERROR|{second}') == [second]
    assert found(f'08:15:02.014|ERROR|{L}|{third}') == [f'{L}|{third}']
    assert found(f'14:03:22|user:{fourth}') == [fourth]


def test_a_password_shape_after_the_head_is_reported_without_it() -> None:
    password = f'{rand(12)}Ab1!xyz'

    assert shaped(f'14:03:22|{password}') == [password]


def test_a_value_that_mixes_no_punctuation_once_the_time_is_cut_is_no_password_shape() -> None:
    assert shaped(f'14:03:22|{rand(40)}') == []


@pytest.mark.parametrize(
    'form',
    [
        '14:03:22|{24}',
        '14:03:22|{20}|tail',
        'ledger-svc|{20}|14:03:22',
        '08:15:02.014|ERROR|Auth.Token|{20}',
        '{24}|14:03:22',
    ],
)
def test_a_short_value_that_passed_only_with_the_time_in_its_token_is_no_longer_reported(form: str) -> None:
    rng = random.Random(form)
    token = form.replace('{24}', synth.random_string(rng, synth.ALNUM, 24))
    token = token.replace('{20}', synth.random_string(rng, synth.ALNUM, 20))

    assert reaches_the_floors(token), 'the drawn value must carry the whole token over the floors, as on the base'
    assert found(token) == []


def test_a_token_without_a_head_and_a_lone_time_are_read_as_before() -> None:
    value = rand(40)

    assert found(f'see {value} here') == [value]
    assert found('at 14:03:22 now') == []


def test_a_token_with_link_syntax_and_no_link_is_still_scored_whole_with_its_time() -> None:
    token = f'14:03:22|{rand(20)}]({rand(10)}'

    assert found(token) == [token]


def test_the_allowlist_marks_nothing_on_a_log_head() -> None:
    assert marked(f'2026-12-22 23:59:59.9990|ERROR|{L}|job 4412 failed') == []


def test_the_allowlist_marks_only_the_url_on_a_line_with_a_link_and_a_head() -> None:
    assert marked(f'[{rand(20)}](https://example.com/a) 14:03:22|{rand(30)}') == [('https://example.com/a', 'url part')]

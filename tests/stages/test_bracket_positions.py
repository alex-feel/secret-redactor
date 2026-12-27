"""Tests of the connection-string password read right after a bracket, or after a comma inside one."""

import functools
import time

import pytest

from secret_redactor._types import Kind
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView
from tests.stages.position_reading import found

PASSWORD = (Kind.PASSWORD, CredentialSource.CONNECTION_STRING)


@pytest.mark.parametrize(
    'text',
    [
        'login(password=sunshine)',
        '[password=sunshine]',
        '{password=sunshine}',
        'connect(host=db,password=sunshine)',
        'f(a, pwd=sunshine)',
        '{user password=sunshine}',
    ],
)
def test_a_password_right_after_a_bracket_or_a_comma_inside_one_is_read_without_the_closer(text: str) -> None:
    assert found(text) == [('sunshine', *PASSWORD)]


def test_the_comma_after_a_password_inside_a_bracket_stays_outside_the_value() -> None:
    assert found('set_password(password=iloveyou, force=True)') == [('iloveyou', *PASSWORD)]


@pytest.mark.parametrize(
    'text',
    [
        pytest.param('f(a),password=sunshine', id='comma-with-no-open-bracket'),
        pytest.param('run(pwd=/home/user/app)', id='path-as-a-whole'),
        pytest.param('login(password=)', id='only-the-closer'),
        pytest.param('[pwd=]', id='only-the-square-closer'),
        pytest.param('(--password=sunshine)', id='option-after-a-bracket'),
    ],
)
def test_no_password_is_read_at_such_an_anchor(text: str) -> None:
    assert found(text) == []


def test_a_bracket_inside_a_password_already_read_gives_no_password_of_its_own() -> None:
    text = 'f(password=x,' * 20

    assert len(credential_positions(TextView(text))) == 1


SLOWDOWN = 5
"""How many times longer the positions of a megabyte of bracketed units may take than of plain assignments.

Every bracket count is read from one index of the text, so a unit costs about as much as a plain
`password=x `; counting the brackets from the start of the line for each anchor grows with the line.
"""

MEGABYTE = 1 << 20


def seconds_to_find(text: str) -> float:
    """Return the fewest seconds of three readings of the credential positions of a text."""
    timings = []
    for _ in range(3):
        started = time.perf_counter()
        credential_positions(TextView(text))
        timings.append(time.perf_counter() - started)
    return min(timings)


@functools.cache
def seconds_to_find_plain_assignments() -> float:
    unit = 'password=x '
    return seconds_to_find(unit * (MEGABYTE // len(unit)))


@pytest.mark.parametrize('unit', ['f(password=x)', 'f(password=x,', 'f(a,password=x,', 'call(auth=creds, '])
def test_a_megabyte_of_bracketed_units_is_read_about_as_fast_as_plain_assignments(unit: str) -> None:
    text = unit * (MEGABYTE // len(unit))

    assert seconds_to_find(text) < SLOWDOWN * seconds_to_find_plain_assignments()

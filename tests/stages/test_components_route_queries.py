"""Tests of the token components of a route written without a scheme: its first query value is read apart from it."""

import random
import time

import pytest

from benchmark import synth
from secret_redactor.stages._components import token_components
from secret_redactor.stages._text import TextView

MEGABYTE = 1 << 20
VALUE = synth.random_string(random.Random(20261228), synth.ALNUM, 20)
"""A random value of 20 ASCII letters and digits."""
SEGMENT = synth.random_string(random.Random(20261229), synth.ALNUM, 16)
"""A random route segment of 16 ASCII letters and digits."""
PASSWORD = 'Kq7?m=' + 'Zt/9wX'
"""A made-up password that holds a `?`, a name and `=`."""


def components(text: str, piece: str) -> list[str]:
    """Return the components of the text that lie inside the piece, the token or the part of it under test."""
    start = text.index(piece)
    end = start + len(piece)
    return [text[a:b] for a, b in token_components(TextView(text)) if start <= a and b <= end]


@pytest.mark.parametrize(
    ('text', 'piece', 'expected'),
    [
        (
            f'GET /api/v1/items?token={VALUE} HTTP/1.1',
            f'/api/v1/items?token={VALUE}',
            ['/api/v1/items', 'token', VALUE],
        ),
        (
            f'see [the call](/api/items?token={VALUE}) here',
            f'call](/api/items?token={VALUE})',
            ['call', '/api/items', 'token', VALUE],
        ),
        (
            f'then `/api/items?access_token={VALUE}`',
            f'`/api/items?access_token={VALUE}`',
            ['/api/items', 'access_token', VALUE],
        ),
        (f'/?token={VALUE}', f'/?token={VALUE}', ['/', 'token', VALUE]),
        (
            f'GET //cdn.example.net/x?token={VALUE}',
            f'//cdn.example.net/x?token={VALUE}',
            ['//cdn.example.net/x', 'token', VALUE],
        ),
        (
            f'GET /api/items?q=a?b&token={VALUE}',
            f'/api/items?q=a?b&token={VALUE}',
            ['/api/items', 'q', 'a?b', 'token', VALUE],
        ),
        (
            f'GET /api/items?limit=20&token={VALUE}',
            f'/api/items?limit=20&token={VALUE}',
            ['/api/items', 'limit', '20', 'token', VALUE],
        ),
        (
            f'GET /reset/{SEGMENT}?next=/home',
            f'/reset/{SEGMENT}?next=/home',
            [f'/reset/{SEGMENT}', 'next', '/home'],
        ),
        (f'GET /files/{PASSWORD} HTTP/1.1', f'/files/{PASSWORD}', ['/files/Kq7', 'm', 'Zt/9wX']),
    ],
    ids=[
        'after a method',
        'link target',
        'code span',
        'only a slash',
        'two slashes',
        'first value holds a question mark',
        'two parameters',
        'segment before a query',
        'password in a segment',
    ],
)
def test_a_route_that_opens_with_a_slash_splits_at_its_query(text: str, piece: str, expected: list[str]) -> None:
    assert components(text, piece) == expected


@pytest.mark.parametrize(
    'piece',
    [
        f'items?token={VALUE}',
        f'?token={VALUE}',
        f'api.example.org/v1/items?token={VALUE}',
        f'/a=b/items?token={VALUE}',
        f'/api/items?={VALUE}',
        f'/api/items?9x={VALUE}',
        '/api/items?token',
        f'/api/items?ids[]={VALUE}',
        f'/api/v1?/items?token={VALUE}',
        f'/reset/{SEGMENT}',
    ],
    ids=[
        'no slash',
        'bare query',
        'host path',
        'equals sign before the query',
        'no name',
        'name opens with a digit',
        'no equals sign',
        'bracket in the name',
        'only a later question mark',
        'no query',
    ],
)
def test_a_route_without_a_readable_first_parameter_stays_one_component(piece: str) -> None:
    assert components(f'GET {piece} HTTP/1.1', piece) == [piece]


def test_a_route_glued_to_a_name_is_the_value_of_the_name() -> None:
    text = f'route=/api/items?token={VALUE}'

    assert components(text, text) == ['route', f'/api/items?token={VALUE}']


def test_a_url_with_a_scheme_is_read_as_a_url() -> None:
    piece = f'https://api.example.com/v1/items?token={VALUE}'

    assert components(f'open {piece} now', piece) == ['https', 'api.example.com', 'v1', 'items', 'token', VALUE]


@pytest.mark.parametrize(
    'unit',
    [f'GET /api/v1/items?token={VALUE}&page=2 HTTP/1.1\n', f'/a?b={VALUE}&', '/a?/b?'],
    ids=['request lines', 'one long query', 'question marks without names'],
)
def test_a_megabyte_of_such_text_finishes(unit: str) -> None:
    text = unit * (MEGABYTE // len(unit))

    assert all(end <= len(text) for _, end in token_components(TextView(text)))


SLOWDOWN = 5
"""How many times longer the reading of routes that hold no `?` may take than of the same lines without their `/`."""


def fewest_seconds(text: str) -> float:
    """Return the fewest seconds of three readings of a text, so a pause of the machine does not count."""
    view = TextView(text)
    timings = []
    for _ in range(3):
        started = time.perf_counter()
        token_components(view)
        timings.append(time.perf_counter() - started)
    return min(timings)


def test_a_megabyte_of_routes_with_one_far_question_mark_takes_about_as_long_as_of_plain_lines() -> None:
    line = '/api/v1/items\n'
    routes = line * (MEGABYTE // len(line)) + f'/last?token={VALUE}'

    assert fewest_seconds(routes) < SLOWDOWN * fewest_seconds(routes.replace('/', 'b'))

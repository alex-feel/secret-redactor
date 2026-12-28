"""Acceptance tests of a model finding on the first query value of a route that opens with `/`, through the public API.

The route and the parameter name stay readable: the first query value of such a route is a component of its own,
so a finding on it grows to the value, as a finding on a later query value does.
"""

import random
from collections.abc import Callable

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import default_steps
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.stages.plain_names import cursor

VALUE = synth.random_string(random.Random(20261230), synth.ALNUM, 20)
"""A random value of 20 ASCII letters and digits."""
SEGMENT = synth.random_string(random.Random(20261231), synth.ALNUM, 16)
"""A random route segment of 16 ASCII letters and digits."""
HEX = synth.make_hex(random.Random(20261232), 32)
"""A random hex id of 32 digits."""
CURSOR = cursor(72)
PASSWORD = 'Kq7?m=' + 'Zt/9wX'
"""A made-up password that holds a `?`, a name and `=`."""


def model_for(line: str, reported: str) -> FakeStage:
    """Return a stand-in model that reports the last occurrence of the given text, on that exact line alone."""

    def find(text: str) -> list[Span]:
        if text != line:
            return []
        start = text.rfind(reported)
        return [Span(start, start + len(reported), Kind.SECRET)]

    return FakeStage('model', find=find)


def model_step(model: FakeStage) -> Redactor:
    return Redactor([veto(widen(model), by=Allowlist()), *default_rules()])


def default(model: FakeStage) -> Redactor:
    return Redactor(default_steps(model))


REDACTORS: list[Callable[[FakeStage], Redactor]] = [model_step, default]
REDACTOR_IDS = ['model step', 'default steps']


def two_calls(build: Callable[[FakeStage], Redactor], line: str, reported: str) -> str:
    """Return the first output of the redactor and assert that a second call over it changes nothing."""
    redactor = build(model_for(line, reported))
    first = redactor.redact(line)
    assert redactor.redact(first) == first
    return first


@pytest.mark.parametrize('build', REDACTORS, ids=REDACTOR_IDS)
@pytest.mark.parametrize(
    ('line', 'reported', 'expected'),
    [
        (
            f'GET /api/v1/items?token={VALUE} HTTP/1.1',
            VALUE,
            'GET /api/v1/items?token=[redacted token 1] HTTP/1.1',
        ),
        (
            f'then `/api/items?access_token={VALUE}`',
            VALUE,
            'then `/api/items?access_token=[redacted token 1]`',
        ),
        (f'/?token={VALUE}', VALUE, '/?token=[redacted token 1]'),
        (f'GET /api/items?token={VALUE}&page=2', f'token={VALUE}', 'GET /api/items?[redacted token 1]'),
        (f'GET /api/items?token={VALUE}&page=2', f'?token={VALUE}', 'GET /api/items[redacted token 1]'),
        (f'GET /reset/{SEGMENT}?next=/home', SEGMENT, 'GET [redacted secret 1]?next=/home'),
        (f'GET /files/{PASSWORD} HTTP/1.1', 'Zt/9wX', 'GET /files/Kq7?m=[redacted secret 1] HTTP/1.1'),
        ('GET /api/items?token=${TOKEN}', '${TOKEN}', 'GET /api/items?token=[redacted secret 1]'),
        (
            f'GET /api/items?nextToken={CURSOR}&limit=20 HTTP/1.1',
            CURSOR,
            'GET /api/items?nextToken=[redacted secret 1]&limit=20 HTTP/1.1',
        ),
        (f'GET /v1/items?nextToken={CURSOR}', CURSOR, 'GET /v1/items?nextToken=[redacted secret 1]'),
    ],
    ids=[
        'after a method',
        'code span',
        'only a slash',
        'across the equals sign',
        'from the question mark',
        'segment before a query',
        'the cost: a password in a segment',
        'template value',
        'cursor with a parameter after it',
        'cursor after a route whose path holds a digit',
    ],
)
def test_a_finding_on_the_first_query_value_leaves_the_route_and_the_name(
    build: Callable[[FakeStage], Redactor], line: str, reported: str, expected: str
) -> None:
    assert two_calls(build, line, reported) == expected


@pytest.mark.parametrize('build', REDACTORS, ids=REDACTOR_IDS)
def test_a_finding_in_a_markdown_link_target_keeps_the_route_and_the_name(build: Callable[[FakeStage], Redactor]) -> None:
    line = f'see [the call](/api/items?token={VALUE}) here'

    assert two_calls(build, line, VALUE) == 'see [the call](/api/items?token=[redacted token 1]) here'


@pytest.mark.parametrize('build', REDACTORS, ids=REDACTOR_IDS)
def test_a_copy_of_a_found_first_query_value_is_replaced(build: Callable[[FakeStage], Redactor]) -> None:
    line = f'challenge https://example.com/verify?ref={HEX} then GET /api/v1/secrets?ref={HEX}'

    assert two_calls(build, line, HEX) == (
        'challenge https://example.com/verify?ref=[redacted secret 1] then GET /api/v1/secrets?ref=[redacted secret 1]'
    )


@pytest.mark.parametrize('build', REDACTORS, ids=REDACTOR_IDS)
@pytest.mark.parametrize(
    ('line', 'reported'),
    [
        ('POST /v1/chat/completions?max_tokens=1843', '1843'),
        (f'GET /api/items?nextToken={CURSOR} HTTP/1.1', CURSOR),
    ],
    ids=['token count', 'page cursor'],
)
def test_a_marked_first_query_value_comes_back_as_written(
    build: Callable[[FakeStage], Redactor], line: str, reported: str
) -> None:
    assert two_calls(build, line, reported) == line


@pytest.mark.parametrize('build', REDACTORS, ids=REDACTOR_IDS)
@pytest.mark.parametrize(
    ('line', 'reported', 'expected'),
    [
        (f'GET /api/items?token={VALUE}', f'items?token={VALUE}', 'GET [redacted token 1]'),
        (f'GET /files/{PASSWORD} HTTP/1.1', PASSWORD, 'GET [redacted secret 1] HTTP/1.1'),
        (f'GET /reset/{SEGMENT}', SEGMENT, 'GET [redacted secret 1]'),
        (
            f'GET /api/items?limit=20&token={VALUE}',
            VALUE,
            'GET /api/items?limit=20&token=[redacted token 1]',
        ),
        (f'GET items?token={VALUE}', VALUE, 'GET [redacted token 1]'),
        (f'GET ?token={VALUE}', VALUE, 'GET [redacted token 1]'),
        (f'GET api.example.org/v1/items?token={VALUE}', VALUE, 'GET [redacted token 1]'),
        (f'GET /a=b/items?token={VALUE}', VALUE, 'GET [redacted token 1]'),
        (f'GET /api/items?={VALUE}', VALUE, 'GET [redacted secret 1]'),
        (f'GET /api/items?9x={VALUE}', VALUE, 'GET [redacted secret 1]'),
        ('GET /api/items?token', 'token', 'GET [redacted secret 1]'),
        (f'GET /api/v1?/items?token={VALUE}', VALUE, 'GET [redacted token 1]'),
        (f'route=/api/items?token={VALUE}', VALUE, 'route=[redacted token 1]'),
        (
            f'open https://api.example.com/v1/items?token={VALUE} now',
            VALUE,
            'open https://api.example.com/v1/items?token=[redacted token 1] now',
        ),
        (f'password: {PASSWORD}', 'Zt/9wX', 'password: [redacted password 1]'),
        (f'GET items?nextToken={CURSOR} HTTP/1.1', CURSOR, 'GET [redacted secret 1] HTTP/1.1'),
        (f'client.list(nextToken={CURSOR})', CURSOR, '[redacted secret 1]'),
    ],
    ids=[
        'from inside the route',
        'the whole password in a segment',
        'segment without a query',
        'later value',
        'no slash',
        'bare query',
        'host path',
        'equals sign before the query',
        'no name',
        'name opens with a digit',
        'no equals sign',
        'only a later question mark',
        'route glued to a name',
        'url with a scheme',
        'password alone',
        'cursor after a route without a slash',
        'cursor glued into a call',
    ],
)
def test_what_does_not_split_reads_as_before(
    build: Callable[[FakeStage], Redactor], line: str, reported: str, expected: str
) -> None:
    assert two_calls(build, line, reported) == expected

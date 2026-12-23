"""Tests of the Redis client form opened by a host without a dot and without a port."""

import pytest

from secret_redactor.stages._connection import parameter_boundaries
from tests.stages.connection_reading import boundaries


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('redis,password=x,ssl=true', [',passw', ',ssl=t']),
        ('Redis=redis,password=x', [',passw']),
        ('REDIS_URL=redis,password=x', [',passw']),
        ('a.b=redis,password=x', [',passw']),
        ('x=redis,password=x', [',passw']),
        ('--redis=redis,password=x', [',passw']),
        ('retry=3,password=x', [',passw']),
        ('redis_master,ssl=true', [',ssl=t']),
        ('tags=a,ssl=True', [',ssl=T']),
        ('xlocalhost,password=x', [',passw']),
        ('6379,password=x', [',passw']),
        ('REDIS,PASSWORD=x', [',PASSW']),
        ('redis-master,password=x,defaultDatabase=2', [',passw', ',defau']),
        ('-o username=svc,password=x,uid=1000', [',passw', ',uid=1']),
        ('"redis,password=x"', [',passw']),
        ('`redis,password=x`', [',passw']),
        ("'redis,password=x'", [',passw']),
        ('Redis= redis,password=x', [',passw']),
    ],
)
def test_a_dotless_host_before_a_redis_option_opens_the_form(text: str, expected: list[str]) -> None:
    assert boundaries(text) == expected


@pytest.mark.parametrize(
    'text',
    [
        '_redis,password=x',
        'ConnectionStrings:Redis=redis,password=x',
        'mode=fast,retry=3,password=x',
        'connect(host,ssl=True,password=x)',
        '=redis,password=x',
        'redis, password=x',
        'tags=a,b=c',
        '-o user=svc,pass=x,uid=1000',
        '-o username=svc,domain=corp,password=x,uid=1000',
        'host=redis,port=6379,password=x',
        'cache_01.example.net,password=x',
        'rédis,password=x',
    ],
)
def test_a_dotless_host_that_does_not_start_its_token_or_its_assignment_opens_no_form(text: str) -> None:
    assert parameter_boundaries(text) == []


def test_a_token_after_a_passed_over_host_still_opens_the_form() -> None:
    text = 'mode=fast,retry=3,password=x redis,password=y'

    assert parameter_boundaries(text) == [text.index(',password=y')]

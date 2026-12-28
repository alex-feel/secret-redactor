"""Tests of the reading that leaves an example password in a URL, its settings and its cost on a megabyte.

Every name, host and value is made up.
"""

import functools
import random
import time
from collections.abc import Callable
from collections.abc import Collection
from typing import Any
from typing import cast

import pytest

from secret_redactor import ConfigurationError
from secret_redactor.stages import DEFAULT_URL_EXAMPLE_WORDS
from secret_redactor.stages import DEFAULT_URL_TEMPLATE_PASSWORDS
from secret_redactor.stages import DEFAULT_URL_TEMPLATE_USERS
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages._url_examples import UrlExamples
from secret_redactor.stages._url_examples import url_examples_setting

EXAMPLES = UrlExamples(DEFAULT_URL_EXAMPLE_WORDS, DEFAULT_URL_TEMPLATE_USERS, DEFAULT_URL_TEMPLATE_PASSWORDS)


def leaves(text: str, value: str) -> bool:
    """Tell whether the reading leaves the first occurrence of `value` followed by `@` in `text`.

    Returns:
        Whether the value is left.
    """
    start = text.index(f'{value}@')
    return EXAMPLES.leaves(text, start, start + len(value))


def test_the_default_words_are_the_fifteen_documented_example_passwords() -> None:
    assert {
        'password',
        'pass',
        'passwd',
        'pwd',
        'mypassword',
        'secret',
        'postgres',
        'root',
        'admin',
        'test',
        'guest',
        'user',
        'tiger',
        'mysecretpassword',
        'my-secret-pw',
    } == DEFAULT_URL_EXAMPLE_WORDS


def test_the_template_pair_lists_three_users_and_four_passwords() -> None:
    assert {'user', 'username', 'myuser'} == DEFAULT_URL_TEMPLATE_USERS
    assert {'password', 'pass', 'passwd', 'mypassword'} == DEFAULT_URL_TEMPLATE_PASSWORDS


@pytest.mark.parametrize(
    'host',
    [
        'localhost',
        'LOCALHOST',
        'localhost.',
        'localhost..',
        'localhost:5432',
        '127.0.0.1',
        '127.255.255.254',
        '[::1]',
        '[::1]:5432',
        '0.0.0.0',
        'example.com',
        'example.com.',
        'db.example.com',
        'example.net',
        'api.example.org',
        'app.example',
        'svc.test',
        'db.invalid',
        'web.localhost',
    ],
)
def test_an_example_word_at_an_example_host_is_left(host: str) -> None:
    assert leaves(f'postgres://app:secret@{host}/app', 'secret')


@pytest.mark.parametrize(
    'host',
    [
        'db',
        'test',
        '127.1',
        '1270.0.0.1',
        '10.0.0.1',
        '[::2]',
        '[0:0:0:0:0:0:0:1]',
        'localhost_db',
        'localhost-1',
        'my_example.com',
        'example.com.corp.internal',
        '127.0.0.1.corp.internal',
        'db.corp.internal',
    ],
)
def test_an_example_word_at_another_host_is_a_credential(host: str) -> None:
    assert not leaves(f'postgres://app:secret@{host}/app', 'secret')


@pytest.mark.parametrize(
    'text',
    [
        '"postgres://app:secret@localhost"',
        '(postgres://app:secret@localhost)',
        'postgres://app:secret@localhost;',
        'see postgres://app:secret@localhost.',
        'postgres://app:secret@localhost,db.corp.internal/app',
        'postgres://app:secret@localhostд/app',
        'postgres://app:secret@localhost:5432/app',
    ],
)
def test_what_follows_the_host_plays_no_part(text: str) -> None:
    assert leaves(text, 'secret')


@pytest.mark.parametrize(
    ('text', 'value', 'left'),
    [
        ('postgres://app:app@localhost/app', 'app', True),
        ('postgres://app:app@db.corp.internal/app', 'app', False),
        ('postgres://ADMIN:ADMIN@localhost/app', 'ADMIN', False),
        ('postgres://app1:app1@localhost/app', 'app1', False),
        ('postgres://app-svc:app-svc@localhost/app', 'app-svc', False),
        ('postgres://db_user:db_user@localhost/app', 'db_user', False),
        ('postgres://app:PASSWORD@localhost/app', 'PASSWORD', False),
        ('postgres://app:Password@localhost/app', 'Password', False),
        ('postgres://user:password@db.corp.internal/app', 'password', True),
        ('postgres://user:passwd@db/app', 'passwd', True),
        ('postgres://USER:PASSWORD@db.corp.internal/app', 'PASSWORD', False),
        ('postgres://admin:password@db.corp.internal/app', 'password', False),
        ('postgres://user:secret@db.corp.internal/app', 'secret', False),
    ],
)
def test_the_repeated_user_name_and_the_template_pair_compare_exactly(text: str, value: str, left: bool) -> None:
    assert leaves(text, value) is left


@pytest.mark.parametrize(
    ('text', 'left'),
    [
        ('redis://:secret@localhost:6379/0', True),
        ('redis://:secret@cache.corp.internal:6379', False),
        ('postgres://a@b:secret@localhost/app', False),
        ('postgresql+psycopg2://scott:secret@localhost/app', True),
        ('jdbc:mysql://root:secret@localhost:3306/app', True),
        ('1://app:secret@localhost/app', False),
        ('x ://app:secret@localhost/app', False),
        ('app:secret@localhost', False),
    ],
    ids=[
        'empty user',
        'empty user at another host',
        'user with an at sign',
        'scheme with a plus',
        'jdbc',
        'digit scheme',
        'blank',
        'no scheme',
    ],
)
def test_the_value_must_stand_between_a_scheme_and_user_and_the_at_sign(text: str, left: bool) -> None:
    assert leaves(text, 'secret') is left


@pytest.mark.parametrize(
    ('text', 'start'),
    [
        ('GET https://localhost/login?user=app&password=secret', 'secret'),
        ('curl -u app:secret https://localhost/api', 'secret'),
    ],
    ids=['query value', 'curl option'],
)
def test_a_value_that_is_not_followed_by_the_host_is_never_left(text: str, start: str) -> None:
    begin = text.index(start)
    assert not EXAMPLES.leaves(text, begin, begin + len(start))


def test_given_lists_are_read() -> None:
    examples = UrlExamples(frozenset({'changeit'}), frozenset({'dbuser'}), frozenset({'letmein'}))
    text = 'postgres://app:changeit@localhost/app'
    assert examples.leaves(text, 15, 23)
    assert not examples.leaves('postgres://app:secret@localhost/app', 15, 21)
    assert examples.leaves('postgres://dbuser:letmein@db.corp.internal/app', 18, 25)


@pytest.mark.parametrize(
    'value',
    [('changeit',), [], ['ChangeIt'], ['p%40ss'], ['пароль'], ['a:b']],
    ids=['tuple', 'empty', 'capitals', 'percent encoded', 'another alphabet', 'colon in a word'],
)
def test_the_setting_takes_a_collection_of_strings_a_userinfo_can_hold(value: Collection[str]) -> None:
    assert url_examples_setting('url_example_words', value) == frozenset(value)


def test_the_setting_takes_a_generator() -> None:
    entries = cast(Collection[str], (word for word in ['changeit']))
    assert url_examples_setting('url_example_words', entries) == frozenset({'changeit'})


@pytest.mark.parametrize(
    'value',
    [
        'changeit',
        cast(Any, 7),
        [cast(Any, b'changeit')],
        [cast(Any, 7)],
        [''],
        ['change it'],
        ['change\tit'],
        ['pa/ss'],
        ['pa?ss'],
        ['pa#ss'],
        ['p@ss'],
    ],
    ids=[
        'single string',
        'number',
        'bytes entry',
        'number entry',
        'empty',
        'blank',
        'tab',
        'slash',
        'question mark',
        'hash',
        'at sign',
    ],
)
def test_the_setting_refuses_a_value_no_userinfo_can_hold(value: Collection[str]) -> None:
    with pytest.raises(ConfigurationError, match='url_example_words'):
        url_examples_setting('url_example_words', value)


def test_a_user_name_may_not_hold_a_colon() -> None:
    with pytest.raises(ConfigurationError, match='url_template_users entries'):
        url_examples_setting('url_template_users', ['a:b'], user=True)


MEGABYTE = 1_000_000
SLOWDOWN = 5
"""How many times longer the reading of URLs joined in one token may take than of the same URLs one per line."""


@functools.cache
def userinfo_urls(size: int) -> tuple[str, ...]:
    """Draw userinfo URLs of `size` characters in all, mixing example and other hosts.

    Returns:
        The drawn URLs.
    """
    rng = random.Random('url examples megabyte')
    hosts = ('localhost:5432', 'db.example.com', '127.0.0.1', 'db.corp.internal', 'pg01.corp.internal')
    words = ('password', 'secret', 'postgres', 'app', 'sunflowers')
    found: list[str] = []
    total = 0
    while total < size:
        user = rng.choice(('app', 'user', 'root'))
        item = f'postgres://{user}:{rng.choice((*words, user))}@{rng.choice(hosts)}/app'
        found.append(item)
        total += len(item) + 1
    return tuple(found)


def fewest_seconds(read: Callable[[str], object], text: str) -> float:
    """Return the fewest seconds of three readings of a text, so a pause of the machine does not count."""
    timings = []
    for _ in range(3):
        started = time.perf_counter()
        read(text)
        timings.append(time.perf_counter() - started)
    return min(timings)


def test_urls_joined_in_one_token_take_about_as_long_as_one_per_line() -> None:
    urls = userinfo_urls(MEGABYTE)
    stage = UrlCredentials()
    lines = fewest_seconds(stage.detect, '\n'.join(urls))

    assert fewest_seconds(stage.detect, ';'.join(urls)) < SLOWDOWN * lines

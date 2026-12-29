"""Acceptance tests of an example password in a URL, through the public API.

A URL userinfo password that is an example word or the user name in lowercase at a local or
documentation host, or the template pair at any host, comes back as written, and the allowlist marks
the whole URL. Every other credential position, word, host and letter case stays as it is. Every
name, host and value is made up; a host that is no example host is a name under `corp.internal`, a
service name without a dot or a private address.
"""

from collections.abc import Callable

import pytest

from secret_redactor import ConfigurationError
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import DEFAULT_URL_EXAMPLE_WORDS
from secret_redactor.stages import DEFAULT_URL_TEMPLATE_PASSWORDS
from secret_redactor.stages import DEFAULT_URL_TEMPLATE_USERS
from secret_redactor.stages import Allowlist
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

P1 = '[redacted ' + 'password 1]'

EXAMPLE_HOSTS = [
    'localhost',
    'LOCALHOST',
    'localhost.',
    'localhost..',
    'localhost:5432',
    'LOCALHOST.:5432',
    '127.0.0.1',
    '127.10.20.30:5432',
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
    'DB.Example.COM',
]
OTHER_HOSTS = [
    'db',
    'test',
    'my_example.com',
    'example.com.corp.internal',
    '10.0.0.1',
    '[::2]',
    'db.corp.internal',
    '1270.0.0.1',
    '127.0.0.1.corp.internal',
    '127.1',
    '[0:0:0:0:0:0:0:1]',
    'localhost_db',
    'localhost-1',
]

LEFT = [
    *(f'postgres://app:secret@{host}/app' for host in EXAMPLE_HOSTS),
    '"postgres://app:secret@localhost"',
    '(postgres://app:secret@localhost)',
    'postgres://app:secret@localhost;',
    'see postgres://app:secret@localhost.',
    'postgres://app:secret@localhost,db.corp.internal/app',
    'postgres://app:secret@localhostд/app',
    'redis://:secret@localhost:6379/0',
    'mysql://admin:admin@localhost/a',
    'postgres://app:app@localhost/app',
    'postgresql://scott:tiger@db.example.com/app',
    'amqp://guest:guest@localhost:5672/',
    'postgres://app:password@localhost/app',
    'postgres://user:password@db.corp.internal/app',
    'postgres://username:pass@db.corp.internal/app',
    'amqp://myuser:mypassword@mq.corp.internal:5672/vhost',
    'postgres://user:passwd@db/app',
    'jdbc:postgresql://user:password@db.corp.internal/app',
    'see https://username:password@api.corp.internal/v1 now',
    'postgres://user1:password@localhost/app',
    'DB_PASSWORD_URL=postgres://user:password@localhost/db',
    'connect to postgres://root:root@db.example.com/app and log in as root',
    'git clone https://token:token@example.com/repo.git then use token',
    'postgres://root:root@db.example.com/app\nlog in as root',
    'git clone https://token:token@example.com/repo.git\nThe token is read.',
]

REPLACED = [
    *((f'postgres://app:secret@{host}/app', f'postgres://app:{P1}@{host}/app') for host in OTHER_HOSTS),
    ('mysql://ADMIN:ADMIN@localhost/a', f'mysql://{P1}:{P1}@localhost/a'),
    ('mysql://Admin:Admin@localhost/a', f'mysql://{P1}:{P1}@localhost/a'),
    ('postgres://app:PASSWORD@localhost/app', f'postgres://app:{P1}@localhost/app'),
    ('postgres://app:Password@localhost/app', f'postgres://app:{P1}@localhost/app'),
    ('postgres://app:app1@localhost/app', f'postgres://app:{P1}@localhost/app'),
    ('postgres://app-svc:app-svc@localhost/app', f'postgres://{P1}:{P1}@localhost/app'),
    ('postgres://db_user:db_user@localhost/app', f'postgres://{P1}:{P1}@localhost/app'),
    ('postgres://user:secret@db.corp.internal/app', f'postgres://user:{P1}@db.corp.internal/app'),
    ('postgres://admin:password@db.corp.internal/app', f'postgres://admin:{P1}@db.corp.internal/app'),
    ('postgres://USER:PASSWORD@db.corp.internal/app', f'postgres://USER:{P1}@db.corp.internal/app'),
    ('postgres://User:password@db.corp.internal/app', f'postgres://User:{P1}@db.corp.internal/app'),
    ('redis://:password@cache.corp.internal:6379', f'redis://:{P1}@cache.corp.internal:6379'),
    ('postgres://a@b:secret@localhost/app', f'postgres://a@b:{P1}@localhost/app'),
    ('postgres://user:password:more@db.corp.internal/x', f'postgres://user:{P1}@db.corp.internal/x'),
    (
        'GET https://api.example.com/login?user=app&password=password',
        f'GET https://api.example.com/login?user=app&password={P1}',
    ),
    ('mysql --password=secret app', f'mysql --password={P1} app'),
    ('app -password=secret', f'app -password={P1}'),
    ('app --pwd=secret', f'app --pwd={P1}'),
    ('Server=localhost;Database=app;User Id=sa;Password=tiger;', f'Server=localhost;Database=app;User Id=sa;Password={P1};'),
    ('Server=localhost;User Id=user;Password=password;', f'Server=localhost;User Id=user;Password={P1};'),
    ('curl -u user:password https://localhost/api', f'curl -u user:{P1} https://localhost/api'),
    ('mysql -u root -ppassword -h localhost', f'mysql -u root -p{P1} -h localhost'),
    ('sqlcmd -S localhost -U sa -P password', f'sqlcmd -S localhost -U sa -P {P1}'),
    (
        'postgres://root:root@db.corp.internal/app\nlog in as root',
        f'postgres://{P1}:{P1}@db.corp.internal/app\nlog in as {P1}',
    ),
    (
        'git clone https://token:token@git.corp.internal/repo.git\nThe token is read.',
        f'git clone https://token:{P1}@git.corp.internal/repo.git\nThe token is read.',
    ),
    (
        'mysql --password=secret app; DATABASE_URL=postgres://app:secret@localhost/app',
        f'mysql --password={P1} app; DATABASE_URL=postgres://app:{P1}@localhost/app',
    ),
    (
        'amqp://guest:guest@localhost:5672//;amqp://guest:guest@mq.corp.internal:5672//',
        f'amqp://{P1}:{P1}@localhost:5672//;amqp://{P1}:{P1}@mq.corp.internal:5672//',
    ),
    (
        'mysql --password=pwd app\nDATABASE_URL=postgres://app:pwd@localhost/app',
        f'mysql --password={P1} app\nDATABASE_URL=postgres://app:pwd@localhost/app',
    ),
]


def redacted_twice(redactor: Redactor, text: str) -> str:
    """Redact a text and check that a second call changes nothing.

    Returns:
        The redacted text.
    """
    once = redactor.redact(text)
    assert redactor.redact(once) == once
    return once


@pytest.mark.parametrize('text', LEFT)
def test_an_example_password_in_a_url_comes_back_as_written(text: str) -> None:
    assert redacted_twice(Redactor(default_rules()), text) == text


@pytest.mark.parametrize(('text', 'expected'), REPLACED)
def test_every_other_credential_stays_replaced(text: str, expected: str) -> None:
    assert redacted_twice(Redactor(default_rules()), text) == expected


@pytest.mark.parametrize('word', sorted(DEFAULT_URL_EXAMPLE_WORDS))
def test_each_default_word_is_left_at_localhost_and_replaced_at_another_host(word: str) -> None:
    redactor = Redactor(default_rules())
    local = f'postgres://app:{word}@localhost/app'
    other = f'postgres://app:{word}@db.corp.internal/app'

    assert redacted_twice(redactor, local) == local
    assert f':{word}@' not in redacted_twice(redactor, other)


@pytest.mark.parametrize('user', sorted(DEFAULT_URL_TEMPLATE_USERS))
@pytest.mark.parametrize('password', sorted(DEFAULT_URL_TEMPLATE_PASSWORDS))
def test_each_template_pair_is_left_at_any_host(user: str, password: str) -> None:
    text = f'amqp://{user}:{password}@mq.corp.internal/vhost'

    assert redacted_twice(Redactor(default_rules()), text) == text


EXTENDED = {
    'url_example_words': DEFAULT_URL_EXAMPLE_WORDS | {'changeit'},
    'url_template_users': DEFAULT_URL_TEMPLATE_USERS | {'dbuser'},
    'url_template_passwords': DEFAULT_URL_TEMPLATE_PASSWORDS | {'letmein'},
}


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('postgres://app:changeit@localhost/app', 'postgres://app:changeit@localhost/app'),
        ('postgres://dbuser:password@db.corp.internal/app', 'postgres://dbuser:password@db.corp.internal/app'),
        ('postgres://user:letmein@db.corp.internal/app', 'postgres://user:letmein@db.corp.internal/app'),
        ('postgres://app:changeit@db.corp.internal/app', f'postgres://app:{P1}@db.corp.internal/app'),
        ('postgres://user:hunter2@db.corp.internal/app', f'postgres://user:{P1}@db.corp.internal/app'),
        ('postgres://app:letmein@localhost/app', f'postgres://app:{P1}@localhost/app'),
    ],
)
def test_the_lists_a_caller_extends_are_read(text: str, expected: str) -> None:
    redactor = Redactor(
        default_rules(
            url_example_words=EXTENDED['url_example_words'],
            url_template_users=EXTENDED['url_template_users'],
            url_template_passwords=EXTENDED['url_template_passwords'],
        ),
        url_example_words=EXTENDED['url_example_words'],
        url_template_users=EXTENDED['url_template_users'],
        url_template_passwords=EXTENDED['url_template_passwords'],
    )

    assert redacted_twice(redactor, text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('postgres://app:secret@localhost/app', f'postgres://app:{P1}@localhost/app'),
        ('postgres://user:password@db.corp.internal/app', f'postgres://user:{P1}@db.corp.internal/app'),
        ('mysql://admin:admin@localhost/a', 'mysql://admin:admin@localhost/a'),
    ],
)
def test_empty_lists_turn_their_readings_off_and_leave_the_repeated_user_name(text: str, expected: str) -> None:
    redactor = Redactor(
        default_rules(url_example_words=[], url_template_users=[], url_template_passwords=[]),
        url_example_words=[],
        url_template_users=[],
        url_template_passwords=[],
    )

    assert redacted_twice(redactor, text) == expected


def test_a_stage_with_other_words_than_the_redactor_is_refused() -> None:
    message = "the stage 'url-credentials' leaves other URL example words than the redactor"
    with pytest.raises(ConfigurationError, match=message):
        Redactor(default_rules(url_example_words=['changeit']))
    with pytest.raises(ConfigurationError, match=message):
        Redactor(default_rules(), url_example_words=['changeit'])


@pytest.mark.parametrize(
    ('build', 'message'),
    [
        (lambda: default_rules(url_example_words='changeit'), 'url_example_words must be a collection of strings'),
        (lambda: default_rules(url_example_words=['a b']), 'url_example_words entries must be non-empty strings'),
        (lambda: default_rules(url_template_users=['a:b']), 'url_template_users entries must be non-empty strings'),
        (lambda: Allowlist(url_example_words='changeit'), 'url_example_words must be a collection of strings'),
        (lambda: Allowlist(url_template_users=['a:b']), 'url_template_users entries must be non-empty strings'),
        (lambda: Allowlist(url_template_passwords=['a@b']), 'url_template_passwords entries must be non-empty strings'),
        (lambda: UrlCredentials(url_template_passwords='letmein'), 'url_template_passwords must be a collection of strings'),
    ],
    ids=[
        'single string',
        'blank',
        'colon in a user',
        'allowlist single string',
        'allowlist colon in a user',
        'allowlist at sign in a password',
        'stage single string',
    ],
)
def test_a_malformed_list_is_refused(build: Callable[[], object], message: str) -> None:
    with pytest.raises(ConfigurationError, match=message):
        build()


def password_finding(text: str, value: str) -> Span:
    start = text.index(f':{value}@') + 1
    return Span(start, start + len(value), Kind.PASSWORD)


@pytest.mark.parametrize(
    ('text', 'value', 'expected'),
    [
        ('postgres://app:password@localhost/app', 'password', 'postgres://app:password@localhost/app'),
        ('postgres://user:password@db.corp.internal/app', 'password', 'postgres://user:password@db.corp.internal/app'),
        ('postgres://app:sunflowers@localhost/app', 'sunflowers', f'postgres://app:{P1}@localhost/app'),
        ('postgres://app:password@db.corp.internal/app', 'password', f'postgres://app:{P1}@db.corp.internal/app'),
        ('mysql://ADMIN:ADMIN@localhost/a', 'ADMIN', f'mysql://{P1}:{P1}@localhost/a'),
        (
            'DB_PASSWORD_URL=postgres://user:password@localhost/db',
            'password',
            f'DB_PASSWORD_URL=postgres://user:{P1}@localhost/db',
        ),
        ('url=postgres://user:password@localhost/db', 'password', 'url=postgres://user:password@localhost/db'),
    ],
)
def test_a_model_finding_on_an_example_password_is_cut_and_one_on_a_credential_stands(
    text: str, value: str, expected: str
) -> None:
    model = FakeStage('model', spans=[password_finding(text, value)])

    assert Redactor([veto(widen(model), by=Allowlist())]).redact(text) == expected


@pytest.mark.parametrize(
    'text', ['postgres://app:password@localhost/app', 'see postgres://user:password@db.corp.internal/app now']
)
def test_a_model_finding_over_the_whole_example_url_is_cut(text: str) -> None:
    start = text.index('postgres://')
    end = text.index('/app', start) + len('/app')
    model = FakeStage('model', spans=[Span(start, end, Kind.PASSWORD)])

    assert Redactor([veto(widen(model), by=Allowlist())]).redact(text) == text

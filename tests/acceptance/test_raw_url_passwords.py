"""Acceptance tests of URL passwords pasted as typed, not percent-encoded, under the default rules."""

import random

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import default_rules
from tests.helpers import check_redaction

SEED = 20261209
"""The fixed seed of every generated value in these tests."""

CONTEXTS = {
    'alone': '{url}',
    'backticks in a sentence': 'Connect with `{url}` and restart the service.',
    'own line': 'the staging database:\n{url}\nrotate it after the release',
    'assigned': 'DATABASE_URL={url}',
}


SYMBOLS = '!$%*+=~'
"""Punctuation that no host name holds."""


def generated_passwords() -> list[str]:
    """Make passwords that hold `/`, `?`, `#` or `@`, alone and together.

    Each opens with a letter, so the part before its first mark never reads as a port, and an `@`
    stands only after the first `/`, `?` or `#` of a password that holds one;
    `passwords_with_an_at_sign_before_a_mark` makes the passwords that hold one before it.

    Returns:
        The passwords.
    """
    rng = random.Random(SEED)
    alphabet = synth.ALNUM + SYMBOLS
    passwords = []
    for marks in ('/', '?', '#', '@', '/@', '?@', '#@', '/?#', '/?#@', '@@/'):
        for length in (12, 20, 32):
            characters = list(synth.random_string(rng, alphabet, length - len(marks) - 1))
            for mark in sorted(marks, key='@'.__eq__):
                first = min((at for at, character in enumerate(characters) if character in '/?#'), default=-1)
                low = first + 1 if mark == '@' else 0
                characters.insert(rng.randint(low, len(characters)), mark)
            passwords.append(rng.choice(synth.LETTERS) + ''.join(characters))
    return passwords


def first_mark(password: str) -> int:
    return min((password.index(mark) for mark in '/?#' if mark in password), default=len(password))


def passwords_with_an_at_sign_before_a_mark() -> list[str]:
    """Make passwords that hold an `@` before their first `/`, `?` or `#`.

    Each opens with a letter and holds one or two `@` before its first mark; the piece between the
    last of them and the mark holds a symbol that no host name holds, so it cannot be a host. After
    the mark come more characters, at times with more marks and `@`.

    Returns:
        The passwords.
    """
    rng = random.Random(SEED + 3)
    alphabet = synth.ALNUM + SYMBOLS
    passwords = []
    for at_signs in (1, 2):
        for mark in '/?#':
            for later in ('', '@', '/?#@'):
                for length in (4, 9, 16):
                    head = rng.choice(synth.LETTERS) + synth.random_string(rng, alphabet, rng.randint(0, 5))
                    for _ in range(at_signs - 1):
                        head += '@' + synth.random_string(rng, alphabet, rng.randint(0, 4))
                    piece = list(synth.random_string(rng, alphabet, rng.randint(0, 5)))
                    piece.insert(rng.randint(0, len(piece)), rng.choice(SYMBOLS))
                    tail = synth.random_string(rng, alphabet + later, length)
                    passwords.append(f'{head}@{"".join(piece)}{mark}{tail}')
    return passwords


def test_the_generated_passwords_hold_every_mark() -> None:
    passwords = generated_passwords()

    assert all(any(mark in password for password in passwords) for mark in '/?#@')
    assert all('@' not in password[: first_mark(password)] for password in passwords if set(password) & set('/?#'))


def test_the_generated_passwords_hold_an_at_sign_before_a_mark_that_no_host_follows() -> None:
    passwords = passwords_with_an_at_sign_before_a_mark()

    assert all(password[0] in synth.LETTERS for password in passwords)
    assert all('@' in password[: first_mark(password)] for password in passwords)
    assert all(
        set(password[password.rindex('@', 0, first_mark(password)) + 1 : first_mark(password)]) & set(SYMBOLS)
        for password in passwords
    )
    assert {password[first_mark(password)] for password in passwords} == set('/?#')
    assert any(password.count('@') > 1 for password in passwords)


@pytest.mark.parametrize('context', sorted(CONTEXTS))
def test_a_password_pasted_as_typed_is_masked_whole_and_nothing_else(context: str) -> None:
    rng = random.Random(SEED + 1)
    redactor = Redactor(default_rules())
    for password in generated_passwords():
        url, start, end = synth.make_credential_url(rng, password, percent_encode=False)
        text = CONTEXTS[context].format(url=url)

        redaction = redactor.redact_with_findings(text)

        check_redaction(text, redaction)
        expected = f'{url[:start]}[redacted password 1]{url[end:]}'
        assert redaction.text == CONTEXTS[context].format(url=expected), text
        assert redactor.redact(redaction.text) == redaction.text


@pytest.mark.parametrize('context', sorted(CONTEXTS))
def test_a_password_holding_an_at_sign_before_a_mark_that_no_host_follows_is_masked_whole(context: str) -> None:
    rng = random.Random(SEED + 4)
    redactor = Redactor(default_rules())
    for password in passwords_with_an_at_sign_before_a_mark():
        url, start, end = synth.make_credential_url(rng, password, percent_encode=False)
        text = CONTEXTS[context].format(url=url)

        redaction = redactor.redact_with_findings(text)

        check_redaction(text, redaction)
        expected = f'{url[:start]}[redacted password 1]{url[end:]}'
        assert redaction.text == CONTEXTS[context].format(url=expected), text
        assert redactor.redact(redaction.text) == redaction.text


def plain_password(rng: random.Random) -> str:
    return rng.choice(synth.LETTERS) + synth.random_string(rng, synth.ALNUM + SYMBOLS, 15)


@pytest.mark.parametrize(
    ('head', 'tail'),
    [
        ('postgresql://app:', '@h1:5432,h2:5432/orders'),
        ('https://user:', '@example.com/?email=a@b.example'),
        ('https://user:', '@example.com:8443/@scope/pkg'),
    ],
)
def test_a_password_before_a_host_list_or_an_at_sign_after_the_host_is_masked_alone(head: str, tail: str) -> None:
    rng = random.Random(SEED + 5)
    redactor = Redactor(default_rules())
    for _ in range(20):
        password = plain_password(rng)

        assert redactor.redact(head + password + tail) == f'{head}[redacted password 1]{tail}', password


def test_a_password_holding_an_at_sign_before_a_mark_ends_at_it_when_a_host_can_follow_it() -> None:
    text = 'postgresql://app:Xy7q@db2/rest@db.example.com:5432/orders'

    assert Redactor(default_rules()).redact(text) == (
        'postgresql://app:[redacted password 1]@db2/rest@db.example.com:5432/orders'
    )


def test_a_password_holding_an_at_sign_before_a_mark_ends_there_when_no_later_at_sign_a_host_follows() -> None:
    text = 'postgresql://app:Xy7q@!q/w@h1:5432,h2:5432/orders'

    assert Redactor(default_rules()).redact(text) == ('postgresql://app:[redacted password 1]@!q/w@h1:5432,h2:5432/orders')


@pytest.mark.parametrize(
    'url',
    [
        'git+ssh://git@github.com:org/repo.git@v1.2',
        'ssh://git@github.com:org/repo.git',
        'https://registry.example.com/@scope/pkg',
        'https://registry.example.com:8443/@scope/pkg',
        'https://example.com/?email=a@b.example',
        'https://example.com:8080?email=a@b.example',
        'https://app.example.com/#/@me',
        'http://localhost:3000/#/@me',
        'http://[::1]/@x',
        'http://[::1]:8080/path?x=a@b.example',
        's3://bucket/key@version',
        'http://mail_api:3000/send/ops@example.com',
        'http://npm_registry:4873/@scope/pkg',
        'https://\u0441\u0430\u0439\u0442.\u0440\u0444:8080/u/ivan@example.org',
    ],
)
def test_an_ordinary_url_with_an_at_sign_after_its_host_gets_no_finding(url: str) -> None:
    redactor = Redactor(default_rules())

    assert redactor.find(f'see {url} for details') == ()


@pytest.mark.parametrize('host', ['db_primary', '\u0431\u0434.example.com'])
def test_a_password_pasted_as_typed_before_a_host_name_with_an_underscore_or_letters_beyond_ascii_is_masked_whole(
    host: str,
) -> None:
    redactor = Redactor(default_rules())
    for password in generated_passwords():
        head, tail = 'DATABASE_URL=postgresql://app:', f'@{host}:5432/orders'

        assert redactor.redact(head + password + tail) == f'{head}[redacted password 1]{tail}', password


def test_a_password_holding_an_at_sign_after_a_host_name_with_an_underscore_is_masked_alone() -> None:
    rng = random.Random(SEED + 2)
    password = synth.random_string(rng, synth.ALNUM, 6) + '@' + synth.random_string(rng, synth.ALNUM, 9)
    head, tail = 'jdbc:sqlserver://db_primary:1433;databaseName=orders;user=app;password=', ';encrypt=true'

    assert Redactor(default_rules()).redact(head + password + tail) == f'{head}[redacted password 1]{tail}'


URL_LISTS = [
    'amqp://user:{0}@host1:5672,amqp://user:{1}@host2:5672',
    "broker_url = 'amqp://u:{0}@h1:5672//;amqp://u:{1}@h2:5672//'",
    'amqp://user:{0}@host1:5672,amqp://user:{1}@host2:5672,amqp://user:{2}@host3:5672',
    'REDIS_URLS=redis://:{0}@h1:6379/0,redis://:{1}@h2:6379/0',
    'REDIS_URLS=redis://:{0}@h1:6379,redis://:{1}@h2:6379',
    'servers=nats://user:{0}@n1:4222,nats://user:{1}@n2:4222',
    'hosts: [https://u:{0}@h1:9200,https://u:{1}@h2:9200]',
    'redis://:{0}@h1:6379/0?ssl=true,redis://:{1}@h2:6379/0',
    "broker_url = 'rediss://:{0}@h1:6380/0?ssl_cert_reqs=required;rediss://:{1}@h2:6380/0?ssl_cert_reqs=required'",
    'amqp://u:{0}@h1/v#x,amqp://u:{1}@h2/v?heartbeat=30;amqp://u:{2}@h3/v',
]
"""Tokens that hold a list of URLs joined by `,` or `;`, in the forms brokers and clients document."""


def redacted_list(template: str) -> str:
    return template.format(*(f'[redacted password {number}]' for number in range(1, 4)))


@pytest.mark.parametrize('template', URL_LISTS)
def test_every_password_of_a_list_of_urls_is_masked_and_nothing_else(template: str) -> None:
    rng = random.Random(SEED + 6)
    redactor = Redactor(default_rules())
    for _ in range(20):
        text = template.format(*(plain_password(rng) for _ in range(3)))

        redaction = redactor.redact_with_findings(text)

        check_redaction(text, redaction)
        assert redaction.text == redacted_list(template), text
        assert redactor.redact(redaction.text) == redaction.text


@pytest.mark.parametrize(
    'template',
    [
        'amqp://user:{0}@host1:5672,amqp://user:{1}@host2:5672',
        'amqp://u:{0}@h1:5672//;amqp://u:{1}@h2:5672//',
        'amqp://user:{0}@h1/v?x=1,amqp://user:{1}@h2',
    ],
)
def test_a_password_pasted_as_typed_in_a_list_of_urls_is_masked_whole_in_its_own_item(template: str) -> None:
    rng = random.Random(SEED + 7)
    redactor = Redactor(default_rules())
    for raw in [*generated_passwords(), *passwords_with_an_at_sign_before_a_mark()]:
        for passwords in ((raw, plain_password(rng)), (plain_password(rng), raw)):
            text = template.format(*passwords)

            assert redactor.redact(text) == redacted_list(template), text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (
            'amqp://user:p/w@host1:5672,amqp://user:Q2w8kLm4@host2:5672',
            'amqp://user:[redacted password 1]@host1:5672,amqp://user:[redacted password 2]@host2:5672',
        ),
        (
            'amqp://user:p/w@h1/v?x=1,amqp://user:Q2w8kLm4@h2',
            'amqp://user:[redacted password 1]@h1/v?x=1,amqp://user:[redacted password 2]@h2',
        ),
    ],
)
def test_a_password_holding_a_slash_in_the_first_url_of_a_list_is_masked_alone(text: str, expected: str) -> None:
    assert Redactor(default_rules()).redact(text) == expected


@pytest.mark.parametrize(
    'template',
    [
        'mongodb://app:{0}@h1:27017,h2:27017/db?replicaSet=rs0',
        'postgresql://user:{0}@/dbname?host=/var/run/postgresql',
        'https://user:{0}@example.com/login?next=https://other.example.com/path',
        'https://user:{0}@example.com/archive/https://other.example.com/path',
        'https://user:{0}@example.com/login?a=1&next=https://other.example.com/path',
    ],
)
def test_a_host_list_or_a_url_inside_a_query_value_or_a_path_starts_no_list(template: str) -> None:
    rng = random.Random(SEED + 8)
    redactor = Redactor(default_rules())
    for _ in range(20):
        text = template.format(plain_password(rng))

        assert redactor.redact(text) == redacted_list(template), text


def test_a_password_pasted_as_typed_holding_a_parameter_after_an_at_sign_is_masked_whole() -> None:
    text = 'NAME=s://app:p/w@abc;x=1@db.example.com'

    assert Redactor(default_rules()).redact(text) == 'NAME=s://app:[redacted password 1]@db.example.com'


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('A=s://a:PW@!/x;Key=abc;B=s://c@d.example.net', 'A=s://a:[redacted password 1]@d.example.net'),
        (
            'DATABASE_URL=postgres://app:p@ss!w/rd@db.example.com/orders;Contact=a@b.example.com',
            'DATABASE_URL=postgres://app:[redacted password 1]@b.example.com',
        ),
    ],
)
def test_a_later_parameter_whose_value_holds_an_at_sign_a_host_follows_joins_a_password_pasted_as_typed(
    text: str, expected: str
) -> None:
    assert Redactor(default_rules()).redact(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('https://example.com:/a@b.example.org', 'https://example.com:[redacted password 1]@b.example.org'),
        ('mongodb://h1:27017,h2:27017/db?appName=x@y.example', 'mongodb://h1:[redacted password 1]@y.example'),
    ],
)
def test_the_cost_of_an_authority_that_cannot_be_a_host_before_a_later_at_sign_keeps_its_first_host(
    text: str, expected: str
) -> None:
    assert Redactor(default_rules()).redact(text) == expected


QUERY_LISTS = [
    (
        'https://example.com/cb?scope=a,https://x.example/y&token={T}',
        'https://example.com/cb?scope=a,https://x.example/y&token={t1}',
    ),
    (
        'https://example.com/cb?scope=a;https://x.example/y&token={T}',
        'https://example.com/cb?scope=a;https://x.example/y&token={t1}',
    ),
    (
        'https://example.com/cb?scope=a,b,https://x.example/y&access_token={T}',
        'https://example.com/cb?scope=a,b,https://x.example/y&access_token={t1}',
    ),
    (
        'https://example.com/cb#scope=a,https://x.example/y&access_token={T}',
        'https://example.com/cb#scope=a,https://x.example/y&access_token={t1}',
    ),
    (
        'https://example.com/cb?next=https://a.example.com/x,https://b.example.com/y&token={T}',
        'https://example.com/cb?next=https://a.example.com/x,https://b.example.com/y&token={t1}',
    ),
    (
        'https://example.com/cb?next=https://a.example.com/x,amqp://user:{P}@h2.example.com',
        'https://example.com/cb?next=https://a.example.com/x,amqp://user:{p1}@h2.example.com',
    ),
    (
        'https://example.com/a?api_key={T1}&cb=https://x.example/y,https://example.org/b?api_key={T2}',
        'https://example.com/a?api_key={k1}&cb=https://x.example/y,https://example.org/b?api_key={k2}',
    ),
    (
        'https://example.com/cb?next=https://a.example.com/x,https://b.example.com/y&token={T};amqp://user:{P}@h2.example.com',
        'https://example.com/cb?next=https://a.example.com/x,https://b.example.com/y&token={t1};amqp://user:{p1}@h2.example.com',
    ),
    (
        'amqp://u:{P1}@h1.example.com,https://h2.example.com/cb?scope=a,https://x.example/y&token={T}',
        'amqp://u:{p1}@h1.example.com,https://h2.example.com/cb?scope=a,https://x.example/y&token={t1}',
    ),
    (
        'urls: nats://h1.example.com:5931;mongodb://:{P1}@h2.example.com/0?x=1&scope=https://s.example.com/q;'
        'amqp://user:{P2}@h3.example.com:4001/db',
        'urls: nats://h1.example.com:5931;mongodb://:{p1}@h2.example.com/0?x=1&scope=https://s.example.com/q;'
        'amqp://user:{p2}@h3.example.com:4001/db',
    ),
    (
        'redis://:{P1}@h1.example.com/?db=https://n.example.com/d;nats://app:{P2}@h2.example.com:9195?access_token={T1}&api_key={T2}',
        'redis://:{p1}@h1.example.com/?db=https://n.example.com/d;nats://app:{p2}@h2.example.com:9195?access_token={t1}&api_key={k1}',
    ),
    (
        'amqp://user:p/w@h1/v?next=https://a.example.com/x,amqp://user:{P2}@h2/v',
        'amqp://user:{p1}@h1/v?next=https://a.example.com/x,amqp://user:{p2}@h2/v',
    ),
]
"""Tokens whose URLs carry a `,` or `;` list in a query or fragment, with what the rules leave of them."""

QUERY_LIST_FINDINGS = {
    'p1': '[redacted password 1]',
    'p2': '[redacted password 2]',
    't1': '[redacted token 1]',
    'k1': '[redacted api key 1]',
    'k2': '[redacted api key 2]',
}


@pytest.mark.parametrize(('template', 'expected'), QUERY_LISTS)
def test_every_secret_around_a_list_in_a_query_or_fragment_is_masked_and_nothing_else(template: str, expected: str) -> None:
    rng = random.Random(SEED + 10)
    redactor = Redactor(default_rules())
    for _ in range(20):
        secrets = {name: plain_password(rng) for name in ('P', 'P1', 'P2')}
        secrets |= {name: synth.random_string(rng, synth.ALNUM, 24) for name in ('T', 'T1', 'T2')}
        text = template.format(**secrets)

        redaction = redactor.redact_with_findings(text)

        check_redaction(text, redaction)
        assert redaction.text == expected.format(**QUERY_LIST_FINDINGS), text
        assert redactor.redact(redaction.text) == redaction.text


@pytest.mark.parametrize(
    ('template', 'kind'),
    [
        ('Endpoint=sb://a.example.net/,sb://b.example.net/;SharedAccessKey={0}', 'api key'),
        ('https://example.com/cb?next=https://a.example.com/x,https://b.example.com/y&token={0}', 'token'),
        ('https://example.com/cb?next=https://a.example.com/x;https://b.example.com/y&token={0}', 'token'),
    ],
)
def test_a_secret_after_a_list_of_urls_in_a_parameter_value_or_a_query_value_is_masked(template: str, kind: str) -> None:
    rng = random.Random(SEED + 9)
    redactor = Redactor(default_rules())
    for _ in range(20):
        text = template.format(synth.random_string(rng, synth.ALNUM, 24))

        assert redactor.redact(text) == template.format(f'[redacted {kind} 1]'), text


@pytest.mark.parametrize(
    ('template', 'expected'),
    [
        (
            'https://example.com/cb?scope=a,https://x.example/y;token={T}',
            'https://example.com/cb?scope=a,https://x.example/y;token={T}',
        ),
        (
            'CB=https://example.com/cb?scope=a,https://x.example/y;token={T}',
            'CB=https://example.com/cb?scope=a,https://x.example/y;token={t1}',
        ),
        (
            'amqp://u:{P1}@h1.example.com?x=1,amqp://u:{P2}@h2.example.com;token={T}',
            'amqp://u:{p1}@h1.example.com?x=1,amqp://u:{p2}@h2.example.com;token={T}',
        ),
    ],
)
def test_the_cost_of_a_semicolon_and_a_name_after_a_list_in_a_query_is_that_its_value_is_found_only_after_a_name_in_front(
    template: str, expected: str
) -> None:
    rng = random.Random(SEED + 11)
    redactor = Redactor(default_rules())
    for _ in range(20):
        secrets = {name: plain_password(rng) for name in ('P1', 'P2')}
        secrets['T'] = synth.random_string(rng, synth.ALNUM, 24)
        text = template.format(**secrets)

        redaction = redactor.redact_with_findings(text)

        check_redaction(text, redaction)
        assert redaction.text == expected.format(**secrets, **QUERY_LIST_FINDINGS), text
        assert redactor.redact(redaction.text) == redaction.text


CLOSER_AND_MARK_FRAMES = (
    'see ({url}). next',
    'see ({url}), next',
    'see [{url}]. next',
    '(see {url}). Next',
    '(It is in {url}.) Next',
    'see ({url})! Next',
    'смотри ({url}). дальше',
)
"""Sentences that put a closer and a sentence mark, in either order, after a URL."""
URLS_WITHOUT_A_PATH = (
    'redis://:{0}@cache.example.com:6379',
    'amqp://app:{0}@mq.example.com:5672',
    'mongodb://app:{0}@db.example.com',
)
"""URLs that end at their host, the form in which the host meets the punctuation after the URL."""


@pytest.mark.parametrize('frame', CLOSER_AND_MARK_FRAMES)
@pytest.mark.parametrize('url', URLS_WITHOUT_A_PATH)
@pytest.mark.parametrize('mark', '#/?')
def test_a_password_pasted_as_typed_is_masked_whole_when_a_closer_and_a_mark_follow_the_host(
    frame: str, url: str, mark: str
) -> None:
    rng = random.Random(SEED + 12)
    redactor = Redactor(default_rules())
    for _ in range(10):
        password = plain_password(rng)
        password = password[:5] + mark + password[5:]
        text = frame.format(url=url.format(password))

        redaction = redactor.redact_with_findings(text)

        check_redaction(text, redaction)
        assert redaction.text == frame.format(url=url.format('[redacted password 1]')), text
        assert redactor.redact(redaction.text) == redaction.text


def test_every_password_of_a_list_of_urls_in_brackets_before_a_mark_is_masked() -> None:
    rng = random.Random(SEED + 13)
    redactor = Redactor(default_rules())
    template = 'hosts: [https://u:{0}@h1:9200,https://u:{1}@h2:9200].'
    for _ in range(20):
        text = template.format(plain_password(rng), plain_password(rng)[:6] + '#' + plain_password(rng)[:6])

        assert redactor.redact(text) == redacted_list(template), text

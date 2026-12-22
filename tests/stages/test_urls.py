"""Tests of the URL reading: where a URL starts, the items of a list of URLs in one token and the components of one URL."""

import time

import pytest

from secret_redactor._intervals import Interval
from secret_redactor.stages._text import TextView
from secret_redactor.stages._urls import Parameter
from secret_redactor.stages._urls import find_url
from secret_redactor.stages._urls import jdbc_prefixes
from secret_redactor.stages._urls import parse_url
from secret_redactor.stages._urls import starts_url

PLACEHOLDER = '[redacted password 1]'


def texts(text: str, intervals: list[Interval] | tuple[Interval, ...]) -> list[str]:
    return [text[start:end] for start, end in intervals]


# URL finding and parsing


def test_find_url_returns_the_start_of_the_scheme() -> None:
    text = 'jdbc:postgresql://example.com/db'

    assert find_url(text, 0, len(text)) == text.index('postgresql')


def test_find_url_skips_a_separator_without_a_scheme() -> None:
    text = '1+2:// x-://y ://z https://example.com'

    assert find_url(text, 0, len(text)) == text.index('x-://')
    assert find_url(text, text.index('y'), len(text)) == text.index('https')


def test_find_url_finds_nothing_without_a_separator() -> None:
    assert find_url('example.com/path', 0, 16) is None


def test_find_url_stays_inside_its_range() -> None:
    text = 'https://example.com'

    assert find_url(text, 1, len(text)) == 1
    assert find_url(text, 0, 7) is None


def test_starts_url() -> None:
    assert starts_url('git+ssh://example.org', 0, 21)
    assert not starts_url('x git+ssh://example.org', 0, 23)
    assert not starts_url('1http://example.org', 0, 19)
    assert starts_url('jdbc:postgresql://example.org', 0, 29)
    assert starts_url('jdbc:jtds:sqlserver://example.org', 0, 34)
    assert not starts_url('jdbc:1x://example.org', 0, 21)


def test_parse_url_with_every_component() -> None:
    text = 'https://alice:p@ss:w0rd@example.com:8443/api/v1/?token=abc&q=1#access_token=def&state=x'
    url = parse_url(text, 0, len(text))

    assert (url.start, url.end) == (0, len(text))
    assert texts(text, [url.scheme]) == ['https']
    assert url.user is not None
    assert url.password is not None
    assert texts(text, [url.user, url.password]) == ['alice', 'p@ss:w0rd']
    assert url.host is not None
    assert url.port is not None
    assert texts(text, [url.host, url.port]) == ['example.com', '8443']
    assert texts(text, url.path) == ['api', 'v1']
    assert [parameter_texts(text, parameter) for parameter in url.query] == [('token', 'abc'), ('q', '1')]
    assert [parameter_texts(text, parameter) for parameter in url.fragment_parameters] == [
        ('access_token', 'def'),
        ('state', 'x'),
    ]


def parameter_texts(text: str, parameter: Parameter) -> tuple[str, str | None]:
    name = text[parameter.name[0] : parameter.name[1]]
    if parameter.value is None:
        return name, None
    return name, text[parameter.value[0] : parameter.value[1]]


def test_parse_url_with_only_a_host() -> None:
    text = 'https://example.com'
    url = parse_url(text, 0, len(text))

    assert url.host is not None
    assert texts(text, [url.host]) == ['example.com']
    assert (url.user, url.password, url.port) == (None, None, None)
    assert (url.path, url.query, url.fragment_parameters) == ((), (), ())


def test_parse_url_password_without_a_user() -> None:
    text = 'redis://:Xy7!mQ2@example.com:6379'
    url = parse_url(text, 0, len(text))

    assert url.user is None
    assert url.password is not None
    assert texts(text, [url.password]) == ['Xy7!mQ2']


@pytest.mark.parametrize(
    ('text', 'password', 'host', 'port', 'path'),
    [
        ('redis://:Xy7#mQ2@example.com', 'Xy7#mQ2', 'example.com', None, []),
        ('postgresql://app:Xy/7?Q#2@db.example.com:5432/orders', 'Xy/7?Q#2', 'db.example.com', '5432', ['orders']),
        ('postgresql://app:Xy/7@Q@2@db.example.com:5432/orders', 'Xy/7@Q@2', 'db.example.com', '5432', ['orders']),
        ('mysql://app:a?b@[::1]:3306', 'a?b', '[::1]', '3306', []),
        ('mysql://app:a#b@db.example.com?ssl=true', 'a#b', 'db.example.com', None, []),
        ('mysql://app:a/b@db.example.com;user=x', 'a/b', 'db.example.com', None, []),
        ('mysql://app:a/b@db.example.com/orders?note=@!x', 'a/b', 'db.example.com', None, ['orders']),
        ('postgresql://app:Xy/7?Q#2@db_primary:5432/orders', 'Xy/7?Q#2', 'db_primary', '5432', ['orders']),
        ('postgresql://app:a/b@\u0431\u0434.example.com/orders', 'a/b', '\u0431\u0434.example.com', None, ['orders']),
        ('postgresql://app:Xy@7!q/w@db.example.com:5432/orders', 'Xy@7!q/w', 'db.example.com', '5432', ['orders']),
        ('redis://:a@b@!c#d@[::1]:6379', 'a@b@!c#d', '[::1]', '6379', []),
        ('mysql://app:a@!b?c@db_primary/orders?ssl=true', 'a@!b?c', 'db_primary', None, ['orders']),
    ],
)
def test_a_password_pasted_as_typed_is_read_whole_when_the_authority_cannot_be_a_host(
    text: str, password: str, host: str, port: str | None, path: list[str]
) -> None:
    url = parse_url(text, 0, len(text))

    assert (None if url.user is None else texts(text, [url.user])[0]) == (None if text.startswith('redis') else 'app')
    assert url.password is not None
    assert url.host is not None
    assert texts(text, [url.password, url.host]) == [password, host]
    assert (None if url.port is None else texts(text, [url.port])[0]) == port
    assert texts(text, url.path) == path


@pytest.mark.parametrize(
    'text',
    [
        'https://registry.example.com/@scope/pkg',
        'https://registry.example.com:8443/@scope/pkg',
        'https://example.com/?email=a@b.example',
        'https://example.com:8080?email=a@b.example',
        'https://app.example.com/#/@me',
        'http://localhost:3000/#/@me',
        'http://[::1]/@x',
        'http://[::1]:8080/path?x=a@b.example',
        's3://bucket/key@version',
        'file:///home/user@host.example',
        'http://mail_api:3000/send/ops@example.com',
        'http://npm_registry:4873/@scope/pkg',
        'https://\u0441\u0430\u0439\u0442.\u0440\u0444/u/ivan@example.org',
        'https://\u0441\u0430\u0439\u0442.\u0440\u0444:8080/u/ivan@example.org',
    ],
)
def test_an_authority_that_can_be_a_host_keeps_the_standard_reading(text: str) -> None:
    url = parse_url(text, 0, len(text))
    authority_end = min(found for mark in '/?#' if (found := text.find(mark, text.index('://') + 3)) >= 0)
    host_text = text[text.index('://') + 3 : authority_end]

    assert (url.user, url.password) == (None, None)
    assert ':'.join(texts(text, [part for part in (url.host, url.port) if part is not None])) == host_text


@pytest.mark.parametrize(
    ('text', 'host', 'port'),
    [
        ('postgresql://app:123/ab@db.example.com:5432/orders', 'app', '123'),
        ('postgresql://app:/ab@db.example.com/orders', 'db.example.com', None),
        ('postgresql://app:9;gx=T7u@db.example.com:5432/orders', 'app', '9'),
    ],
)
def test_the_costs_of_reading_a_password_pasted_as_typed(text: str, host: str, port: str | None) -> None:
    url = parse_url(text, 0, len(text))

    assert url.host is not None
    assert texts(text, [url.host]) == [host]
    assert (None if url.port is None else texts(text, [url.port])[0]) == port


@pytest.mark.parametrize(
    ('text', 'password', 'host', 'path'),
    [
        ('postgresql://app:Xy7@db2/rest@db.example.com:5432/orders', 'Xy7', 'db2', ['rest@db.example.com:5432', 'orders']),
        ('postgresql://app:Xy7@!q/w@h1:5432,h2:5432/orders', 'Xy7', '!q', ['w@h1:5432,h2:5432', 'orders']),
    ],
)
def test_the_costs_of_reading_a_password_holding_an_at_sign_before_a_mark(
    text: str, password: str, host: str, path: list[str]
) -> None:
    url = parse_url(text, 0, len(text))

    assert url.password is not None
    assert url.host is not None
    assert texts(text, [url.password, url.host]) == [password, host]
    assert texts(text, url.path) == path


def test_a_userinfo_without_a_password_keeps_the_standard_reading() -> None:
    text = 'git+ssh://git@github.com:org/repo.git@v1.2'
    url = parse_url(text, 0, len(text))

    assert url.user is not None
    assert url.host is not None
    assert texts(text, [url.user, url.host]) == ['git', 'github.com:org']
    assert url.password is None
    assert texts(text, url.path) == ['repo.git@v1.2']


def test_parse_url_user_without_a_password() -> None:
    text = 'ssh://git@example.com/repo'
    url = parse_url(text, 0, len(text))

    assert url.user is not None
    assert texts(text, [url.user]) == ['git']
    assert url.password is None


def test_userinfo_runs_to_the_last_at_sign_before_the_path() -> None:
    text = 'https://bob:a@b@example.com/x@y'
    url = parse_url(text, 0, len(text))

    assert url.password is not None
    assert url.host is not None
    assert texts(text, [url.password, url.host]) == ['a@b', 'example.com']


def test_parse_url_bracketed_host_with_port() -> None:
    text = 'postgres://[::1]:5432/db'
    url = parse_url(text, 0, len(text))

    assert url.host is not None
    assert url.port is not None
    assert texts(text, [url.host, url.port]) == ['[::1]', '5432']


def test_parse_url_bracketed_host_without_port() -> None:
    text = 'postgres://[::1]/db'
    url = parse_url(text, 0, len(text))

    assert url.host is not None
    assert texts(text, [url.host]) == ['[::1]']
    assert url.port is None


def test_non_numeric_port_stays_part_of_the_host() -> None:
    text = 'https://example.com:abc/x'
    url = parse_url(text, 0, len(text))

    assert url.host is not None
    assert texts(text, [url.host]) == ['example.com:abc']
    assert url.port is None


def test_path_segments_skip_empty_ones() -> None:
    text = 'https://example.com//a///b/'
    url = parse_url(text, 0, len(text))

    assert texts(text, url.path) == ['a', 'b']


def test_query_value_keeps_ampersand_not_followed_by_a_parameter() -> None:
    text = 'https://example.com/?password=p&ss;w0rd&&x&next=1;b=2'
    url = parse_url(text, 0, len(text))

    assert [parameter_texts(text, parameter) for parameter in url.query] == [
        ('password', 'p&ss;w0rd&&x'),
        ('next', '1'),
        ('b', '2'),
    ]


def test_query_parameter_without_equals_sign_has_no_value() -> None:
    text = 'https://example.com/?flag'
    url = parse_url(text, 0, len(text))

    assert [parameter_texts(text, parameter) for parameter in url.query] == [('flag', None)]


def test_query_parameter_with_empty_value_has_no_value() -> None:
    text = 'https://example.com/?token=&a=1'
    url = parse_url(text, 0, len(text))

    assert [parameter_texts(text, parameter) for parameter in url.query] == [('token', None), ('a', '1')]


def test_empty_query_and_fragment_hold_no_parameters() -> None:
    text = 'https://example.com/?#'
    url = parse_url(text, 0, len(text))

    assert (url.query, url.fragment_parameters) == ((), ())


def test_fragment_without_parameters_is_one_name() -> None:
    text = 'https://example.com/page#section-2'
    url = parse_url(text, 0, len(text))

    assert [parameter_texts(text, parameter) for parameter in url.fragment_parameters] == [('section-2', None)]


def test_query_without_path() -> None:
    text = 'https://example.com?key=v#f'
    url = parse_url(text, 0, len(text))

    assert url.host is not None
    assert texts(text, [url.host]) == ['example.com']
    assert url.path == ()
    assert [parameter_texts(text, parameter) for parameter in url.query] == [('key', 'v')]


def test_connection_parameters_after_the_port_leave_host_and_port_intact() -> None:
    text = 'jdbc:sqlserver://db:1433;user=app;password=Xy7;w&x;encrypt=true'
    url = parse_url(text, text.index('sqlserver'), len(text))

    assert url.host is not None
    assert url.port is not None
    assert texts(text, [url.host, url.port]) == ['db', '1433']
    assert url.path == ()
    assert [parameter_texts(text, parameter) for parameter in url.parameters] == [
        ('user', 'app'),
        ('password', 'Xy7;w&x'),
        ('encrypt', 'true'),
    ]


def test_connection_parameters_after_a_path_segment() -> None:
    text = 'jdbc:jtds:sqlserver://db:1433/main;user=app;password=Xy7?q=1'
    url = parse_url(text, text.index('sqlserver'), len(text))

    assert texts(text, url.path) == ['main']
    assert [parameter_texts(text, parameter) for parameter in url.parameters] == [('user', 'app'), ('password', 'Xy7')]
    assert [parameter_texts(text, parameter) for parameter in url.query] == [('q', '1')]


def test_connection_parameters_with_an_empty_authority() -> None:
    text = 'jdbc:sqlserver://;serverName=db;password=Xy7'
    url = parse_url(text, text.index('sqlserver'), len(text))

    assert url.host is None
    assert [parameter_texts(text, parameter) for parameter in url.parameters] == [('serverName', 'db'), ('password', 'Xy7')]


def test_a_semicolon_inside_the_userinfo_starts_no_parameters() -> None:
    text = 'https://alice:p;w=1@example.com/x;y'
    url = parse_url(text, 0, len(text))

    assert url.password is not None
    assert url.host is not None
    assert texts(text, [url.password, url.host]) == ['p;w=1', 'example.com']
    assert texts(text, url.path) == ['x;y']
    assert url.parameters == ()


def test_url_with_empty_authority_has_no_host() -> None:
    text = 'file:///etc/hosts'
    url = parse_url(text, 0, len(text))

    assert url.host is None
    assert texts(text, url.path) == ['etc', 'hosts']


# URLs of a text


def test_urls_of_a_text_run_to_the_end_of_their_piece() -> None:
    text = 'see [docs](https://example.com/a) or <https://example.org/b> and https://example.net/c).'
    view = TextView(text)

    assert [text[url.start : url.end] for url in view.urls] == [
        'https://example.com/a',
        'https://example.org/b>',
        'https://example.net/c).',
    ]


def test_url_ends_at_a_placeholder() -> None:
    text = f'https://bob:{PLACEHOLDER}@example.com/x'
    view = TextView(text)

    assert [text[url.start : url.end] for url in view.urls] == ['https://bob:']
    assert view.urls[0].password is None


def test_url_inside_an_assignment_value_is_found() -> None:
    text = 'DATABASE_URL=postgres://app:Xy7@example.com/main'
    view = TextView(text)

    assert [text[url.start : url.end] for url in view.urls] == ['postgres://app:Xy7@example.com/main']


def test_url_lookup_by_offset() -> None:
    text = 'a https://example.com/x b'
    view = TextView(text)

    assert view.url_containing(text.index('example')) is view.urls[0]
    assert view.url_containing(0) is None
    assert view.url_containing(len(text) - 1) is None
    assert view.url_containing(view.urls[0].end - 1) is view.urls[0]
    assert view.url_containing(view.urls[0].end) is None


@pytest.mark.parametrize(
    ('text', 'start'),
    [
        ('jdbc:sqlserver://db.example.com:1433;user=app;password=Xy7@c9Q2kL', 5),
        ('jdbc:jtds:sqlserver://db.example.com:1433;user=app;password=Xy7@c9Q2kL', 10),
        ('JDBC:sqlserver://db.example.com:1433;user=app;password=Xy7@c9Q2kL', 5),
        ('jdbc:sqlserver://db.example.com:1433;user=app;password=Xy7@c9Q2kL', 0),
        ('jdbc:sqlserver://db.example.com:1433;user=app;password=Xy/7@c9Q2kL.example.net', 5),
        ('redis://db.example.com:6380;password=Xy7@c9Q2kL', 0),
        ('sqlserver://db.example.com;password=Xy/7@c9Q2kL.example.net', 0),
    ],
)
def test_an_at_sign_in_the_parameters_after_a_host_is_no_userinfo(text: str, start: int) -> None:
    url = parse_url(text, start, len(text))

    assert (url.user, url.password) == (None, None)
    assert url.host is not None
    assert texts(text, [url.host]) == ['db.example.com']


def test_an_at_sign_in_the_parameters_after_a_host_name_with_an_underscore_is_no_userinfo() -> None:
    text = 'jdbc:sqlserver://db_primary:1433;user=app;password=Xy7@c9Q2kL;encrypt=true'
    url = parse_url(text, 5, len(text))

    assert (url.user, url.password) == (None, None)
    assert url.host is not None
    assert url.port is not None
    assert texts(text, [url.host, url.port]) == ['db_primary', '1433']


# Lists of URLs in one token


def url_parts(text: str) -> list[tuple[str | None, ...]]:
    def part(interval: Interval | None) -> str | None:
        return None if interval is None else text[slice(*interval)]

    return [
        (text[url.start : url.end], part(url.user), part(url.password), part(url.host), part(url.port))
        for url in TextView(text).urls
    ]


def test_a_comma_that_a_url_start_follows_ends_the_url_before_it() -> None:
    text = 'amqp://user:Xy7@host1:5672,amqp://user:Q2w@host2:5672,amqp://:Zr4@host3'

    assert url_parts(text) == [
        ('amqp://user:Xy7@host1:5672', 'user', 'Xy7', 'host1', '5672'),
        ('amqp://user:Q2w@host2:5672', 'user', 'Q2w', 'host2', '5672'),
        ('amqp://:Zr4@host3', None, 'Zr4', 'host3', None),
    ]


def test_a_semicolon_that_a_url_start_follows_ends_the_url_before_it() -> None:
    text = "broker_url = 'amqp://u:Xy7@h1:5672//;amqp://u:Q2w@h2:5672//'"

    assert url_parts(text) == [
        ('amqp://u:Xy7@h1:5672//', 'u', 'Xy7', 'h1', '5672'),
        ('amqp://u:Q2w@h2:5672//', 'u', 'Q2w', 'h2', '5672'),
    ]


def test_a_url_with_scheme_prefixes_starts_a_list_item() -> None:
    text = 'jdbc:postgresql://a:Xy7@h1:5432/db,jdbc:postgresql://b:Q2w@h2:5432/db'

    assert url_parts(text) == [
        ('postgresql://a:Xy7@h1:5432/db', 'a', 'Xy7', 'h1', '5432'),
        ('postgresql://b:Q2w@h2:5432/db', 'b', 'Q2w', 'h2', '5432'),
    ]


def test_each_url_of_a_list_reads_its_password_pasted_as_typed_by_itself() -> None:
    text = 'amqp://user:p/w@host1:5672,amqp://user:a@!b/c@host2:5672;amqp://user:Q2w@host3:5672'

    assert url_parts(text) == [
        ('amqp://user:p/w@host1:5672', 'user', 'p/w', 'host1', '5672'),
        ('amqp://user:a@!b/c@host2:5672', 'user', 'a@!b/c', 'host2', '5672'),
        ('amqp://user:Q2w@host3:5672', 'user', 'Q2w', 'host3', '5672'),
    ]


@pytest.mark.parametrize(
    'text',
    [
        'mongodb://app:Xy7@h1:27017,h2:27017/db?replicaSet=rs0',
        'https://example.com/login?next=https://other.example.com/path',
        'https://example.com/login?a=1&next=https://other.example.com/path',
        'https://example.com/archive/https://other.example.com/path',
        'https://example.com/a|https://example.org/b',
        'https://example.com/a,b;c=https://example.org/d',
        'mysql://app:Xy7@db.example.com;password=Q2w',
    ],
)
def test_a_url_after_any_other_separator_stays_part_of_the_url_around_it(text: str) -> None:
    assert [part[0] for part in url_parts(text)] == [text]


@pytest.mark.parametrize(
    'text',
    [
        'https://example.com/cb?next=https://a.example.com/x,https://b.example.com/y&token=Zr4',
        'https://example.com/cb#next=https://a.example.com/x;https://b.example.com/y&token=Zr4',
        'https://example.com/cb?scope=a,https://x.example/y&token=Zr4',
        'https://example.com/cb?scope=a,b;https://x.example/y,https://z.example/w&token=Zr4&state=s',
        'https://example.com/cb?scope=a,https://x.example/y?n=1,https://z.example/w&token=Zr4',
    ],
)
def test_a_separator_in_a_query_or_fragment_that_a_later_parameter_continues_ends_no_list_item(text: str) -> None:
    assert [part[0] for part in url_parts(text)] == [text]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (
            'redis://:Xy7@h1:6379/0?ssl=true,redis://:Q2w@h2:6379/0',
            [
                ('redis://:Xy7@h1:6379/0?ssl=true', None, 'Xy7', 'h1', '6379'),
                ('redis://:Q2w@h2:6379/0', None, 'Q2w', 'h2', '6379'),
            ],
        ),
        (
            'rediss://:Xy7@h1:6380/0?ssl_cert_reqs=required;rediss://:Q2w@h2:6380/0?ssl_cert_reqs=required',
            [
                ('rediss://:Xy7@h1:6380/0?ssl_cert_reqs=required', None, 'Xy7', 'h1', '6380'),
                ('rediss://:Q2w@h2:6380/0?ssl_cert_reqs=required', None, 'Q2w', 'h2', '6380'),
            ],
        ),
        (
            'amqp://user:p/w@h1/v?x=1,amqp://user:Q2w@h2',
            [
                ('amqp://user:p/w@h1/v?x=1', 'user', 'p/w', 'h1', None),
                ('amqp://user:Q2w@h2', 'user', 'Q2w', 'h2', None),
            ],
        ),
        (
            'https://u:Xy7@h1/a#x,https://u:Q2w@h2/b?c=d;https://u:Zr4@h3',
            [
                ('https://u:Xy7@h1/a#x', 'u', 'Xy7', 'h1', None),
                ('https://u:Q2w@h2/b?c=d', 'u', 'Q2w', 'h2', None),
                ('https://u:Zr4@h3', 'u', 'Zr4', 'h3', None),
            ],
        ),
    ],
)
def test_a_separator_after_a_query_or_fragment_that_holds_no_url_ends_the_list_item(
    text: str, expected: list[tuple[str | None, ...]]
) -> None:
    assert url_parts(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (
            'https://example.com/cb?next=https://a.example.com/x,https://b.example.com/y',
            ['https://example.com/cb?next=https://a.example.com/x', 'https://b.example.com/y'],
        ),
        (
            'https://example.com/cb?next=https://a.example.com/x,amqp://user:Q2w@h2.example.com',
            ['https://example.com/cb?next=https://a.example.com/x', 'amqp://user:Q2w@h2.example.com'],
        ),
        (
            'https://example.com/cb?next=https://a.example.com/x,https://b.example.com/y&token=Zr4;amqp://user:Q2w@h2',
            ['https://example.com/cb?next=https://a.example.com/x,https://b.example.com/y&token=Zr4', 'amqp://user:Q2w@h2'],
        ),
        (
            'https://example.com/a?k=1&cb=https://x.example/y,https://example.org/b?k=2',
            ['https://example.com/a?k=1&cb=https://x.example/y', 'https://example.org/b?k=2'],
        ),
        (
            'https://example.com/cb?scope=a,https://x.example/y?n=1&token=Zr4',
            ['https://example.com/cb?scope=a', 'https://x.example/y?n=1&token=Zr4'],
        ),
        (
            'https://example.com/cb?scope=a,https://x.example/y#n&token=Zr4',
            ['https://example.com/cb?scope=a', 'https://x.example/y#n&token=Zr4'],
        ),
        (
            'https://example.com/cb?scope=a,https://x.example/y&state,https://z.example/w',
            ['https://example.com/cb?scope=a', 'https://x.example/y&state', 'https://z.example/w'],
        ),
        (
            'mongodb://:Xy7@h2/0?x=1&s=https://s.example.com/q;amqp://u:Q2w@h3:4001/db',
            ['mongodb://:Xy7@h2/0?x=1&s=https://s.example.com/q', 'amqp://u:Q2w@h3:4001/db'],
        ),
    ],
)
def test_a_separator_in_a_query_or_fragment_ends_the_list_item_unless_a_later_parameter_of_that_query_follows(
    text: str, expected: list[str]
) -> None:
    assert [part[0] for part in url_parts(text)] == expected


def test_the_cost_of_a_later_query_parameter_is_that_an_earlier_query_runs_on_to_it() -> None:
    text = 'redis://:Xy7@h1/0?ssl=true,redis://:Q2w@h2/0,https://h3.example.com/cb?scope=a,https://x.example/y&token=Zr4'

    assert [part[0] for part in url_parts(text)] == [text]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (
            'https://example.com/cb?scope=a,https://x.example/y;token=Zr4',
            [
                ('https://example.com/cb?scope=a', None, None, 'example.com', None),
                ('https://x.example/y;token=Zr4', None, None, 'x.example', None),
            ],
        ),
        (
            'amqp://u:Xy7@h1.example.com?x=1,amqp://u:Q2w@h2.example.com;token=Zr4',
            [
                ('amqp://u:Xy7@h1.example.com?x=1', 'u', 'Xy7', 'h1.example.com', None),
                ('amqp://u:Q2w@h2.example.com;token=Zr4', 'u', 'Q2w', 'h2.example.com', None),
            ],
        ),
    ],
)
def test_a_semicolon_and_a_parameter_name_after_a_list_in_a_query_continue_no_query(
    text: str, expected: list[tuple[str | None, ...]]
) -> None:
    assert url_parts(text) == expected


# jdbc: prefixes before a URL's scheme


def prefixes(text: str) -> list[str]:
    return texts(text, jdbc_prefixes(text, TextView(text).urls))


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('jdbc:mysql://db.example.com:3306/app?user=app', ['jdbc:']),
        ('JDBC:postgresql://db.example.com/app', ['JDBC:']),
        ('jdbc:jtds:sqlserver://db.example.com:1433/app', ['jdbc:jtds:']),
        ('jdbc:sqlserver://db.example.com:1433;user=app', ['jdbc:']),
        ('url=jdbc:postgresql://db.example.com/app', ['jdbc:']),
        ('(jdbc:mysql://db.example.com/app)', ['jdbc:']),
        (f'jdbc:mysql://app:{PLACEHOLDER}@db.example.com/app', ['jdbc:']),
        ('jdbc:' + 'a' * 34 + ':mysql://db.example.com/app', ['jdbc:' + 'a' * 34 + ':']),
        ('jdbc:h2:mem:test jdbc:mysql://db.example.com/app', ['jdbc:']),
    ],
)
def test_a_jdbc_prefix_right_before_a_scheme_is_found(text: str, expected: list[str]) -> None:
    assert prefixes(text) == expected


def test_the_last_jdbc_prefix_before_a_scheme_is_found() -> None:
    text = 'jdbc:h2:mem:test jdbc:mysql://db.example.com/app'

    assert jdbc_prefixes(text, TextView(text).urls) == [(text.rindex('jdbc:'), text.index('mysql'))]


def test_a_jdbc_prefix_is_found_at_its_offsets_after_a_letter_whose_lowercase_form_is_longer() -> None:
    text = 'İyi günler jdbc:mysql://db.example.com:3306/app'

    assert jdbc_prefixes(text, TextView(text).urls) == [(text.index('jdbc:'), text.index('mysql'))]


@pytest.mark.parametrize(
    'text',
    [
        'xjdbc:mysql://db.example.com/app',
        'a.jdbc:mysql://db.example.com/app',
        'jdbc: mysql://db.example.com/app',
        'jdbc:a:b:mysql://db.example.com/app',
        'jdbc:oracle:thin:@db.example.com:1521:orcl',
        'jdbc:' + 'a' * 35 + ':mysql://db.example.com/app',
    ],
)
def test_a_glued_spaced_doubled_or_distant_jdbc_prefix_is_none(text: str) -> None:
    assert prefixes(text) == []


def test_many_jdbc_urls_are_read_in_linear_time() -> None:
    text = '\n'.join('see jdbc:mysql://db.example.com:3306/app' for _ in range(40_000))
    urls = TextView(text).urls
    started = time.perf_counter()
    found = jdbc_prefixes(text, urls)
    assert time.perf_counter() - started < 5
    assert len(found) == 40_000

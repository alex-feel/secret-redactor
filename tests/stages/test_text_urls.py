"""Tests of how the text scanner finds URLs and splits them into components."""

from secret_redactor._intervals import Interval
from secret_redactor.stages._text import Parameter
from secret_redactor.stages._text import TextView
from secret_redactor.stages._text import find_url
from secret_redactor.stages._text import parse_url
from secret_redactor.stages._text import starts_url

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
    assert url.fragment is not None
    assert texts(text, [url.fragment]) == ['access_token=def&state=x']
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
    assert (url.user, url.password, url.port, url.fragment) == (None, None, None, None)
    assert (url.path, url.query, url.fragment_parameters) == ((), (), ())


def test_parse_url_password_without_a_user() -> None:
    text = 'redis://:Xy7!mQ2@example.com:6379'
    url = parse_url(text, 0, len(text))

    assert url.user is None
    assert url.password is not None
    assert texts(text, [url.password]) == ['Xy7!mQ2']


def test_a_number_sign_in_the_userinfo_ends_the_authority() -> None:
    text = 'redis://:Xy7#mQ2@example.com'
    url = parse_url(text, 0, len(text))

    assert url.password is None
    assert url.host is not None
    assert texts(text, [url.host]) == [':Xy7']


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

    assert (url.query, url.fragment, url.fragment_parameters) == ((), None, ())


def test_fragment_without_parameters_is_one_name() -> None:
    text = 'https://example.com/page#section-2'
    url = parse_url(text, 0, len(text))

    assert url.fragment is not None
    assert texts(text, [url.fragment]) == ['section-2']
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

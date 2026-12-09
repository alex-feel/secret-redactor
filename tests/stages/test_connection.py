"""Tests of how the rules read connection strings: parameter boundaries, URL values, positions and assignments."""

import re
import time
import tomllib
from importlib.resources import files

import pytest

from secret_redactor._types import Kind
from secret_redactor.stages._connection import _word_end
from secret_redactor.stages._connection import closing_semicolon_end
from secret_redactor.stages._connection import equals_behind_replaced_text
from secret_redactor.stages._connection import last_host_at
from secret_redactor.stages._connection import parameter_boundaries
from secret_redactor.stages._connection import starts_documented_parameter
from secret_redactor.stages._connection import url_value_end
from secret_redactor.stages._connection import userinfo_end
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import assignments
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._positions import token_components
from secret_redactor.stages._text import TextView
from secret_redactor.stages._urls import find_url

PASSWORD = 'Xy7!pw;9rd'
"""A password holding a `;` that starts no parameter."""


def boundaries(text: str) -> list[str]:
    return [text[offset : offset + 6] for offset in parameter_boundaries(text)]


def assigned(text: str) -> list[tuple[str, str]]:
    view = TextView(text)
    return [(text[slice(*item.name)], text[slice(*item.value)]) for item in assignments(view)]


def positions(text: str) -> list[tuple[str, Kind, CredentialSource]]:
    return [(text[p.start : p.end], p.kind, p.source) for p in credential_positions(TextView(text))]


def components(text: str) -> list[str]:
    return [text[start:end] for start, end in token_components(TextView(text))]


def urls(text: str) -> list[str]:
    return [text[url.start : url.end] for url in TextView(text).urls]


# parameter boundaries


def test_a_semicolon_or_ampersand_before_a_name_and_equals_sign_is_a_boundary() -> None:
    assert boundaries('a=1;b=2&c_d.e-f=3;9x=4;=5;g =6;h') == [';b=2&c', '&c_d.e']


def test_a_name_of_several_words_after_a_semicolon_starts_a_parameter() -> None:
    text = 'Data Source=db,1433;Initial Catalog=orders;User ID=app;Persist Security Info=True'

    assert boundaries(text) == [';Initi', ';User ', ';Persi']


@pytest.mark.parametrize(
    'text',
    ['a=1&b c=2', 'a=1; b=2', 'a=1;b\tc=2', 'a=1;b\nc=2', 'a=1;b c', 'password=Xy7;rd dbname=main', 'a=1;B C D E F=2'],
)
def test_a_spaced_name_needs_a_semicolon_right_before_it_and_single_spaces(text: str) -> None:
    assert parameter_boundaries(text) == []


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('cache.example.net:6380,password=x,ssl=True,abortConnect=False', [',passw', ',ssl=T', ',abort']),
        ('localhost:6379,cache2.example.net:6380,password=x,ssl=True', [',passw', ',ssl=T']),
        ('REDIS=cache.example.net:6380,password=x', [',passw']),
        ('use `10.0.0.5:6379,password=x` now', [',passw']),
    ],
)
def test_a_comma_starts_a_parameter_after_a_host_and_port(text: str, expected: list[str]) -> None:
    assert boundaries(text) == expected


@pytest.mark.parametrize(
    'text',
    ['tags=a,b=c', 'x cache.example.net,password=x', 'xcache:6380 ,password=y', 'a.b:6379x,d=e', 'host:port,password=x'],
)
def test_a_comma_elsewhere_starts_no_parameter(text: str) -> None:
    assert parameter_boundaries(text) == []


def test_comma_parameters_end_with_their_token() -> None:
    text = 'cache.example.net:6380,password=x tags=a,b=c'

    assert boundaries(text) == [',passw']


# URL values


def test_a_url_that_is_a_parameter_value_ends_where_the_next_parameter_starts() -> None:
    text = 'Endpoint=sb://ns.example.net/;SharedAccessKeyName=Root;SharedAccessKey=abc'

    assert url_value_end(text, 0, 9, len(text)) == text.index(';Shared')
    assert urls(text) == ['sb://ns.example.net/']


@pytest.mark.parametrize(
    'text',
    [
        'DATABASE_URL=postgres://app:Xy7;Ab=c9Q2@db.example.com/orders',
        'DATABASE_URL=postgres://app:Xy7;Ab=c9Q2@db.example.com',
        'DATABASE_URL=postgres://:Xy7;Ab=c9Q2@db.example.com:5432/orders;',
    ],
)
def test_a_userinfo_password_holding_a_parameter_start_stays_in_the_url(text: str) -> None:
    url = text[len('DATABASE_URL=') :].removesuffix(';')

    assert urls(text) == [url]
    assert [text[p.start : p.end] for p in credential_positions(TextView(text))] == ['Xy7;Ab=c9Q2']


def test_a_parameter_value_url_still_ends_at_the_next_parameter_after_its_userinfo() -> None:
    text = 'Endpoint=sb://user:Xy7;Ab=c9Q2@ns.example.net;SharedAccessKey=abc'

    assert url_value_end(text, 0, 9, len(text)) == text.index(';Shared')


def test_an_at_sign_in_a_parameter_after_a_host_is_no_userinfo_of_an_assigned_url() -> None:
    text = 'JDBC_URL=jdbc:sqlserver://db.example.com:1433;user=app;password=Xy7@c9Q2kL;'

    assert url_value_end(text, 0, 9, len(text)) == text.index(';user')


def test_every_url_of_a_connection_string_is_read() -> None:
    text = 'AccountName=acct;BlobEndpoint=https://acct.blob.example.net/;QueueEndpoint=https://acct.queue.example.net/;'

    assert urls(text) == ['https://acct.blob.example.net/', 'https://acct.queue.example.net/']


@pytest.mark.parametrize(
    'text',
    [
        'jdbc:sqlserver://db.example.com:1433;user=app;password=x',
        'https://example.com/a?b=1;token=x',
        'LINK=https://example.com/a?b=1;token=x',
        '=https://example.com/a;token=x',
    ],
)
def test_a_url_that_opens_its_piece_or_holds_its_semicolon_in_the_query_keeps_its_parameters(text: str) -> None:
    start = find_url(text, 0, len(text))

    assert start is not None
    assert url_value_end(text, 0, start, len(text)) == len(text)


# the closing semicolon


@pytest.mark.parametrize(
    ('text', 'end', 'kept'),
    [
        ('a=xy;', 5, 'a=xy'),
        ('a=xy; next', 5, 'a=xy'),
        ('a=xy;`', 5, 'a=xy'),
        ('a=xy;"', 5, 'a=xy'),
        ("a=xy;'", 5, 'a=xy'),
        ('a=xy;b', 6, 'a=xy;b'),
        ('a=xy;;', 5, 'a=xy;'),
        ('a=xy', 4, 'a=xy'),
        (';', 1, ''),
    ],
)
def test_a_semicolon_that_ends_the_token_closes_the_last_parameter(text: str, end: int, kept: str) -> None:
    assert text[: closing_semicolon_end(text, 0, end)] == kept


# assignments and positions in connection strings


def test_a_value_before_a_spaced_name_ends_at_its_semicolon() -> None:
    text = f'Data Source=db.example.com,1433;Initial Catalog=orders;User ID=app;Password={PASSWORD};Trust=True'

    assert assigned(text) == [
        ('Source', 'db.example.com,1433'),
        ('Catalog', 'orders'),
        ('ID', 'app'),
        ('Password', PASSWORD),
        ('Trust', 'True'),
    ]
    assert positions(text) == [(PASSWORD, Kind.PASSWORD, CredentialSource.CONNECTION_STRING)]


def test_an_at_sign_in_a_jdbc_parameter_value_is_no_userinfo() -> None:
    text = 'jdbc:sqlserver://db.example.com:1433;databaseName=orders;user=app;password=Xy7@pw9;'
    url = TextView(text).urls[0]

    assert (url.user, url.password, text[slice(*url.host or (0, 0))]) == (None, None, 'db.example.com')
    assert positions(text) == [('Xy7@pw9', Kind.PASSWORD, CredentialSource.CONNECTION_STRING)]


def test_redis_parameters_end_at_the_next_comma_parameter() -> None:
    text = 'cache.example.net:6380,password=Xy7!pw,9rd,ssl=True,abortConnect=False'

    assert assigned(text) == [
        ('password', 'Xy7!pw,9rd'),
        ('ssl', 'True'),
        ('abortConnect', 'False'),
    ]
    assert positions(text) == [('Xy7!pw,9rd', Kind.PASSWORD, CredentialSource.CONNECTION_STRING)]


def test_a_redis_password_glued_behind_a_placeholder_anchors_nothing() -> None:
    assert positions('[redacted token 1]cache.example.net:6380,password=Xy7!pw') == []


def test_the_parameters_after_a_url_value_are_assignments() -> None:
    text = 'Endpoint=sb://ns.example.net/;SharedAccessKeyName=Root;SharedAccessKey=abc+d/e=;EntityPath=orders'

    assert assigned(text) == [
        ('Endpoint', 'sb://ns.example.net/'),
        ('SharedAccessKeyName', 'Root'),
        ('SharedAccessKey', 'abc+d/e='),
        ('EntityPath', 'orders'),
    ]


def test_a_url_value_and_the_parameters_after_it_split_into_components() -> None:
    text = 'Endpoint=sb://ns.example.net/;SharedAccessKey=abc;BlobEndpoint=https://b.example.net/x;Last=1'

    assert components(text) == [
        'Endpoint',
        'sb',
        'ns.example.net',
        'SharedAccessKey',
        'abc',
        'BlobEndpoint',
        'https',
        'b.example.net',
        'x',
        'Last',
        '1',
    ]


def test_spaced_and_comma_parameters_split_into_components() -> None:
    assert components('Source=db,1433;Initial Catalog=orders') == ['Source', 'db,1433', 'Initial', 'Catalog', 'orders']
    assert components('cache.example.net:6380,password=x,ssl=True') == [
        'cache.example.net',
        '6380',
        'password',
        'x',
        'ssl',
        'True',
    ]


# documented parameter names


def test_the_documented_parameter_names_ship_as_package_data() -> None:
    data = tomllib.loads((files('secret_redactor') / 'data' / 'connection_parameters.toml').read_text(encoding='utf-8'))
    clients = data['clients']

    assert set(clients) == {
        'sql-server',
        'odbc',
        'npgsql',
        'mysqlconnector',
        'mysql-connector-net',
        'stackexchange-redis',
        'storage-account',
        'service-bus',
    }
    assert all(
        names and all(isinstance(name, str) and name == name.strip() for name in names)
        for names in (client['names'] for client in clients.values())
    )


@pytest.mark.parametrize(
    ('name', 'documented'),
    [
        ('Data Source', True),
        ('data source', True),
        ('INITIAL CATALOG', True),
        ('multipleactiveresultsets', True),
        ('application name', True),
        ('SharedAccessKey', True),
        ('abortConnect', True),
        ('Server', True),
        ('Kennwort', False),
        ('x dbname', False),
        ('Note', False),
        ('ServerX', False),
        ('data  source', False),
    ],
)
def test_a_documented_parameter_name_is_read_without_regard_to_case(name: str, documented: bool) -> None:
    text = f'a=1;{name}=2'

    assert starts_documented_parameter(text, 4) is documented
    assert not starts_documented_parameter(f'a=1;{name}', 4)


def test_a_lowercase_name_of_several_words_starts_a_parameter_when_documented() -> None:
    text = (
        'data source=db.example.com,1433;initial catalog=orders;user id=app;password=Xy7;'
        'multipleactiveresultsets=True;application name=EntityFramework'
    )

    assert boundaries(text) == [';initi', ';user ', ';passw', ';multi', ';appli']
    assert boundaries('a=1;SSL MODE=Require') == [';SSL M']


@pytest.mark.parametrize('text', ['password=Xy7;rd dbname=main', 'a=1;foo bar=2', 'a=1;user  id=2'])
def test_a_lowercase_name_of_several_words_the_data_does_not_list_starts_no_parameter(text: str) -> None:
    assert parameter_boundaries(text) == []


def test_a_value_before_a_lowercase_documented_name_ends_at_its_semicolon() -> None:
    text = f'data source=db.example.com,1433;initial catalog=orders;user id=app;password={PASSWORD};application name=x'

    assert assigned(text) == [
        ('source', 'db.example.com,1433'),
        ('catalog', 'orders'),
        ('id', 'app'),
        ('password', PASSWORD),
        ('name', 'x'),
    ]
    assert positions(text) == [(PASSWORD, Kind.PASSWORD, CredentialSource.CONNECTION_STRING)]


# passwords pasted as typed in a URL userinfo


def test_a_parameter_value_url_whose_password_holds_a_slash_ends_at_the_next_parameter() -> None:
    text = 'Endpoint=sb://user:Xy7/c#9?Q2@ns.example.net/;SharedAccessKey=abc'

    assert url_value_end(text, 0, 9, len(text)) == text.index(';Shared')
    assert positions(text) == [('Xy7/c#9?Q2', Kind.PASSWORD, CredentialSource.USERINFO)]


def test_a_query_after_a_userinfo_holding_a_question_mark_keeps_its_semicolons() -> None:
    text = 'Url=postgres://app:Xy?7;Ab=c@db.example.com/orders?a=1;b=2'

    assert urls(text) == [text[len('Url=') :]]


def test_an_at_sign_in_a_parameter_after_the_host_of_a_url_value_is_no_userinfo() -> None:
    text = 'Url=redis://cache.example.net:6380;Password=Xy7@pw9Qk2'

    assert urls(text) == ['redis://cache.example.net:6380']
    assert positions(text) == [('Xy7@pw9Qk2', Kind.PASSWORD, CredentialSource.CONNECTION_STRING)]


@pytest.mark.parametrize(
    ('text', 'after'),
    [
        ('a@b.example.com/x@!y', 'b.example.com/x@!y'),
        ('a@b.example.com;x=1@c_d:5432', 'c_d:5432'),
        ('a:b/c@[::1]:8080/d', '[::1]:8080/d'),
        ('a@!b@', None),
        ('no at sign', None),
    ],
)
def test_the_last_at_sign_a_host_follows_is_found(text: str, after: str | None) -> None:
    at = last_host_at(text, 0, len(text))

    assert (text[at + 1 :] if at >= 0 else None) == after


def userinfo(text: str) -> str | None:
    at = userinfo_end(text, 0, len(text))
    return text[text.index('://') + 3 : at] if at >= 0 else None


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('postgresql://app:Xy@7!q/w@db.example.com:5432/orders', 'app:Xy@7!q/w'),
        ('postgresql://app:Xy@7!q?w#e@db_primary/orders', 'app:Xy@7!q?w#e'),
        ('redis://:a@b@!c#d@[::1]:6379', ':a@b@!c#d'),
        ('mysql://app:a@!b/c@db.example.com;user=x', 'app:a@!b/c'),
        ('postgresql://app:a@/b@db.example.com/orders', 'app:a@/b'),
        ('postgresql://app:a@b!c/d@db.example.com/e@f', 'app:a@b!c/d@db.example.com/e'),
        ('mongodb://app:pw@h1:27017,h2:27017/db?appName=x@y.example', 'app:pw@h1:27017,h2:27017/db?appName=x'),
    ],
)
def test_a_userinfo_holding_a_password_runs_to_the_last_at_sign_a_host_follows_when_its_host_cannot_be_one(
    text: str, expected: str
) -> None:
    assert userinfo(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('git+ssh://git@github.com:org/repo.git@v1.2', 'git'),
        ('ssh://git@github.com:org/repo.git', 'git'),
        ('postgresql://app:Ab@!c/d@h1:5432,h2:5432/orders', 'app:Ab'),
        ('postgresql://app:Xy7@db2/rest@db.example.com:5432/orders', 'app:Xy7'),
        ('postgresql://app:Xy7@db2:5432/rest@db.example.com/orders', 'app:Xy7'),
        ('mysql://app:pw@db.example.com:3306;user=x/z@h.example', 'app:pw'),
        ('https://user:pw@example.com/?email=a@b.example', 'user:pw'),
        ('https://user:pw@example.com:8443/@scope/pkg', 'user:pw'),
        ('https://user:pw@[::1]:8443/@scope/pkg', 'user:pw'),
        ('s://a:b@!c', 'a:b'),
    ],
)
def test_a_userinfo_keeps_its_standard_at_sign_without_a_password_a_host_that_cannot_be_one_or_a_later_host(
    text: str, expected: str
) -> None:
    assert userinfo(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('https://example.com:/a@b.example.org', 'example.com:/a'),
        ('https://example.com:abc/a@b.example.org', 'example.com:abc/a'),
        ('mongodb://h1:27017,h2:27017/db?appName=x@y.example', 'h1:27017,h2:27017/db?appName=x'),
        ('mongodb://h1:27017,h2:27017/db', None),
    ],
)
def test_an_authority_without_an_at_sign_whose_host_cannot_be_one_runs_to_a_later_at_sign_a_host_follows(
    text: str, expected: str | None
) -> None:
    assert userinfo(text) == expected


@pytest.mark.parametrize(
    'text',
    [
        'Endpoint=sb://user:Xy7/c#9?Q2@ns.example.net/;Key=abc;Url=redis://a:b/c@d.example.net;x=1',
        'A=s://a:b@!/;B=s://c:d@x!/@e.example.net;C=s://f:g@h/i@j',
        'A=s://a:b@!/@;B=s://a:b@!/@;C=s://a:b@!/@x',
        'A=s://g@h:o/r@v;B=s://a:b@!c/d@h1:1,h2:2/e',
        'A=s://a:b/;B=s://c:d/@e.example.net;C=s://f.example.net/@g',
        'A=s://h;B=s://h;C=postgres://app:Xy?7;Ab=c@db.example.com/orders?a=1;b=2',
        'A=s://a:b/@;B=s://a:b/@;C=s://a:b/@x',
        'A=s://a:b/@e.example.net;B=s://c:d/x;C=s://f:g/h',
    ],
)
def test_the_userinfo_and_url_ends_read_once_per_piece_match_those_read_per_url(text: str) -> None:
    host_at = last_host_at(text, 0, len(text))
    url_start = find_url(text, 0, len(text))
    while url_start is not None:
        url_end = url_value_end(text, 0, url_start, len(text))

        assert userinfo_end(text, url_start, len(text), host_at) == userinfo_end(text, url_start, len(text))
        assert url_value_end(text, 0, url_start, len(text), host_at) == url_end
        url_start = find_url(text, url_end, len(text))


# lists of URLs in one token


@pytest.mark.parametrize(
    ('text', 'item_end', 'expected'),
    [
        ('amqp://user:p/w@host1:5672,amqp://user:Q2w@host2:5672', 26, 'user:p/w'),
        ('amqp://u:a@!b/c@h1:5672//;amqp://u:Q2w@h2:5672//', 25, 'u:a@!b/c'),
        ('amqp://u:a@!b/c,amqp://u:Q2w@h2:5672', 15, 'u:a'),
    ],
)
def test_the_search_for_a_later_at_sign_stays_inside_its_list_item(text: str, item_end: int, expected: str) -> None:
    assert text[item_end] in ',;'
    at = userinfo_end(text, 0, item_end, last_host_at(text, 0, item_end))

    assert text[text.index('://') + 3 : at] == expected
    assert urls(text)[0] == text[:item_end]


def test_every_password_of_a_list_of_urls_is_a_credential_position() -> None:
    text = 'REDIS_URLS=redis://:Xy7@h1:6379/0,redis://:Q2w@h2:6379/0'

    assert positions(text) == [
        ('Xy7', Kind.PASSWORD, CredentialSource.USERINFO),
        ('Q2w', Kind.PASSWORD, CredentialSource.USERINFO),
    ]
    assert assigned(text) == [('REDIS_URLS', 'redis://:Xy7@h1:6379/0,redis://:Q2w@h2:6379/0')]


def test_the_urls_of_a_list_split_into_components_without_their_separators() -> None:
    assert components('s=nats://user:Xy7@n1:4222,nats://user:Q2w@n2:4222;amqp://u:Zr4@h3/v') == [
        's',
        'nats',
        'user',
        'Xy7',
        'n1',
        '4222',
        'nats',
        'user',
        'Q2w',
        'n2',
        '4222',
        'amqp',
        'u',
        'Zr4',
        'h3',
        'v',
    ]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('A=amqp://u:Xy7@h1,amqp://u:Q2w@h2;Password=Zr4', ['amqp://u:Xy7@h1', 'amqp://u:Q2w@h2']),
        (
            'Endpoint=sb://a.example.net/,sb://b.example.net/;SharedAccessKey=Zr4',
            ['sb://a.example.net/', 'sb://b.example.net/'],
        ),
    ],
)
def test_every_url_of_a_list_that_is_a_parameter_value_ends_where_the_next_parameter_starts(
    text: str, expected: list[str]
) -> None:
    assert urls(text) == expected
    assert assigned(text)[-1] == (text[text.rindex(';') + 1 : text.rindex('=')], 'Zr4')


def test_a_url_that_opens_a_piece_keeps_the_parameters_after_its_list() -> None:
    text = 'amqp://u:Xy7@h1,amqp://u:Q2w@h2;Password=Zr4'

    assert urls(text) == ['amqp://u:Xy7@h1', 'amqp://u:Q2w@h2;Password=Zr4']
    assert [position[0] for position in positions(text)] == ['Xy7', 'Q2w', 'Zr4']


@pytest.mark.parametrize('separator', [',', ';'])
def test_a_list_separator_in_the_query_of_a_url_starts_no_list(separator: str) -> None:
    text = f'https://example.com/cb?next=https://a.example.com/x{separator}https://b.example.com/y&token=Zr4'

    assert urls(text) == [text]
    assert positions(text) == [('Zr4', Kind.TOKEN, CredentialSource.QUERY)]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('https://example.com/cb?scope=a,https://x.example/y&token=Zr4', [('Zr4', Kind.TOKEN, CredentialSource.QUERY)]),
        (
            'https://example.com/cb#scope=a,https://x.example/y&access_token=Zr4',
            [('Zr4', Kind.TOKEN, CredentialSource.QUERY)],
        ),
        (
            'https://example.com/cb?next=https://a.example.com/x,amqp://user:Q2w@h2.example.com',
            [('Q2w', Kind.PASSWORD, CredentialSource.USERINFO)],
        ),
        (
            'https://example.com/cb?next=https://a.example.com/x,https://b.example.com/y&token=Zr4;amqp://user:Q2w@h2',
            [('Zr4', Kind.TOKEN, CredentialSource.QUERY), ('Q2w', Kind.PASSWORD, CredentialSource.USERINFO)],
        ),
        (
            'https://example.com/a?api_key=Xy7&cb=https://x.example/y,https://example.org/b?api_key=Zr4',
            [('Xy7', Kind.API_KEY, CredentialSource.QUERY), ('Zr4', Kind.API_KEY, CredentialSource.QUERY)],
        ),
        (
            'mongodb://:Xy7@h2.example.com/0?x=1&scope=https://s.example.com/q;amqp://user:Q2w@h3.example.com:4001/db',
            [('Xy7', Kind.PASSWORD, CredentialSource.USERINFO), ('Q2w', Kind.PASSWORD, CredentialSource.USERINFO)],
        ),
        (
            'amqp://user:p/w@h1/v?next=https://a.example.com/x,amqp://user:Q2w@h2/v',
            [('p/w', Kind.PASSWORD, CredentialSource.USERINFO), ('Q2w', Kind.PASSWORD, CredentialSource.USERINFO)],
        ),
    ],
)
def test_a_separator_in_a_query_ends_the_list_item_unless_a_later_parameter_continues_that_query(
    text: str, expected: list[tuple[str, Kind, CredentialSource]]
) -> None:
    assert positions(text) == expected


def test_a_separator_outside_a_query_ends_the_list_item_whatever_parameter_follows() -> None:
    text = 'amqp://u:p/w@h1,amqp://u:Q2w@h2/v&x=1'

    assert urls(text) == ['amqp://u:p/w@h1', 'amqp://u:Q2w@h2/v&x=1']
    assert [position[0] for position in positions(text)] == ['p/w', 'Q2w']


def test_the_search_for_a_later_at_sign_reaches_the_end_of_a_list_item_that_a_later_parameter_continues() -> None:
    text = 'amqp://u:p/w@h1/v?next=https://a.example.com/x,https://b.example.com/y&to=a@h2.example.com'

    assert urls(text) == [text]
    assert positions(text) == [
        ('p/w@h1/v?next=https://a.example.com/x,https://b.example.com/y&to=a', Kind.PASSWORD, CredentialSource.USERINFO)
    ]


def test_a_parameter_value_url_whose_list_item_a_later_parameter_continues_ends_at_the_parameter_after_its_userinfo() -> None:
    text = 'A=amqp://u:p/w@h1/v?next=https://a.example.com/x,https://b.example.com/y&to=a@h2.example.com;Key=Zr4'

    assert urls(text) == [text[2 : text.index(';Key')]]
    assert assigned(text)[-1] == ('Key', 'Zr4')


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('REDIS_URLS=redis://:Xy7@h1:6379/0?ssl=true,redis://:Q2w@h2:6379/0', ['Xy7', 'Q2w']),
        ('amqp://user:p/w@h1/v?x=1,amqp://user:Q2w@h2', ['p/w', 'Q2w']),
        ('amqp://u:Xy7@h1/v#x;amqp://u:a@!b/c@h2/v?y=1,amqp://u:Zr4@h3', ['Xy7', 'a@!b/c', 'Zr4']),
    ],
)
def test_a_separator_after_a_query_that_holds_no_url_ends_the_list_item_and_its_search(text: str, expected: list[str]) -> None:
    assert positions(text) == [(password, Kind.PASSWORD, CredentialSource.USERINFO) for password in expected]


def test_a_question_mark_in_a_password_pasted_as_typed_leaves_its_list_item_ending_at_the_separator() -> None:
    text = 'amqp://user:p?w@h1:5672,amqp://user:Q2w@h2:5672'

    assert urls(text) == ['amqp://user:p?w@h1:5672', 'amqp://user:Q2w@h2:5672']


@pytest.mark.parametrize(
    'text',
    [
        'amqp://user:p/w@host1:5672,amqp://user:a@!b/c@host2:5672;amqp://user:Q2w@host3:5672',
        'A=s://a:b@!/@x,s://c:d@!/@y.example.net;B=s://e/f@g',
        'A=s://h;B=s://a:b/c@d,s://e:f/g@h',
    ],
)
def test_the_userinfo_and_url_ends_read_once_per_list_item_match_those_read_per_url(text: str) -> None:
    separators = [match.start() for match in re.finditer(r'[,;](?=[a-z]+://)', text)]
    item_start = 0
    for item_end in [*separators, len(text)]:
        host_at = last_host_at(text, item_start, item_end)
        url_start = find_url(text, item_start, item_end)
        while url_start is not None:
            url_end = url_value_end(text, item_start, url_start, item_end)

            assert userinfo_end(text, url_start, item_end, host_at) == userinfo_end(text, url_start, item_end)
            assert url_value_end(text, item_start, url_start, item_end, host_at) == url_end
            url_start = find_url(text, url_end, item_end)
        item_start = item_end + 1
    assert len(TextView(text).urls) >= len(separators) + 1


def test_a_later_at_sign_in_the_next_list_item_leaves_a_parameter_value_url_ending_at_its_parameter() -> None:
    text = 'A=s://a:p/w;Mode=x,s://c:d@h.example.net'

    assert urls(text) == ['s://a:p/w', 's://c:d@h.example.net']
    assert assigned(text)[0] == ('A', 's://a:p/w')


def test_a_later_url_of_the_same_list_item_is_a_parameter_value_only_by_its_own_name() -> None:
    text = 'A=s://h;Key=v/t://u:p@x;B=1'

    assert urls(text) == ['s://h', 't://u:p@x;B=1']
    assert assigned(text) == [('A', 's://h'), ('Key', 'v/t://u:p@x')]


def equals_behind(text: str) -> str | None:
    """Read a parameter name that runs from the first `;` into the first `#` run, each `#` run standing for replaced text.

    Returns:
        The rest of the text from the `=` the name could reach behind the replaced text, or `None`.
    """
    replaced = {match.start(): match.end() for match in re.finditer('#+', text)}
    start = text.index(';') + 1
    cut = min(offset for offset in replaced if offset >= start)
    equals = equals_behind_replaced_text(text, start, cut, replaced)
    return None if equals is None else text[equals:]


@pytest.mark.parametrize(
    'text',
    [
        'X;h ## Source=v',
        'X;## Source=v',
        'X;h ## Info Source=v',
        'X;h ## ## Source=v',
        'X;h So## Source=v',
        'X;h ##ab Source=v',
        'X;h ##ab## Source=v',
        'X;h ## Ab## Source=v',
        'X;h ## ##b Source=v',
        'X;A B ## Source=v',
        'X;A ## C Source=v;more=1',
        'X;_a## Source=v',
    ],
)
def test_a_parameter_name_could_go_on_behind_replaced_text_to_a_capitalized_word_and_its_equals_sign(text: str) -> None:
    assert equals_behind(text) == text[text.index('Source=') + len('Source') :]


@pytest.mark.parametrize(
    'text',
    [
        'X;h ## info Source=v',
        'X;h ## ab## Source=v',
        'X;h ## 1a Source=v',
        'X;h ## _a Source=v',
        'X;A B C ## Source=v',
        'X;A B ## Info Source=v',
        'X;A ## ## ## Source=v',
        'X;h ##  Source=v',
        'X;h ## Source =v',
        'X;h ## Source',
        'X;h ##=v Source=v',
        'X;h ##, Source=v',
        'X;h ##\nSource=v',
        'X;h lo## Source=v',
        'X;persist security ## Info=v',
        'X;User ID=## Source=v',
        'X; h ## Source=v',
        'X;h ## So-urce;x=v',
    ],
)
def test_a_name_goes_on_behind_replaced_text_only_by_the_name_grammar(text: str) -> None:
    assert equals_behind(text) is None


def test_the_word_after_replaced_text_ends_where_the_next_word_starts() -> None:
    text = 'X;h ## Info Data Source=v'

    assert equals_behind(text) is None
    assert equals_behind(text.replace('Info ', '')) == '=v'


def test_reading_behind_many_runs_of_replaced_text_stays_linear() -> None:
    text = 'X;h ' + '##a' * 200_000 + ' Source=v'
    started = time.perf_counter()
    assert equals_behind(text) == '=v'
    assert time.perf_counter() - started < 5


WORDY = 'Redactedapi keyNo1x'
"""Replaced text made of word characters with a space among them, as a placeholder form may render a kind word."""


def fill(template: str, replaced_text: str = WORDY) -> tuple[str, dict[int, int]]:
    """Put replaced text into every `{}` of a template.

    Returns:
        The text, and the start of every stretch of replaced text in it with its end.
    """
    first, *rest = template.split('{}')
    text = first
    replaced: dict[int, int] = {}
    for part in rest:
        replaced[len(text)] = len(text) + len(replaced_text)
        text += replaced_text + part
    return text, replaced


def equals_behind_filled(template: str, replaced_text: str = WORDY) -> str | None:
    """Read a parameter name that runs from the first `;` into the first replaced text put into a template.

    Returns:
        The rest of the text from the `=` the name could reach behind the replaced text, or `None`.
    """
    text, replaced = fill(template, replaced_text)
    start = text.index(';') + 1
    cut = min(offset for offset in replaced if offset >= start)
    equals = equals_behind_replaced_text(text, start, cut, replaced)
    return None if equals is None else text[equals:]


@pytest.mark.parametrize(
    'template',
    [
        'X;h {} Source=v',
        'X;{} Source=v',
        'X;h So{} Source=v',
        'X;h {}ab Source=v',
        'X;h {}ab{} Source=v',
        'X;h {} {} Source=v',
        'X;h {} Ab{} Source=v',
        'X;h {} Info Source=v',
    ],
)
def test_replaced_text_whose_own_text_holds_word_characters_and_a_space_counts_as_one_word(template: str) -> None:
    assert equals_behind_filled(template) == '=v'


@pytest.mark.parametrize(
    'template',
    [
        'X;h {} info Source=v',
        'X;h {} ab{} Source=v',
        'X;A B {} Info Source=v',
        'X;A {} {} {} Source=v',
        'X;h {} Source',
        'X;h {}, Source=v',
    ],
)
def test_replaced_text_whose_own_text_holds_word_characters_and_a_space_follows_the_name_grammar(template: str) -> None:
    assert equals_behind_filled(template) is None


def test_no_character_inside_replaced_text_is_read_as_a_space_a_capital_letter_or_an_equals_sign() -> None:
    assert equals_behind_filled('X;h {} Source=v', 'Ra Bc=d') == '=v'
    assert equals_behind_filled('X;h {} info=v', 'Ra Bc=d') is None


@pytest.mark.parametrize(
    ('template', 'start', 'rest'),
    [
        ('{} Source=v', 0, ' Source=v'),
        ('ab{}cd ef', 0, ' ef'),
        ('ab{}cd{}e=f', 0, '=f'),
        ('{}{} x', 0, ' x'),
        ('ab{}', 0, ''),
        ('a b{}c', 2, ''),
    ],
)
def test_a_word_ends_past_its_word_characters_and_replaced_text_whatever_the_replaced_text_holds(
    template: str, start: int, rest: str
) -> None:
    text, replaced = fill(template)

    assert text[_word_end(text, start, replaced) :] == rest


def test_reading_behind_many_runs_of_replaced_text_of_word_characters_stays_linear() -> None:
    template = 'X;h ' + '{}a' * 100_000 + ' Source=v'
    started = time.perf_counter()
    assert equals_behind_filled(template) == '=v'
    assert time.perf_counter() - started < 5

"""Tests of how the rules read connection strings: parameter boundaries, URL values, positions and assignments."""

import tomllib
from importlib.resources import files

import pytest

from secret_redactor import Redactor
from secret_redactor._types import Kind
from secret_redactor.stages import default_rules
from secret_redactor.stages._connection import closing_semicolon_end
from secret_redactor.stages._connection import endpoint_lists
from secret_redactor.stages._connection import parameter_boundaries
from secret_redactor.stages._connection import starts_documented_parameter
from secret_redactor.stages._connection import url_value_end
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView
from secret_redactor.stages._urls import find_url
from tests.stages.connection_reading import PASSWORD
from tests.stages.connection_reading import assigned
from tests.stages.connection_reading import boundaries
from tests.stages.connection_reading import components
from tests.stages.connection_reading import positions
from tests.stages.connection_reading import urls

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
    ('text', 'expected'),
    [
        ('contoso5.redis.cache.windows.net,ssl=true,password=x,abortConnect=False', [',ssl=t', ',passw', ',abort']),
        ('x cache.example.net,password=x', [',passw']),
        ('Redis=cache.example.net,ssl=true,password=x', [',ssl=t', ',passw']),
        ('"Redis": "cache.example.net,PASSWORD=x,Ssl=True"', [',PASSW', ',Ssl=T']),
        ('localhost,password=x,retry=3', [',passw', ',retry']),
        ('10.0.0.5,allowAdmin=true,password=x', [',allow', ',passw']),
        ('timeout=1.5,password=x', [',passw']),
    ],
)
def test_a_comma_starts_a_parameter_after_a_dotted_host_or_localhost_before_a_redis_option(
    text: str, expected: list[str]
) -> None:
    assert boundaries(text) == expected


@pytest.mark.parametrize(
    'text',
    [
        'tags=a,b=c',
        'tags=a,ssl=True',
        'xcache:6380 ,password=y',
        'a.b:6379x,d=e',
        'host:port,password=x',
        'Redis=redis,password=x',
        'redis-master,password=x,defaultDatabase=2',
        'cache_01.example.net,password=x',
        'x.cache_01.example.net,password=x',
        'cache.example.net,retry=3,password=x',
        'cache.example.net.,password=x',
        'xlocalhost,password=x',
        '<mycache>.redis.cache.windows.net,abortConnect=false,ssl=true,password=<mypassword>',
        '{name}.redis.cache.windows.net,abortConnect=false,ssl=true,password={key}',
        "CacheConnection: '${cacheName}.redis.cache.windows.net,abortConnect=false,ssl=true,password=${key}'",
    ],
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


@pytest.mark.parametrize('value', ['p@ss;', 'p@ss;w0rd;', 'p@ss;;'])
@pytest.mark.parametrize('quote', ['"', "'"])
def test_a_quoted_password_runs_to_its_closing_quote_with_its_last_semicolon(value: str, quote: str) -> None:
    text = f'Server=db;Password={quote}{value}{quote};Database=x'

    assert positions(text) == [(value, Kind.PASSWORD, CredentialSource.CONNECTION_STRING)]
    assert Redactor(default_rules()).redact(text) == f'Server=db;Password={quote}[redacted password 1]{quote};Database=x'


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


# endpoint lists of the Redis client form


def endpoints(text: str) -> list[str]:
    return [text[start:end] for start, end in endpoint_lists(text)]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'cache.example.net:6380,password={PASSWORD},ssl=True,abortConnect=False', ['cache.example.net:6380']),
        (
            'redis0.example.net:6380,redis1.example.net:6380,allowAdmin=true',
            ['redis0.example.net:6380,redis1.example.net:6380'],
        ),
        (f'Redis=cache.example.net:6380,password={PASSWORD}', ['cache.example.net:6380']),
        ('`cache.example.net:6380,ssl=true`', ['cache.example.net:6380']),
        ('"cache.example.net:6380,ssl=true"', ['cache.example.net:6380']),
        ('cache.example.net:6380,password=48213907', ['cache.example.net:6380']),
        (f'cache.example.net:6380,PASSWORD={PASSWORD}', ['cache.example.net:6380']),
        (f'[::1]:6379,password={PASSWORD}', ['[::1]:6379']),
        ('cache.example.net:65535,ssl=true', ['cache.example.net:65535']),
        ('a.example.net:6380, b.example.net:6380,ssl=true', ['b.example.net:6380']),
        ('https://app.example.com/cb?redis=cache.example.net:6380,ssl=true', ['cache.example.net:6380']),
        ('jdbc:sqlserver://db.example.com:1433;hosts=cache.example.net:6380,ssl=true', ['cache.example.net:6380']),
    ],
)
def test_an_endpoint_list_before_a_redis_option_is_read_whole(text: str, expected: list[str]) -> None:
    assert endpoints(text) == expected


@pytest.mark.parametrize(
    'text',
    [
        f'cache.example.net,ssl=true,password={PASSWORD}',
        'db1.example.net:27017,db2.example.net:27017',
        f'cache.example.net:6380, password={PASSWORD}',
        'deploy.bot:48213,role=admin',
        'ftp login is deploy.bot:48213 for the staging box',
        'cache.example.net:65536,ssl=true',
        'cache.example.net:638000,ssl=true',
        'a.example.net:70000,b.example.net:6380,ssl=true',
        'a.example.net:6380,b.example.net:70000,ssl=true',
        'db_primary:6380,ssl=true',
        '(cache.example.net:6380,ssl=true)',
        'redis:cache.example.net:6380,ssl=true',
        'use\u00a0cache.example.net:6380,ssl=true',
    ],
)
def test_a_list_without_ports_options_or_a_token_start_is_no_endpoint_list(text: str) -> None:
    assert endpoint_lists(text) == []

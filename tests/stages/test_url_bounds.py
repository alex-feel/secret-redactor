"""Tests of where a URL and its userinfo end: a userinfo pasted as typed, a URL that is a parameter value and a list
of URLs in a connection string.
"""

import re

import pytest

from secret_redactor import Redactor
from secret_redactor._types import Kind
from secret_redactor.stages import default_rules
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView
from secret_redactor.stages._url_bounds import last_host_at
from secret_redactor.stages._url_bounds import url_value_end
from secret_redactor.stages._url_bounds import userinfo_end
from secret_redactor.stages._urls import find_url
from tests.stages.connection_reading import assigned
from tests.stages.connection_reading import components
from tests.stages.connection_reading import positions
from tests.stages.connection_reading import urls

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
    ('text', 'password'),
    [
        ('see (redis://:p#ss@cache.example.com:6379)', 'p#ss'),
        ('see (redis://:p/ss@cache.example.com) now', 'p/ss'),
        ('use redis://:p/ss@cache.example.com:6379, then restart', 'p/ss'),
        ('connect with postgres://app:p#ss1Word@db.example.com:5432.', 'p#ss1Word'),
        ('connect with postgres://app:p?ss@db.example.com:5432! now', 'p?ss'),
        ('hosts: [https://u:ef/gh@h2:9200]', 'ef/gh'),
    ],
)
def test_a_host_followed_by_a_sentence_mark_or_an_unbalanced_closer_ends_a_raw_password(text: str, password: str) -> None:
    assert positions(text) == [(password, Kind.PASSWORD, CredentialSource.USERINFO)]
    assert Redactor(default_rules()).redact(text) == text.replace(password, '[redacted password 1]')


def test_every_raw_password_of_a_flow_list_is_found() -> None:
    text = 'hosts: [https://u:ab/cd@h1:9200,https://u:ef/gh@h2:9200]'

    assert Redactor(default_rules()).redact(text) == (
        'hosts: [https://u:[redacted password 1]@h1:9200,https://u:[redacted password 2]@h2:9200]'
    )


@pytest.mark.parametrize('host', ['cache.example.com:6379', 'cache.example.com'])
@pytest.mark.parametrize('tail', [').', '),', '].', ')!', '.)'])
def test_a_host_followed_by_a_closer_and_a_sentence_mark_is_a_host(host: str, tail: str) -> None:
    text = f'p#ss@{host}{tail}'

    assert last_host_at(text, 0, len(text)) == text.index('@')
    assert last_host_at(f'{text} next', 0, len(text)) == text.index('@')


@pytest.mark.parametrize('quote', ['"', "'", '`'])
@pytest.mark.parametrize(
    ('url', 'password'),
    [
        ('postgres://app:p#ss9Kx2@db.example.com:5432.', 'p#ss9Kx2'),
        ('redis://:p#ss9Kx2Lm@cache.example.com:6379).', 'p#ss9Kx2Lm'),
        ('redis://:p/ss9Kx2Lm@cache.example.com:6379.)', 'p/ss9Kx2Lm'),
        ('mysql://app:p?ss9Kx2@db.example.com,', 'p?ss9Kx2'),
        ('mysql://app:p?ss9Kx2@db.example.com)', 'p?ss9Kx2'),
    ],
)
def test_a_host_and_its_sentence_tail_before_a_closing_quote_end_a_raw_password(quote: str, url: str, password: str) -> None:
    text = f'see {quote}{url}{quote} ok'

    assert positions(text) == [(password, Kind.PASSWORD, CredentialSource.USERINFO)]
    assert Redactor(default_rules()).redact(text) == text.replace(password, '[redacted password 1]')


@pytest.mark.parametrize('tail', ['=)', ')=', '))', '*.'])
def test_a_host_followed_by_two_characters_that_are_not_a_closer_and_a_mark_is_no_host(tail: str) -> None:
    text = f'p#ss@cache.example.com:6379{tail}'

    assert last_host_at(text, 0, len(text)) == -1


@pytest.mark.parametrize('text', ['a@h.example.com:5432).x', 'a@h.example.com:5432)) ', 'a@h.example.com:5432..'])
def test_a_host_followed_by_more_than_one_trailing_mark_or_by_text_is_no_host(text: str) -> None:
    assert last_host_at(text.rstrip(), 0, len(text.rstrip())) == -1


@pytest.mark.parametrize('last', ['=', '*', '&', '|'])
def test_a_host_followed_by_one_character_that_is_no_sentence_mark_and_no_closer_is_no_host(last: str) -> None:
    text = f'a@h.example.com:5432{last}'
    assert last_host_at(text, 0, len(text)) == -1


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

"""Tests of the password written as the word after a client's password option, read through the credential positions.

Every value is made up.
"""

import pytest

from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Kind
from secret_redactor.stages._password_option_clients import DEFAULT_PASSWORD_OPTION_CLIENTS
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView

V = 'Qz7' + 'mwK2pL'
W = 'Hb4' + 'tYr8nE'
SECRET_1 = '[redacted ' + 'secret 1]'
PASSWORD_1 = '[redacted ' + 'password 1]'


def option_passwords(
    text: str, clients: frozenset[str] = DEFAULT_PASSWORD_OPTION_CLIENTS, placeholder: PlaceholderFormat | None = None
) -> list[str]:
    """Read the positions of the option-password source in a text.

    Returns:
        The text of each such position.
    """
    view = (
        TextView(text, password_option_clients=clients)
        if placeholder is None
        else TextView(text, placeholder, password_option_clients=clients)
    )
    return [
        text[position.start : position.end]
        for position in credential_positions(view)
        if position.source is CredentialSource.OPTION_PASSWORD
    ]


@pytest.mark.parametrize('entry', sorted(DEFAULT_PASSWORD_OPTION_CLIENTS))
def test_each_default_entry_gives_one_password_position_anchored_at_its_client_and_option(entry: str) -> None:
    client, option = entry.rsplit(' ', 1)
    text = f'run {client} {option} {V} ssh host' if client == 'sshpass' else f'run {client} -h db {option} {V} x'

    positions = [
        position for position in credential_positions(TextView(text)) if position.source is CredentialSource.OPTION_PASSWORD
    ]

    assert [(text[item.start : item.end], item.kind, item.anchors) for item in positions] == [
        (V, Kind.PASSWORD, (4, text.index(f' {option} ') + 1))
    ]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'sqlcmd -S db \\\n  -U sa -P {V}', V),
        (f'sqlcmd -S db \\\r\n  -U sa -P {V}', V),
        (f'sqlcmd -U sa -P\t{V}', V),
        (f'/opt/mssql-tools18/bin/sqlcmd -P {V}', V),
        (f'sqlcmd.exe -P {V}', V),
        (f'sqlcmd -P {V};ls', V),
        (f'sqlcmd -P {V}&ls', V),
        (f'sqlcmd -P {V}|ls', V),
        (f'sqlcmd -P "{V} {W}"', f'{V} {W}'),
        (f"sqlcmd -P '{V}'", V),
        ('redis-cli -a \\"' + V + '\\" ping', V),
    ],
    ids=[
        'continued line',
        'continued line with a carriage return',
        'tab',
        'directory',
        'exe',
        'semicolon',
        'ampersand',
        'bar',
        'double quotes',
        'single quotes',
        'escaped quotes',
    ],
)
def test_the_value_after_the_option(text: str, expected: str) -> None:
    assert option_passwords(text) == [expected]


@pytest.mark.parametrize(
    'text',
    [
        f'SQLCMD.EXE -S db -U sa -P {V}',
        f'sqlcmd: -U sa -P {V}',
        f'sqlcmd. -U sa -P {V}',
        f'xsqlcmd -P {V}',
        f'sqlcmd2 -P {V}',
        f'docker -D login -u ci -p {V}',
        f'sqlcmd -P{V}',
        'sqlcmd -U sa -P\nx',
        f'sqlcmd -S db\nmytool -P {V}',
        'sqlcmd -U sa -P',
        'sqlcmd -U sa -P -d master',
        'sqlcmd -U sa -P ; ls',
        'sqlcmd -U sa -P `cat f`',
        'sqlcmd -U sa -P $(cat /run/secrets/db)',
        f'sqlcmd -S db -U sa -P \\\n  {V}',
        'sqlcmd -U sa -P ""',
        'redis-cli -h db -p 6379',
        'docker run -p 8080:80 app',
        'docker login -u ci && ssh -p 22 host',
        f'mysql -u root -p {V}',
        f'test: ["CMD", "redis-cli", "-a", "{V}"]',
        f'x-P {V} sqlcmd',
    ],
)
def test_no_position_where_no_client_owns_the_option_or_nothing_follows_it(text: str) -> None:
    assert option_passwords(text) == []


def test_no_position_with_an_empty_table() -> None:
    assert option_passwords(f'sqlcmd -U sa -P {V}', frozenset()) == []


def test_a_table_of_a_deployment_reads_its_own_clients() -> None:
    text = f'oc login -u dev -p {V}'

    assert option_passwords(text, DEFAULT_PASSWORD_OPTION_CLIENTS | {'oc login -p'}) == [V]
    assert option_passwords(text) == []


def test_a_table_holding_the_spaced_mysql_option_reads_it_beside_the_glued_reader() -> None:
    table = DEFAULT_PASSWORD_OPTION_CLIENTS | {'mysql -p'}
    spaced = f'mysql -u root -p {V}'
    glued = f'mysql -u root -p{V}'

    def sources(text: str) -> list[tuple[str, CredentialSource]]:
        view = TextView(text, password_option_clients=table)
        return [(text[position.start : position.end], position.source) for position in credential_positions(view)]

    assert sources(spaced) == [(V, CredentialSource.OPTION_PASSWORD)]
    assert sources(glued) == [(V, CredentialSource.CLIENT_PASSWORD)]


@pytest.mark.parametrize(
    'text',
    [
        f'docker login `id` -u ci -p {V}',
        f'sqlcmd -S db; -P {V}',
        f'sqlcmd -S db& -P {V}',
        f'sqlcmd -S db| -P {V}',
        f'cqlsh example.com -- -p {V}',
        f'sqlcmd -Q "select 1; go" -U sa -P {V}',
        f'sshpass -e ssh -p {V} host',
        f'sshpass.exe -f pw.txt ssh -p {V} host',
        f'sshpass -vp {V} ssh host',
    ],
    ids=[
        'backtick',
        'semicolon word',
        'ampersand word',
        'bar word',
        'bare dash dash',
        'semicolon word inside quotes',
        'plain word after sshpass',
        'plain word after sshpass with exe',
        'argument letter in a cluster',
    ],
)
def test_the_reach_of_a_client_ends(text: str) -> None:
    assert option_passwords(text) == []


@pytest.mark.parametrize(
    'text',
    [
        f'sqlcmd -Q "a -- b" -P {V}',
        f'cqlsh "--" -p {V}',
        f'cqlsh example.com "-- -p {V}',
        f'sqlcmd -S . -P {V}',
        f'mosquitto_pub -m hello, -P {V}',
        f'mosquitto_pub -m hello! -P {V}',
        f'mosquitto_pub -m hello? -P {V}',
        f'cqlsh -e "x -- -p {V}"',
        f'sshpass -f pw.txt -p {V} ssh host',
        f'sshpass.exe -p {V} ssh -p 2222 host',
    ],
    ids=[
        'dash dash inside quotes',
        'quoted dash dash',
        'dash dash behind an unclosed quote',
        'dot',
        'comma',
        'exclamation mark',
        'question mark',
        'option inside a quoted argument',
        'argument of sshpass',
        'sshpass with exe',
    ],
)
def test_what_ends_no_reach(text: str) -> None:
    assert option_passwords(text)[:1] == [V]


@pytest.mark.parametrize(
    'text',
    [
        f'sqlcmd -S {SECRET_1} -U sa -P {V}',
        f'docker login -u {SECRET_1} -p {V}',
        f'redis-cli --password={PASSWORD_1} ssh -a {V}',
        f'sqlcmd -S {SECRET_1} \\\n  -U sa -P {V}',
        f'sqlcmd -Q "select \'{PASSWORD_1}\'" -U sa -P {V}',
        f'sqlcmd -U sa -P {PASSWORD_1} -d x -P {V}',
        f'sqlcmd{SECRET_1} -P {V}',
    ],
    ids=['host', 'user', 'earlier option value', 'continued line', 'quoted argument', 'earlier option', 'glued to the name'],
)
def test_a_placeholder_after_the_clients_name_ends_its_reach(text: str) -> None:
    assert option_passwords(text) == []


def test_a_placeholder_of_another_form_ends_the_reach_under_that_form() -> None:
    form = PlaceholderFormat('<{kind}_{n}>')
    assert option_passwords(f'sqlcmd -S <secret_1> -U sa -P {V}', placeholder=form) == []


def test_an_option_before_the_placeholder_is_read() -> None:
    assert option_passwords(f'sqlcmd -P {V} {SECRET_1} -P {W}') == [V]


@pytest.mark.parametrize(
    'text',
    [
        f'{SECRET_1} sqlcmd -U sa -P {V}',
        f'redis-cli -a {PASSWORD_1} && sqlcmd -U sa -P {V}',
        f'sqlcmd -U sa -P {V} -d {SECRET_1}',
        f'sqlcmd -S [REDACTED:host] -U sa -P {V}',
    ],
    ids=['before the client', 'before a later client', 'after the value', 'mark of another tool'],
)
def test_a_placeholder_before_the_client_or_after_the_value_ends_nothing(text: str) -> None:
    assert option_passwords(text) == [V]

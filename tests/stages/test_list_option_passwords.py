"""Tests of the password written as the quoted item after a client's password option in a list, read through the positions.

Every value is made up.
"""

import random

import pytest

from benchmark import synth
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Kind
from secret_redactor.stages import Allowlist
from secret_redactor.stages import Keywords
from secret_redactor.stages._password_option_clients import DEFAULT_PASSWORD_OPTION_CLIENTS
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView
from tests.stages.allowlist_marks import marked

V = 'Qz7' + 'mwK2pL'
SECRET_1 = '[redacted ' + 'secret 1]'
TOKEN_1 = '[redacted ' + 'token 1]'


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


def drawn(seed: int, length: int) -> str:
    """Draw a random value of letters and digits from a fixed seed.

    Returns:
        The first drawn value that holds at least one letter and one digit.
    """
    rng = random.Random(seed)
    while True:
        value = synth.make_password(rng, length, alphabet=synth.ALNUM)
        if any(character.isdigit() for character in value) and any(character.isalpha() for character in value):
            return value


@pytest.mark.parametrize(
    ('text', 'client', 'option'),
    [
        (f'["redis-cli", "-a", "{V}", "ping"]', 'redis-cli', '-a'),
        (f'CMD ["redis-cli",\n  "-a",\n  "{V}"]', 'redis-cli', '-a'),
        (f'CMD ["redis-cli",\r\n  "-a",\r\n  "{V}"]', 'redis-cli', '-a'),
        (f"['redis-cli', '-a', '{V}']", 'redis-cli', '-a'),
        (f'CMD ["sqlcmd", "-S", "db01", "-U", "sa", "-P", "{V}"]', 'sqlcmd', '-P'),
        (f'["/usr/local/bin/redis-cli", "-a", "{V}"]', '/usr/local/bin/redis-cli', '-a'),
        (f'["C:\\\\tools\\\\sqlcmd.exe", "-P", "{V}"]', 'C:\\\\tools\\\\sqlcmd.exe', '-P'),
        (f'["docker", "login", "-u", "ci", "-p", "{V}"]', 'docker', '-p'),
        (f'["helm", "registry", "login", "-u", "ci", "-p", "{V}"]', 'helm', '-p'),
        (f'["redis-cli", "-h", host, "-a", "{V}"]', 'redis-cli', '-a'),
        (f'["kubectl", "exec", "pod", "--", "redis-cli", "-a", "{V}"]', 'redis-cli', '-a'),
    ],
    ids=[
        'one line',
        'across lines',
        'across lines with carriage returns',
        'single quotes',
        'after CMD',
        'directory',
        'directory and exe',
        'client of two words',
        'client of three words',
        'bare host variable',
        'after an item --',
    ],
)
def test_one_password_position_anchored_at_the_client_and_option_items(text: str, client: str, option: str) -> None:
    positions = [
        position for position in credential_positions(TextView(text)) if position.source is CredentialSource.OPTION_PASSWORD
    ]
    client_at = text.index(client)
    option_at = text.index(f'"{option}"', client_at) + 1 if f'"{option}"' in text else text.index(f"'{option}'") + 1

    assert [(text[item.start : item.end], item.kind, item.anchors) for item in positions] == [
        (V, Kind.PASSWORD, (client_at, option_at))
    ]


@pytest.mark.parametrize(
    'text',
    [
        f'["docker", "-D", "login", "-u", "ci", "-p", "{V}"]',
        f'["SQLCMD", "-U", "sa", "-P", "{V}"]',
        f'["xredis-cli", "-a", "{V}"]',
        f'[redis_cli, "-a", "{V}"]',
        f'["redis-cli" + suffix, "-a", "{V}"]',
        '["docker", "run", "--name", "sshpass", "-p", "8080:80"]',
        f'["redis-cli", "-n", "0", "docker", "-a", "{V}"]',
        f'["redis-cli", "-h", "h", "sqlcmd", "-a", "{V}"]',
        '["sshpass", "-f", "/run/secrets/pw", "ssh", "-p", "2222", "host"]',
        '["sshpass", "-e", "ssh", "-p", "2222", "host"]',
        f'["redis-cli", "--", "-a", "{V}"]',
        '["redis-cli", "-p", "6379"]',
        f'["redis-cli", "-a{V}"]',
        f'["run", "-p", "{V}"]',
        '["redis-cli", "-a"]',
        '["redis-cli", "-a", password]',
        '["redis-cli", "-a", "pass_" + suffix]',
        f'[\n  "redis-cli",\n  "-a",\n  "{V}"  # password\n]',
        '["redis-cli", "-a", ""]',
        '["sqlcmd", "-P", "-d", "master"]',
        '["redis-cli", "-a", "$(cat /run/secrets/redis)"]',
        f'exec.Command("sshpass", "-p", "{V}")',
    ],
    ids=[
        'client words split by an option',
        'client in capitals',
        'client glued to a letter',
        'client as a bare name',
        'client as an expression',
        'client as an option argument',
        'first word of another client',
        'later client item',
        'port of ssh after sshpass -f',
        'port of ssh after sshpass -e',
        'option after an item --',
        'option of another client',
        'option glued to its value',
        'no client',
        'nothing after the option',
        'value a bare name',
        'value not whole',
        'value with a comment after it',
        'value empty',
        'value an option',
        'value a command substitution',
        'no list',
    ],
)
def test_no_position_where_the_list_gives_no_value(text: str) -> None:
    assert option_passwords(text) == []


@pytest.mark.parametrize(
    'text',
    [
        f"['sqlcmd', '-S', 'C:\\dir\\', '-U', 'sa', '-P', '{V}']",
        f'[\n  "redis-cli",  # client\n  "-a",\n  "{V}",\n]',
        f'["redis-cli", -a, "{V}"]',
        f'["sqlcmd", "-S", r"db\\inst", "-U", "sa", "-P", "{V}"]',
        f'["sh", "-c", "run([\'redis-cli\', \'-a\', \'{V}\'])"]',
        f'["sudo", "-E", "redis-cli", "-a", "{V}"]',
        f'["sqlcmd", "-P", "-x", "-P", "{V}"]',
        f'["C:\\\\Program Files\\\\Tools\\\\sqlcmd.exe", "-U", "sa", "-P", "{V}"]',
    ],
    ids=[
        'item that ends in a backslash',
        'comment after an item',
        'unquoted option item',
        'string with a prefix letter',
        'list inside a quoted item',
        'client after an option without argument',
        'second option after one that gives nothing',
        'directory that holds a blank',
    ],
)
def test_no_position_past_what_ends_a_list_or_a_client(text: str) -> None:
    """Controls on both trees."""
    assert option_passwords(text) == []


def test_no_position_with_an_empty_table() -> None:
    assert option_passwords(f'["redis-cli", "-a", "{V}"]', frozenset()) == []


def test_a_table_of_a_deployment_reads_its_own_clients_in_a_list() -> None:
    text = f'["oc", "login", "-u", "dev", "-p", "{V}"]'

    assert option_passwords(text, DEFAULT_PASSWORD_OPTION_CLIENTS | {'oc login -p'}) == [V]
    assert option_passwords(text) == []


@pytest.mark.parametrize('value', ['pa\\"ss9Wd', 'k9,Wx2pq'], ids=['escaped quote', 'comma'])
def test_the_position_spans_the_whole_text_between_the_quotes(value: str) -> None:
    assert option_passwords(f'["redis-cli", "-a", "{value}"]') == [value]


def test_a_placeholder_that_holds_a_whole_list_opens_none() -> None:
    """A control on both trees."""
    placeholder = PlaceholderFormat('["redis-cli", "-a", "{kind} {n}"]')

    assert option_passwords('see ["redis-cli", "-a", "password 1"] here', placeholder=placeholder) == []


@pytest.mark.parametrize(
    'text',
    [
        f'["sqlcmd", "-S", "{SECRET_1}", "-U", "sa", "-P", "{V}"]',
        f'["sqlcmd","-S","{SECRET_1}","-U","sa","-P","{V}"]',
    ],
    ids=['blanks', 'no blanks'],
)
def test_a_placeholder_inside_a_quoted_item_ends_nothing(text: str) -> None:
    assert option_passwords(text) == [V]


@pytest.mark.parametrize(
    'text',
    [f'["redis-cli", "-h", {TOKEN_1}, "-a", "{V}"]', f'[{TOKEN_1}, "redis-cli", "-a", "{V}"]'],
    ids=['before the option', 'first in the list'],
)
def test_a_placeholder_that_stands_as_an_item_without_quotes_ends_the_list(text: str) -> None:
    """Controls on both trees."""
    assert option_passwords(text) == []


def test_the_allowlist_leaves_a_list_position_unmarked() -> None:
    digits = '1' * 16
    text = f'["sqlcmd", "-U", "sa", "-P", "{digits}"]'

    assert marked(text) == []
    assert marked(text, Allowlist(password_option_clients=[])) == [(digits, 'filler')]


def test_keywords_stop_at_the_end_of_a_list_position_that_holds_a_naming_word() -> None:
    value = drawn(31, 16)
    text = '["sqlcmd", "-U", "sa", "-P", "token"]: ' + value

    def found(stage: Keywords) -> list[str]:
        return [text[span.start : span.end] for span in stage.detect(text)]

    assert found(Keywords()) == []
    assert found(Keywords(password_option_clients=[])) == [value]

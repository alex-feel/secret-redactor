"""Tests of the password glued to the `-p` of a MySQL or MariaDB client, on a command line and in an exec array."""

import pytest

from secret_redactor._types import Kind
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView
from tests.stages.position_reading import client_passwords
from tests.stages.position_reading import found

GLUED = 'Xy7' + 'kQ2'


@pytest.mark.parametrize('client', ['mysql', 'mysqldump', 'mysqladmin', 'mariadb', 'mariadb-dump', 'mariadb-admin'])
def test_the_password_glued_to_the_p_of_each_client_is_a_password_position_anchored_at_client_and_flag(client: str) -> None:
    text = f'{client} -u app -p{GLUED} shop'
    (position,) = (item for item in credential_positions(TextView(text)) if item.source == CredentialSource.CLIENT_PASSWORD)

    assert (text[position.start : position.end], position.kind) == (GLUED, Kind.PASSWORD)
    assert position.anchors == (0, text.index('-p'))


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'docker exec -it db mysql -uroot -p{GLUED}', GLUED),
        (f'kubectl exec -it db-0 -- mysql -uroot -p{GLUED}', GLUED),
        (f'kubectl exec -it db-0 --\tmysql -uroot -p{GLUED}', GLUED),
        (f'mysql -u root \\\n-p{GLUED} shop', GLUED),
        (f'mysql -u root \\\r\n-p{GLUED} shop', GLUED),
        (f'mysql -p{GLUED}; ls', GLUED),
        (f'mysql -p{GLUED}| gzip', GLUED),
        (f'mysql -p{GLUED}&& echo ok', GLUED),
        (f"mysql -p'{GLUED}' shop", GLUED),
        (f'mysql -p"{GLUED} x" shop', f'{GLUED} x'),
        (f'mysql -p\\"{GLUED}\\" shop', GLUED),
        (f'mysql shop -p{GLUED}', GLUED),
        ('mysql -h db -p33060', '33060'),
        ('mysql -h db -p3307', '3307'),
        ('mysql -h db -p3306:3306', '3306:3306'),
        ('mysql -h db -p3306,x', '3306,x'),
        ('mysql -h db -p3306..', '3306..'),
        ('`mysql -h db -p3306.`', '3306.'),
        (f'mysql -u a -p{GLUED}, then', f'{GLUED},'),
        (f'mysql -u root -pass={GLUED}', f'ass={GLUED}'),
        (f'mysql -u root -p={GLUED}', f'={GLUED}'),
        (f'mysql -u root -pportal{GLUED}', f'portal{GLUED}'),
        ('mysql -u root -pport', 'port'),
        ('docker run --name=mysql -p3307:3306 app', '3307:3306'),
        ('{"cmd": "mysql -uroot -p", "x"}', ', '),
        (f'sudo mysql -p{GLUED}', GLUED),
        (f'sh -c "mysql -p{GLUED} shop"', GLUED),
        (f'echo x | mysql -p{GLUED}', GLUED),
        ('mysql -uroot -p \\\nssh -p2222 host', '2222'),
    ],
)
def test_a_value_glued_to_a_clients_p_is_its_password(text: str, value: str) -> None:
    assert client_passwords(text) == [value]


@pytest.mark.parametrize(
    'text',
    [
        f'mysql.exe -u app -p{GLUED}',
        f'/usr/bin/mysql -u app -p{GLUED}',
        'docker run --name mysql -p3307:3306 mysql:8',
        'kubectl exec db-0 -- psql -p5432',
        f'kubectl exec db-0 -- mysqld -p{GLUED}',
        f'Run mysql first, then ssh -p{GLUED} host',
        f'mysql shop prod -p{GLUED}',
        f'mysql -u root shop -p{GLUED}',
        f'mysql --user=root shop -p{GLUED}',
        f'mysql -u root \\ \n-p{GLUED}',
        'mysql -p; ls',
        'mysql -p& echo',
        'mysql -p| cat',
        '`mysql -u app -p`',
        '["mysql", "-p", "--host"]',
        '{"cmd": "mysql -uroot -p"}',
        'mysql -p\\" shop',
        f'mysql -p"{GLUED}',
        'mysql -u app -p$(cat /run/secrets/db) shop',
        'mysql -u app -p{{ db_password }} shop',
        'mysql -u app -p"$(cat /run/secrets/db)" shop',
        'mysql -u app -p<your password> shop',
        'mysql -h db -p3306',
        "mysql -h db -p'3306'",
        'mysql -h db -p\\"3306\\"',
        'mysql -h db -p3306; ls',
        'mysql -h db -p3306, then',
        'mysql -h db -p3306.',
        '(mysql -h db -p3306)',
        '(mysql -h db -p3306).',
        'mysql -h db -p 3306',
        'mysql -h db -p',
        f'mysql -u root "-p{GLUED}" shop',
        'mysql -u root -port=3307',
        'mysql -u root -port 3307',
        'mysql -u root -protocol=tcp',
        'mysql -u root -pipe',
        'mysql -u root -pager=less',
        'mysql -u root -print-defaults',
        'mysql -u root -password',
        f'mysql -u root -password {GLUED}',
        f'mysql -u root -password1={GLUED}',
    ],
)
def test_what_is_no_value_glued_to_a_clients_p_gives_no_client_password(text: str) -> None:
    """Controls on both trees: each guards a bound of the client-password reading."""
    assert client_passwords(text) == []


@pytest.mark.parametrize(
    'text',
    [
        f'test: ["CMD", "mysql", "-uroot", "-p{GLUED}"]',
        f'test: ["CMD", "mysqladmin", "ping", "-h", "localhost", "-uroot", "-p{GLUED}"]',
        f"test: ['CMD', 'mysqladmin', 'ping', '-uroot', '-p{GLUED}']",
        f'ENTRYPOINT ["mysql","-uroot","-p{GLUED}","shop"]',
        f'["mysql" , "-e", "SELECT 1; SELECT 2", "-p{GLUED}"]',
        f'["mysql", "--user=root", "-p{GLUED}"]',
        f'"mysql" -uroot -p{GLUED}',
    ],
)
def test_a_value_glued_to_p_in_an_item_of_an_exec_array_is_the_clients_password(text: str) -> None:
    assert client_passwords(text) == [GLUED]


@pytest.mark.parametrize(
    'text',
    [
        'command: ["docker", "run", "--name", "mysql", "-p3307:3306", "mysql:8"]',
        '"runArgs": ["--name","mysql","-p3307:3306"]',
        'docker run --name "mysql" -p3307:3306 mysql:8',
        f'args: ["mysql", "shop", "prod", "-p{GLUED}"]',
        f'["mysql", "--user=root", "shop", "-p{GLUED}"]',
        f'["mysql", "-u", "root", "shop", "-p{GLUED}"]',
        '{"cmd": "mysql", "note": "-pthread is a compiler flag"}',
        '"tools": ["mysql", "psql"], "flags": ["-pthread", "-O2"]',
        f'["mysql", "-uroot"], "-p{GLUED}"',
        '["mysql", "-uroot", "-p", "shop"]',
        '["mysql", "-uroot", "-p3306"]',
    ],
)
def test_what_is_no_option_of_a_client_in_an_exec_array_gives_no_client_password(text: str) -> None:
    assert client_passwords(text) == []


@pytest.mark.parametrize('option', ['-password=', '-pwd='])
def test_a_one_dash_password_option_after_a_client_keeps_the_option_position(option: str) -> None:
    assert found(f'mysql -u root {option}{GLUED}') == [(GLUED, Kind.PASSWORD, CredentialSource.CONNECTION_STRING)]


def test_the_client_ports_of_the_view_decide_which_number_is_a_port() -> None:
    assert client_passwords('mysql -h db -p3307', frozenset({'3307'})) == []
    assert client_passwords('mysql -h db -p3306', frozenset({'3307'})) == ['3306']
    assert client_passwords('mysql -h db -p3306', frozenset()) == ['3306']

"""Acceptance tests of a password written as the quoted item after a client's password option in a list.

Every value is made up and built from parts at run time.
"""

from collections.abc import Collection

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import DEFAULT_PASSWORD_OPTION_CLIENTS
from secret_redactor.stages import default_rules

V = 'Qz' + '7mK' + 'x2Wp' + '9'
W = 'Rt4' + 'nB8' + 'vLs'
R = 'k9Xw' + '2LmQ' + '7pTz' + '4VbN' + '8sHd' + '3GfJ'
TOKEN = 'gh' + 'p_' + 'aB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI3kM5'
P = 'my-' + 'token-12'
PASSWORD_1 = '[redacted ' + 'password 1]'
PASSWORD_2 = '[redacted ' + 'password 2]'
SECRET_1 = '[redacted ' + 'secret 1]'
TOKEN_1 = '[redacted ' + 'token 1]'


def redacted_twice(text: str, redactor: Redactor | None = None) -> str:
    """Redact a text with the rules and check that a second call changes nothing.

    Returns:
        The redacted text.
    """
    redactor = redactor or Redactor(default_rules())
    once = redactor.redact(text)
    assert redactor.redact(once) == once
    return once


def table_redactor(clients: Collection[str]) -> Redactor:
    """Build a rule redactor whose stages and redactor read the same password option clients.

    Returns:
        The redactor.
    """
    return Redactor(default_rules(password_option_clients=sorted(clients)), password_option_clients=tuple(clients))


@pytest.mark.parametrize(
    'text',
    [
        f'["redis-cli", "-a", "{V}", "ping"]',
        f'test: ["CMD", "redis-cli", "-a", "{V}", "ping"]',
        f'test: ["CMD", "redis-cli", "-a", "{V}"]',
        f"['redis-cli', '-a', '{V}', 'ping']",
        f'CMD ["sqlcmd", "-S", "db01", "-U", "sa", "-P", "{V}", "-Q", "SELECT 1"]',
        f'subprocess.run(["sshpass", "-p", "{V}", "ssh", "deploy@db01.example.com"])',
        f'command: ["mongosh", "-u", "admin", "-p", "{V}"]',
        f'["ldapsearch", "-D", "cn=admin", "-w", "{V}", "-b", "dc=example,dc=com"]',
        f'["cqlsh", "-u", "cassandra", "-p", "{V}"]',
        f'["redis-cli","-a","{V}"]',
        f'CMD ["redis-cli",\n     "-a", "{V}",\n     "ping"]',
        f'CMD ["redis-cli",\r\n  "-a",\r\n  "{V}"]',
        f'test: [\n  "CMD", "redis-cli",\n  "-a", "{V}"\n]',
        f'args = [\n    "sshpass",\n    "-p",\n    "{V}",\n    "ssh",\n    "host",\n]',
        f'["/usr/local/bin/redis-cli", "-a", "{V}"]',
        f'["C:\\\\tools\\\\sqlcmd.exe", "-U", "sa", "-P", "{V}"]',
        f'["docker", "login", "-u", "ci", "-p", "{V}", "registry.example.com"]',
        f'["helm", "registry", "login", "-u", "ci", "-p", "{V}"]',
        f'["kubectl", "exec", "pod", "--", "redis-cli", "-a", "{V}"]',
        f'["redis-cli", "-h", host, "-a", "{V}"]',
        f'["redis-cli", "--pass", "{V}"]',
        f'["redis-cli", "-a {V}", "ping"]',
        f'run(["redis-cli", "-a", "{V}"])',
        f"sh -c \"run(['redis-cli', '-a', '{V}'])\"",
        f'["sqlcmd", "-S", "C:\\\\dir\\\\", "-U", "sa", "-P", "{V}"]',
        f'["redis-cli", "-h", "docker", "-a", "{V}"]',
        f'["redis-cli", "-a", "{V}" ]',
        f'check(["redis-cli", "-a", "{V}")',
        f'["sqlcmd", "-S", "{SECRET_1}", "-U", "sa", "-P", "{V}"]',
        f'["sqlcmd","-S","{SECRET_1}","-U","sa","-P","{V}"]',
        f'["redis-cli", "-h", "db-{SECRET_1}", "-a", "{V}"]',
        f'sudo -E redis-cli -a {V}',
        f'sqlcmd -P -x -P {V}',
        f'"C:\\Program Files\\Tools\\sqlcmd.exe" -U sa -P {V}',
        f'redis-cli -a {V} ping',
    ],
    ids=[
        'one line',
        'health check',
        'health check of the pinned line',
        'single quotes',
        'exec form',
        'subprocess call',
        'compose command',
        'ldapsearch',
        'last item',
        'no blanks',
        'across lines',
        'across lines with carriage returns',
        'flow list opened on its own line',
        'one item per line',
        'directory',
        'directory and exe',
        'client of two words',
        'client of three words',
        'client after an item --',
        'bare host variable',
        'long option',
        'option and value in one item',
        'closing parenthesis after the list',
        'list inside a quoted argument on a command line',
        'item of doubled backslashes',
        'first word of a client after an option',
        'blank before the closing bracket',
        'parenthesis after the value',
        'placeholder inside a quoted item',
        'placeholder inside a quoted item without blanks',
        'placeholder glued into a quoted item',
        'one-line form after an option without argument',
        'one-line form with a second option',
        'one-line form with a directory that holds a blank',
        'one-line form',
    ],
)
def test_the_item_after_a_client_option_is_replaced(text: str) -> None:
    assert redacted_twice(text) == text.replace(V, PASSWORD_1)


@pytest.mark.parametrize(
    'text',
    [
        f'["docker", "-D", "login", "-u", "ci", "-p", "{V}"]',
        f'["SQLCMD", "-U", "sa", "-P", "{V}"]',
        f'["xredis-cli", "-a", "{V}"]',
        f'[redis_cli, "-a", "{V}"]',
        f'["redis-cli" + suffix, "-a", "{V}"]',
        '["docker", "run", "--name", "sshpass", "-p", "8080:80"]',
        '["redis-cli", "-p", "6379"]',
        '["sshpass", "-f", "/run/secrets/pw", "ssh", "-p", "2222", "host"]',
        '["sshpass", "-e", "ssh", "-p", "2222", "host"]',
        f'["redis-cli", "--", "-a", "{V}"]',
        f'["redis-cli", "-h", "h", "sqlcmd", "-a", "{V}"]',
        f'["redis-cli", "-a{V}"]',
        f'["run", "-p", "{V}"]',
        '["redis-cli", "-a", password, "ping"]',
        '["redis-cli", "-a", os.environ["REDIS_PASSWORD"]]',
        '["redis-cli", "-a", cfg.password]',
        '["redis-cli", "-a", f"{password}"]',
        '["redis-cli", "-a", "pass_" + suffix]',
        '["redis-cli", "-a", "", "ping"]',
        '["sqlcmd", "-U", "sa", "-P", "-d", "master"]',
        '["redis-cli", "-a", "$(cat /run/secrets/redis)"]',
        '["redis-cli", "-a", "$REDIS_PASSWORD"]',
        '["redis-cli", "-a", "${REDIS_PASSWORD}"]',
        '["redis-cli", "-a", "<password>"]',
        '["sqlcmd", "-U", "sa", "-P", "%DB_PASS%"]',
        '["redis-cli", "-a", "{{ .Values.redis.password }}"]',
        '["mongosh", "-u", "admin", "-p", "YOUR-PASSWORD-HERE"]',
        '["mosquitto_pub", "-u", "iot", "-P", "..."]',
        '["redis-cli", "-a", "********"]',
        '["redis-cli", "-a", "$(REDIS_PASSWORD)"]',
        f'["oc", "login", "-u", "dev", "-p", "{V}"]',
        f'exec.Command("sshpass", "-p", "{V}", "ssh", "host")',
        f"spawn('mongosh', ['-u', 'admin', '-p', '{V}'])",
        f'command:\n  - redis-cli\n  - -a\n  - {V}',
        f'[]string{{"podman", "login", "-u", "ci", "-p", "{V}"}}',
        f'["redis-cli", "-a", "{PASSWORD_1}"]',
        f'["{SECRET_1}", "-a", "{V}"]',
        f'["sudo", "-E", "redis-cli", "-a", "{V}"]',
        f'["sudo", "-n", "docker", "login", "-u", "ci", "-p", "{V}"]',
        f'["sqlcmd", "-P", "-x", "-P", "{V}"]',
        f'["sh", "-c", "run([\'redis-cli\', \'-a\', \'{V}\'])"]',
        f'[\n  "redis-cli",  # client\n  "-a",\n  "{V}",\n]',
        f'["redis-cli", -a, "{V}"]',
        f"['sqlcmd', '-S', 'C:\\dir\\', '-U', 'sa', '-P', '{V}']",
        f'["C:\\\\Program Files\\\\Tools\\\\sqlcmd.exe", "-U", "sa", "-P", "{V}"]',
        f'["/opt/my tools/redis-cli", "-a", "{V}"]',
        f'["redis-cli", "-n", "0", "docker", "-a", "{V}"]',
        f'[\n  "redis-cli",\n  "-a",\n  "{V}"  # password\n]',
        f'["sqlcmd", "-S", r"db\\inst", "-U", "sa", "-P", "{V}"]',
        f'[r"C:\\tools\\sqlcmd.exe", "-U", "sa", "-P", "{V}"]',
        f'["redis-cli", "-h", {TOKEN_1}, "-a", "{V}"]',
        f'[{TOKEN_1}, "redis-cli", "-a", "{V}"]',
        f'["/srv/{SECRET_1}/redis-cli", "-a", "{V}"]',
        f'["redis-cli", "-a", "{SECRET_1}{V}"]',
    ],
    ids=[
        'client words split by an option',
        'client in capitals',
        'client glued to a letter',
        'client as a bare name',
        'client as an expression',
        'client as an option argument',
        'option of another client',
        'port of ssh after sshpass -f',
        'port of ssh after sshpass -e',
        'option after an item --',
        'option of a later client item',
        'option and value glued in one item',
        'no client',
        'value a bare name',
        'value an expression',
        'value an attribute',
        'value a formatted string',
        'value not whole',
        'value empty',
        'value an option',
        'value a command substitution',
        'value a variable',
        'value a braced variable',
        'value in angle brackets',
        'value between percent signs',
        'value a template',
        'value in capitals',
        'value dots',
        'value stars',
        'value a container variable',
        'client of a deployment table not in the default',
        'client as the first argument of a call',
        'list after a call argument',
        'yaml block list',
        'go slice literal',
        'placeholder as the value',
        'placeholder as the client',
        'client after an option without argument',
        'client of two words after an option without argument',
        'second option after one that gives nothing',
        'list inside a quoted item of a list',
        'comment after an item',
        'unquoted option item',
        'item that ends in a backslash',
        'directory that holds a blank',
        'posix directory that holds a blank',
        'first word of another client',
        'comment after the value',
        'string with a prefix letter between',
        'client as a string with a prefix letter',
        'unquoted placeholder item before the option',
        'unquoted placeholder item before the client',
        'placeholder inside the client item',
        'value glued to a placeholder',
    ],
)
def test_what_is_no_password_item_after_a_client_option_stays_as_written(text: str) -> None:
    """Controls on both trees."""
    assert redacted_twice(text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('["redis-cli", "-a", "pa\\"ss9Wd"]', f'["redis-cli", "-a", "{PASSWORD_1}"]'),
        ('["redis-cli", "-a", "k9,Wx2pq"]', f'["redis-cli", "-a", "{PASSWORD_1}"]'),
        (
            f'["redis-cli", "-a", "{V}"]\nREDIS_URL uses {V} too',
            f'["redis-cli", "-a", "{PASSWORD_1}"]\nREDIS_URL uses {PASSWORD_1} too',
        ),
        (f'["redis-cli", "--password={V}", "-a", "{W}"]', f'["redis-cli", "--password={PASSWORD_1}", "-a", "{PASSWORD_2}"]'),
        (
            f'["redis-cli", "-u", "redis://app:{V}@cache.example.com:6379", "-a", "{W}"]',
            f'["redis-cli", "-u", "redis://app:{PASSWORD_1}@cache.example.com:6379", "-a", "{PASSWORD_2}"]',
        ),
        (
            f'redis-cli -a {V} ping\n["sqlcmd", "-U", "sa", "-P", "{W}"]',
            f'redis-cli -a {PASSWORD_1} ping\n["sqlcmd", "-U", "sa", "-P", "{PASSWORD_2}"]',
        ),
        (
            f'AUTH_TOKEN="Authorization: Bearer {P}_"\n["redis-cli", "-a", "{P}_"]',
            f'AUTH_TOKEN="{TOKEN_1}"\n["redis-cli", "-a", "{PASSWORD_1}"]',
        ),
        (
            f'"cmd": "[\\"CMD\\", \\"redis-cli\\", \\"-a\\", \\"{V}\\"]"',
            f'"cmd": "[\\"CMD\\", \\"redis-cli\\", \\"-a\\", \\"{PASSWORD_1}\\"]"',
        ),
    ],
    ids=[
        'escaped quote',
        'comma',
        'free copy',
        'value of another rule before',
        'url before',
        'two forms',
        'header value',
        'array escaped inside a string',
    ],
)
def test_the_whole_value_and_its_copies_are_replaced(text: str, expected: str) -> None:
    assert redacted_twice(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('["redis-cli", "-a", "password"]\nThe password word.', f'["redis-cli", "-a", "{PASSWORD_1}"]\nThe password word.'),
        (
            '["sqlcmd", "-U", "sa", "-P",\n "PASSWORD"]\nThe PASSWORD word.',
            f'["sqlcmd", "-U", "sa", "-P",\n "{PASSWORD_1}"]\nThe PASSWORD word.',
        ),
        (
            "['docker', 'login', '-u', 'ci', '-p', 'password']\nThe password word.",
            f"['docker', 'login', '-u', 'ci', '-p', '{PASSWORD_1}']\nThe password word.",
        ),
        ('redis-cli -a password\nThe password word.', f'redis-cli -a {PASSWORD_1}\nThe password word.'),
        (
            '["sqlcmd", "-U", "password", "-P", "password"]\nThe password word.',
            f'["sqlcmd", "-U", "password", "-P", "{PASSWORD_1}"]\nThe password word.',
        ),
        ('["redis-cli", "-a", "secret"]\nThe secret word.', f'["redis-cli", "-a", "{PASSWORD_1}"]\nThe {PASSWORD_1} word.'),
        (
            f'["redis-cli", "-a", "(password)"]\nthe (password) = {V}',
            f'["redis-cli", "-a", "{PASSWORD_1}"]\nthe (password) = {PASSWORD_2}',
        ),
        (
            '["redis-cli", "-a", "password"]\ncurl -u admin:password https://example.com/x\nThe password word.',
            f'["redis-cli", "-a", "{PASSWORD_1}"]\ncurl -u admin:{PASSWORD_1} https://example.com/x\nThe password word.',
        ),
        (
            '["redis-cli", "--pass", "pass"]\nThe pass word.',
            f'["redis-cli", "--{PASSWORD_1}", "{PASSWORD_1}"]\nThe {PASSWORD_1} word.',
        ),
        ('redis-cli --pass pass\nThe pass word.', f'redis-cli --pass {PASSWORD_1}\nThe pass word.'),
    ],
    ids=[
        'word password',
        'word password across lines in capitals',
        'word password in single quotes',
        'word password on one line',
        'word password as a user name',
        'other word',
        'later occurrence of the item text before a value',
        'word password found by another rule too',
        'option long name as the value',
        'option long name as the value on one line',
    ],
)
def test_the_word_password_as_the_item_stands_under_the_option_name(text: str, expected: str) -> None:
    assert redacted_twice(text) == expected


def test_a_table_of_a_deployment_reads_its_list_form_and_an_empty_table_reads_none() -> None:
    text = f'["oc", "login", "-u", "dev", "-p", "{V}"]'
    added = table_redactor(DEFAULT_PASSWORD_OPTION_CLIENTS | {'oc login -p'})
    empty = table_redactor(())
    one = f'["redis-cli", "-a", "{V}"]'

    assert redacted_twice(text, added) == text.replace(V, PASSWORD_1)
    assert redacted_twice(text) == text
    assert redacted_twice(one, empty) == one


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'test: ["CMD", "mysql", "-uroot", "-p{V}"]', f'test: ["CMD", "mysql", "-uroot", "-p{PASSWORD_1}"]'),
        (
            f"['mysql', '-h', 'C:\\dir\\', '-u', 'root', '-p{V}']",
            f"['mysql', '-h', 'C:\\dir\\', '-u', 'root', '-p{PASSWORD_1}']",
        ),
        (
            f'["mysql", "-h", "C:\\dir\\", "-u", "root", "-p{V}"]',
            f'["mysql", "-h", "C:\\dir\\", "-u", "root", "-p{PASSWORD_1}"]',
        ),
        (
            f'["mysql", "-h", "C:\\\\dir\\\\", "-u", "root", "-p{V}"]',
            f'["mysql", "-h", "C:\\\\dir\\\\", "-u", "root", "-p{PASSWORD_1}"]',
        ),
        (f'["mysql", "-e", "a\rb", "-p{V}"]', f'["mysql", "-e", "a\rb", "-p{PASSWORD_1}"]'),
        (f'mysql -e "SELECT \\"1\\"" -p{V}', f'mysql -e "SELECT \\"1\\"" -p{PASSWORD_1}'),
        (f'test: ["CMD", "mysql", "-e", "it\'s", "-p{V}"]', f'test: ["CMD", "mysql", "-e", "it\'s", "-p{PASSWORD_1}"]'),
        (
            f'test: ["CMD", "mysql", "-e", "SELECT \\"1\\"", "-p{V}"]',
            f'test: ["CMD", "mysql", "-e", "SELECT \\"1\\"", "-p{V}"]',
        ),
        ('["docker", "run", "--name", "mysql", "-p3306:3306"]', '["docker", "run", "--name", "mysql", "-p3306:3306"]'),
    ],
    ids=[
        'exec array',
        'item ending in a backslash in single quotes',
        'item ending in a backslash in double quotes',
        'item of doubled backslashes',
        'lone carriage return in an item',
        'escaped quote on one line',
        'apostrophe in an item',
        'escaped quote in an item',
        'option argument',
    ],
)
def test_the_reader_of_the_password_glued_to_p_reads_as_before(text: str, expected: str) -> None:
    """Controls on both trees."""
    assert redacted_twice(text) == expected


def passes(text: str) -> tuple[str, str]:
    """Redact a text once with the rules, then redact the result again.

    Returns:
        The output of the first pass and of the second.
    """
    redactor = Redactor(default_rules())
    first = redactor.redact(text)
    return first, redactor.redact(first)


def test_a_secret_opening_with_a_dash_right_before_the_client_item_leaves_the_password_to_a_second_pass() -> None:
    first, second = passes(f'["tool", "--password", "-{R}", "redis-cli", "-a", "{V}"]')

    assert first == f'["tool", "--password", "{PASSWORD_1}", "redis-cli", "-a", "{V}"]'
    assert second == f'["tool", "--password", "{PASSWORD_1}", "redis-cli", "-a", "{PASSWORD_2}"]'


def test_a_secret_in_the_directory_of_a_later_client_item_leaves_the_password_to_a_second_pass() -> None:
    first, second = passes(f'["redis-cli", "-h", "h", "password=/srv/{R}/sqlcmd", "-a", "{V}"]')

    assert first == f'["redis-cli", "-h", "h", "password={SECRET_1}", "-a", "{V}"]'
    assert second == f'["redis-cli", "-h", "h", "password={SECRET_1}", "-a", "{PASSWORD_1}"]'


def test_a_bare_item_before_a_list_inside_a_later_item_leaves_the_password_to_a_second_pass() -> None:
    first, second = passes(f"[{TOKEN}, \"run(['redis-cli', '-a', '{V}'])\"]")

    assert first == f"{TOKEN_1}, \"run(['redis-cli', '-a', '{V}'])\"]"
    assert second == f"{TOKEN_1}, \"run(['redis-cli', '-a', '{PASSWORD_1}'])\"]"


def test_a_password_glued_to_p_after_a_replaced_dash_secret_waits_for_a_second_pass() -> None:
    """A control on both trees."""
    first, second = passes(f'tool --password -{R} mysql -uroot -p{V}')

    assert first == f'tool --password {PASSWORD_1} mysql -uroot -p{V}'
    assert second == f'tool --password {PASSWORD_1} mysql -uroot -p{PASSWORD_2}'

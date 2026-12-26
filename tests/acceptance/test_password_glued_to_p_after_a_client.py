"""Acceptance tests of a password glued to the `-p` of a MySQL or MariaDB client, through the public API.

Every value is made up and built from parts at run time.
"""

from collections.abc import Callable
from collections.abc import Collection
from typing import Any
from typing import cast

import pytest

from secret_redactor import ConfigurationError
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import default_steps
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import AuthHeaders
from secret_redactor.stages import Keywords
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

V = 'Qz7' + 'mwK2pL'
PASSWORD_1 = '[redacted ' + 'password 1]'
SECRET_1 = '[redacted ' + 'secret 1]'
CLIENTS = ['mysql', 'mysqldump', 'mysqladmin', 'mariadb', 'mariadb-dump', 'mariadb-admin']


def redacted_twice(text: str, redactor: Redactor | None = None) -> str:
    """Redact a text with the rules and check that a second call changes nothing.

    Returns:
        The redacted text.
    """
    redactor = redactor or Redactor(default_rules())
    once = redactor.redact(text)
    assert redactor.redact(once) == once
    return once


@pytest.mark.parametrize('client', CLIENTS)
def test_a_password_glued_to_p_after_each_client_is_replaced_and_the_flag_stays(client: str) -> None:
    assert redacted_twice(f'{client} -u app -p{V} shop') == f'{client} -u app -p{PASSWORD_1} shop'


@pytest.mark.parametrize('ending', ['\n', '\r\n'])
def test_a_flag_on_a_continued_line_belongs_to_the_client(ending: str) -> None:
    text = f'mysql -u root \\{ending}  -p{V} shop'
    assert redacted_twice(text) == f'mysql -u root \\{ending}  -p{PASSWORD_1} shop'


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'mysql -p{V}; ls -la', f'mysql -p{PASSWORD_1}; ls -la'),
        (f'mysql shop -p{V}', f'mysql shop -p{PASSWORD_1}'),
        (f'docker exec -it mysql mysql -uroot -p{V}', f'docker exec -it mysql mysql -uroot -p{PASSWORD_1}'),
        (f'kubectl exec db-0 -- mysql -uroot -p{V}', f'kubectl exec db-0 -- mysql -uroot -p{PASSWORD_1}'),
    ],
    ids=['command end after the value', 'database name before the flag', 'client after another command', 'after a bare --'],
)
def test_a_glued_password_in_the_clients_command_is_replaced(text: str, expected: str) -> None:
    assert redacted_twice(text) == expected


@pytest.mark.parametrize(
    'argument',
    [
        "'CREATE DATABASE site_challenge'",
        "'CREATE DATABASE IF NOT EXISTS site_challenge;'",
        "\"create database site_challenge; grant all on `site%`.* to 'root'@'localhost';\"",
    ],
    ids=['single quotes', 'single quotes with a semicolon', 'double quotes with semicolons and inner quotes'],
)
def test_a_glued_password_after_a_quoted_option_argument_with_blanks_is_replaced(argument: str) -> None:
    """CI files quote a statement for `-e` before the credentials, as `mysql -e 'CREATE DATABASE x' -uroot -proot`."""
    assert redacted_twice(f'mysql -e {argument} -uroot -p{V}') == f'mysql -e {argument} -uroot -p{PASSWORD_1}'


@pytest.mark.parametrize(
    'line',
    [
        'test: ["CMD", "mysqladmin", "ping", "-h", "localhost", "-uroot", "-p{}"]',
        "test: ['CMD', 'mysql', '-uroot', '-p{}']",
        'ENTRYPOINT ["mysql","-uroot","-p{}","shop"]',
    ],
    ids=['compose healthcheck', 'single quotes', 'no blanks between the items'],
)
def test_a_glued_password_in_an_item_of_an_exec_array_is_replaced(line: str) -> None:
    """A Compose healthcheck and a Dockerfile write the client's command as an array of quoted words."""
    assert redacted_twice(line.format(V)) == line.format(PASSWORD_1)


@pytest.mark.parametrize(
    'text',
    [
        'test: ["CMD", "mysqladmin", "ping", "-h", "localhost", "-uroot", "-p$$MYSQL_ROOT_PASSWORD"]',
        'command: ["docker", "run", "--name", "mysql", "-p3307:3306", "mysql:8"]',
        '"runArgs": ["--name","mysql","-p3307:3306"]',
        'docker run --name "mysql" -p3307:3306 mysql:8',
        '{"cmd": "mysql", "note": "-pthread is a compiler flag"}',
        '"tools": ["mysql", "psql"], "flags": ["-pthread", "-O2"]',
    ],
    ids=[
        'a reference glued to the flag',
        'the name is the argument of an option',
        'the same without blanks',
        'a quoted argument of an option in a shell command',
        'a key between the name and the flag',
        'the array ends before the flag',
    ],
)
def test_what_is_no_glued_password_in_an_exec_array_stays_as_written(text: str) -> None:
    assert redacted_twice(text) == text


@pytest.mark.parametrize(
    'text',
    [
        'mysql -h db -u root -p3306',
        'mysql -h db -u root -p3306, then retry',
        'Try mysql -h db -u root -p3306.',
        '(mysql -h db -u root -p3306)',
    ],
)
def test_the_default_client_port_glued_to_p_stays_as_written(text: str) -> None:
    """A control on both trees: each fails on a build that compares the port with its sentence tail."""
    assert redacted_twice(text) == text


@pytest.mark.parametrize('port', ['3307', '3306:3306', '3306,x'])
def test_another_number_glued_to_p_is_replaced(port: str) -> None:
    assert redacted_twice(f'mysql -h db -u root -p{port}') == f'mysql -h db -u root -p{PASSWORD_1}'


def test_the_client_ports_set_on_the_redactor_and_its_rules_decide_what_stays() -> None:
    redactor = Redactor(default_rules(client_ports=['3307']), client_ports=['3307'])
    empty = Redactor(default_rules(client_ports=[]), client_ports=[])

    assert redacted_twice('mysql -h db -u root -p3307', redactor) == 'mysql -h db -u root -p3307'
    assert redacted_twice('mysql -h db -u root -p3306', redactor) == f'mysql -h db -u root -p{PASSWORD_1}'
    assert redacted_twice('mysql -h db -u root -p3306', empty) == f'mysql -h db -u root -p{PASSWORD_1}'


@pytest.mark.parametrize(
    'build',
    [
        lambda: Redactor(default_rules(client_ports=['3307'])),
        lambda: Redactor([veto(widen(FakeStage('model')), by=Allowlist(client_ports=['3307'])), *default_rules()]),
        lambda: Redactor(default_rules(), client_ports=['3307']),
        lambda: Redactor(default_steps(FakeStage('model'), client_ports=['3307'])),
    ],
    ids=['rules differ', 'allowlist differs', 'redactor differs', 'default steps differ'],
)
def test_a_redactor_refuses_stages_whose_client_ports_differ_from_its_own(build: Callable[[], object]) -> None:
    with pytest.raises(ConfigurationError, match='client ports'):
        build()


@pytest.mark.parametrize('ports', [['33a6'], [''], [3306]], ids=['letter', 'empty string', 'number'])
def test_an_entry_that_is_no_string_of_ascii_digits_is_refused(ports: list[object]) -> None:
    with pytest.raises(ConfigurationError, match='client_ports'):
        UrlCredentials(client_ports=cast(Any, ports))


STRING_BUILDS: dict[str, Callable[[Collection[str]], object]] = {
    'url credentials': lambda value: UrlCredentials(client_ports=value),
    'auth headers': lambda value: AuthHeaders(client_ports=value),
    'keywords': lambda value: Keywords(client_ports=value),
    'allowlist': lambda value: Allowlist(client_ports=value),
    'redactor': lambda value: Redactor([FakeStage('s')], client_ports=value),
    'default rules': lambda value: default_rules(client_ports=value),
    'default steps': lambda value: default_steps(FakeStage('model'), client_ports=value),
}


@pytest.mark.parametrize('build', STRING_BUILDS.values(), ids=STRING_BUILDS.keys())
@pytest.mark.parametrize('value', ['3306', cast(Any, 3306)], ids=['single string', 'number'])
def test_a_single_string_or_a_value_that_is_no_collection_is_refused(
    build: Callable[[Collection[str]], object], value: Collection[str]
) -> None:
    """A string read as its characters would leave `-p3`, `-p0` and `-p6` as ports and replace `-p3306`."""
    with pytest.raises(ConfigurationError, match='client_ports must be a collection of digit strings'):
        build(value)


@pytest.mark.parametrize(
    'ports',
    [['3307'], {'3307'}, ('3307',), frozenset({'3307'})],
    ids=['list', 'set', 'tuple', 'frozen set'],
)
def test_every_collection_of_digit_strings_is_accepted(ports: Collection[str]) -> None:
    redactor = Redactor(default_steps(FakeStage('model'), client_ports=ports), client_ports=ports)
    assert redactor.redact('mysql -h db -u root -p3307') == 'mysql -h db -u root -p3307'


def test_an_empty_collection_is_accepted_and_leaves_no_port() -> None:
    redactor = Redactor(default_steps(FakeStage('model'), client_ports=()), client_ports=())
    assert redactor.redact('mysql -h db -u root -p3306') == f'mysql -h db -u root -p{PASSWORD_1}'


@pytest.mark.parametrize(
    'build',
    [
        lambda: Redactor(default_rules()),
        lambda: Redactor(default_steps(FakeStage('model'))),
        lambda: Redactor(default_steps(FakeStage('model'), client_ports=['3307']), client_ports=['3307']),
        lambda: Redactor([FakeStage('s')], client_ports=['3307']),
    ],
    ids=['rules', 'default steps', 'same ports everywhere', 'stage without the attribute'],
)
def test_a_redactor_whose_stages_read_its_client_ports_builds(build: Callable[[], object]) -> None:
    """Controls: the first two on both trees, the last two only where the redactor takes the setting."""
    build()


@pytest.mark.parametrize('text', ['npm run start -- -p 8080', 'git checkout -- -pfile'])
def test_a_bare_dash_dash_before_no_client_reads_nothing(text: str) -> None:
    """A control on both trees."""
    assert redacted_twice(text) == text


@pytest.mark.parametrize('text', ['mysql -u root -port=3307', 'mysql -u root -pager=less'])
def test_a_long_option_written_after_one_dash_is_no_glued_password(text: str) -> None:
    """Holds on the base too, where no glued value is read; it fails on a reading without the option-word test."""
    assert redacted_twice(text) == text


def test_a_one_dash_password_option_keeps_its_name_visible() -> None:
    """A control on both trees: the option position reads it."""
    assert redacted_twice(f'mysql -u root -password={V}') == f'mysql -u root -password={PASSWORD_1}'


@pytest.mark.parametrize(
    'tail',
    ['ass=' + V, 'portal' + V],
    ids=['a word that no option position reads', 'a word that opens with an option name'],
)
def test_any_other_word_after_p_is_the_password_as_the_client_reads_it(tail: str) -> None:
    assert redacted_twice(f'mysql -u root -p{tail}') == f'mysql -u root -p{PASSWORD_1}'


def test_the_word_password_after_p_stands_under_the_flags_name() -> None:
    text = 'mysql -u root -ppassword shop\nThe password option is read.\ndb_password=unset'
    expected = f'mysql -u root -p{PASSWORD_1} shop\nThe password option is read.\ndb_password=unset'
    assert redacted_twice(text) == expected


def test_the_word_password_after_an_escaped_quote_stands_under_the_flags_name() -> None:
    text = '{"cmd": "mysql -uroot -p\\"password\\" app"}\nThe password option is read.'
    expected = '{"cmd": "mysql -uroot -p\\"' + PASSWORD_1 + '\\" app"}\nThe password option is read.'
    assert redacted_twice(text) == expected


def test_another_naming_word_after_p_takes_every_copy() -> None:
    text = 'mysql -u root -psecret shop\nThe secret is read.\nMYSQL_PWD=secret'
    expected = f'mysql -u root -p{PASSWORD_1} shop\nThe {PASSWORD_1} is read.\nMYSQL_PWD={PASSWORD_1}'
    assert redacted_twice(text) == expected


def test_a_word_after_p_takes_the_user_name_equal_to_it() -> None:
    assert redacted_twice('mysql -u root -proot shop') == f'mysql -u {PASSWORD_1} -p{PASSWORD_1} shop'


def test_a_value_between_escaped_quotes_is_replaced() -> None:
    text = '{"cmd": "mysql -uroot -p\\"' + V + '\\" app"}'
    assert redacted_twice(text) == '{"cmd": "mysql -uroot -p\\"' + PASSWORD_1 + '\\" app"}'


@pytest.mark.parametrize(
    'text',
    ['{"cmd": "mysql -uroot -p\\"$MYSQL_ROOT_PASSWORD\\""}', '{"cmd": "mysql -uroot -p"}'],
    ids=['stand-in between escaped quotes', 'quote that closes the string'],
)
def test_a_stand_in_after_an_escaped_quote_and_a_closing_quote_stay_as_written(text: str) -> None:
    """Controls on both trees."""
    assert redacted_twice(text) == text


@pytest.mark.parametrize(
    'text',
    [
        'mysql -h db -u root -p',
        'mysql -u app -p$(cat /run/secrets/db) shop',
        'mysql -u app -p{{ db_password }} shop',
        'mysql -u app -p<your password> shop',
        'ssh -p2222 host',
        'docker run --name mysql -p3307:3306 mysql:8',
        f'mysql.exe -u app -p{V}',
        f'mysql -u root shop -p{V}',
        f'mysql -u root "-p{V}" shop',
    ],
)
def test_what_is_no_glued_password_of_a_client_stays_as_written(text: str) -> None:
    """Controls on both trees."""
    assert redacted_twice(text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('mysql -uroot -p \\\nssh -p2222 host', f'mysql -uroot -p \\\nssh -p{PASSWORD_1} host'),
        ('mysql -u app -pDB_PASSWORD shop', f'mysql -u app -p{PASSWORD_1} shop'),
        ('{"cmd": "mysql -uroot -p", "user": "root"}', '{"cmd": "mysql -uroot -p"' + PASSWORD_1 + '"user": "root"}'),
        ('docker run --name=mysql -p3307:3306 mysql:8', f'docker run --name=mysql -p{PASSWORD_1} mysql:8'),
    ],
    ids=['continued bare flag', 'capitals stand-in', 'closing quote read as opening', 'client after an equals sign'],
)
def test_the_stated_costs(text: str, expected: str) -> None:
    assert redacted_twice(text) == expected


def test_a_capitals_stand_in_after_the_long_option_is_replaced_too() -> None:
    """A control on both trees."""
    assert redacted_twice('mysql -u app --password=DB_PASSWORD shop') == f'mysql -u app --password={PASSWORD_1} shop'


def model_redactor(text: str, found: str, kind: Kind, ports: list[str] | None = None) -> Redactor:
    """Build a redactor whose stand-in model reports the first occurrence of a value in a text.

    Returns:
        The redactor, with the allowlist, the rule stages and the redactor given the same client ports.
    """
    start = text.index(found)
    model = FakeStage('model', spans=[Span(start, start + len(found), kind)])
    if ports is None:
        return Redactor([veto(widen(model), by=Allowlist()), *default_rules()])
    return Redactor(
        [veto(widen(model), by=Allowlist(client_ports=ports)), *default_rules(client_ports=ports)], client_ports=ports
    )


def test_a_model_finding_on_part_of_the_glued_password_grows_to_the_value_and_leaves_the_flag() -> None:
    """Read on one pass: the fixed spans of the stand-in stage point into the first text."""
    text = f'mysql -u app -p{V} shop'
    redactor = model_redactor(text, V[:4], Kind.PASSWORD)
    assert redactor.redact(text) == f'mysql -u app -p{PASSWORD_1} shop'


def test_a_model_finding_on_the_default_port_grows_over_the_flag_and_leaves_other_copies() -> None:
    """A control on both trees: the port is no position."""
    text = 'mysql -h db -u root -p3306\nThe server listens on 3306.'
    redactor = model_redactor(text, '3306', Kind.SECRET)
    assert redactor.redact(text) == f'mysql -h db -u root {SECRET_1}\nThe server listens on 3306.'


def test_a_model_finding_on_another_number_follows_the_client_ports() -> None:
    text = 'mysql -h db -u root -p3307\nThe server listens on 3307.'

    default = model_redactor(text, '3307', Kind.SECRET).redact(text)
    as_port = model_redactor(text, '3307', Kind.SECRET, ['3307']).redact(text)

    assert default == f'mysql -h db -u root -p{PASSWORD_1}\nThe server listens on {PASSWORD_1}.'
    assert as_port == f'mysql -h db -u root {SECRET_1}\nThe server listens on 3307.'

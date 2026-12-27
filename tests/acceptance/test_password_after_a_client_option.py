"""Acceptance tests of a password written after a client's password option and a blank, through the public API.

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
from secret_redactor.stages import DEFAULT_PASSWORD_OPTION_CLIENTS
from secret_redactor.stages import Allowlist
from secret_redactor.stages import Keywords
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

V = 'Qz7' + 'mwK2pL'
W = 'Hb4' + 'tYr8nE'
PASSWORD_1 = '[redacted ' + 'password 1]'
PASSWORD_2 = '[redacted ' + 'password 2]'
SECRET_1 = '[redacted ' + 'secret 1]'
ENTRIES = sorted(DEFAULT_PASSWORD_OPTION_CLIENTS)
PROSE = 'The password option is read; set password_hash and --password-file too.'


def redacted_twice(text: str, redactor: Redactor | None = None) -> str:
    """Redact a text with the rules and check that a second call changes nothing.

    Returns:
        The redacted text.
    """
    redactor = redactor or Redactor(default_rules())
    once = redactor.redact(text)
    assert redactor.redact(once) == once
    return once


def test_the_default_table_holds_the_documented_clients_and_options() -> None:
    assert len(ENTRIES) == 24
    assert {entry.rsplit(' ', 1)[1] for entry in ENTRIES} == {'-P', '-a', '--pass', '-p', '-w'}


@pytest.mark.parametrize('entry', [entry for entry in ENTRIES if not entry.startswith('sshpass')])
def test_the_word_after_the_option_of_each_default_client_is_replaced(entry: str) -> None:
    client, option = entry.rsplit(' ', 1)
    text = f'{client} -u ci {option} {V} x'
    assert redacted_twice(text) == f'{client} -u ci {option} {PASSWORD_1} x'


def test_the_word_after_the_option_of_sshpass_is_replaced() -> None:
    text = f'sshpass -p {V} ssh deploy@example.com'
    assert redacted_twice(text) == f'sshpass -p {PASSWORD_1} ssh deploy@example.com'


@pytest.mark.parametrize('ending', ['\n', '\r\n'])
def test_an_option_on_a_continued_line_belongs_to_the_client(ending: str) -> None:
    text = f'sqlcmd -S db \\{ending}  -U sa -P {V}'
    assert redacted_twice(text) == f'sqlcmd -S db \\{ending}  -U sa -P {PASSWORD_1}'


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'cf login -u ci -p "{V} {W}"', f'cf login -u ci -p "{PASSWORD_1}"'),
        (f'sqlcmd -U sa -P {V};ls', f'sqlcmd -U sa -P {PASSWORD_1};ls'),
        (f'/opt/mssql-tools18/bin/sqlcmd -S db -U sa -P {V}', f'/opt/mssql-tools18/bin/sqlcmd -S db -U sa -P {PASSWORD_1}'),
        (f'C:\\tools\\sqlcmd.exe -S db -U sa -P {V}', f'C:\\tools\\sqlcmd.exe -S db -U sa -P {PASSWORD_1}'),
        (f'sqlcmd -U sa -P\t{V}', f'sqlcmd -U sa -P\t{PASSWORD_1}'),
    ],
    ids=['quoted value', 'command end after the value', 'directory', 'windows directory and exe', 'tab'],
)
def test_the_value_follows_the_shared_value_end(text: str, expected: str) -> None:
    assert redacted_twice(text) == expected


@pytest.mark.parametrize(
    'text',
    [
        f'sqlcmd -S . -U sa -P {V}',
        f'mosquitto_pub -m hello. -u dev -P {V}',
        f'bcp dbo.t out t.dat -t, -U sa -P {V}',
        f'sqlcmd -Q "a -- b" -U sa -P {V}',
    ],
    ids=['dot', 'sentence mark', 'comma', 'dash dash inside quotes'],
)
def test_words_that_end_in_marks_end_no_command(text: str) -> None:
    assert redacted_twice(text) == text.replace(V, PASSWORD_1)


@pytest.mark.parametrize(
    'text',
    [
        f'docker login `id` -u ci -p {V}',
        f'cqlsh example.com -- -p {V}',
        f'sqlcmd -Q "select 1; go" -U sa -P {V}',
        'After `docker login`, run `docker run -p 8080:80 app`',
    ],
    ids=['backtick', 'bare dash dash', 'semicolon word inside quotes', 'code spans'],
)
def test_a_backtick_a_bare_dash_dash_and_a_semicolon_word_end_the_command(text: str) -> None:
    """Controls on both trees: what they hold is the end each break removes."""
    assert redacted_twice(text) == text


@pytest.mark.parametrize('client', ['sshpass', 'sshpass.exe'])
def test_the_port_of_the_command_sshpass_runs_stays_as_written(client: str) -> None:
    text = f'{client} -p {V} ssh -p 2222 deploy@example.com'
    assert redacted_twice(text) == f'{client} -p {PASSWORD_1} ssh -p 2222 deploy@example.com'


@pytest.mark.parametrize(
    'text',
    [
        'sshpass -e ssh -p 2222 deploy@example.com',
        'sshpass -v ssh -p 2222 deploy@example.com',
        'sshpass -f pw.txt ssh -p 2222 deploy@example.com',
        f'sshpass -vp {V} ssh deploy@example.com',
    ],
)
def test_after_sshpass_only_its_own_options_stand_before_the_option(text: str) -> None:
    """Controls on both trees."""
    assert redacted_twice(text) == text


def test_an_escaped_quote_opens_the_value() -> None:
    text = '"cmd": "redis-cli -a \\"' + V + '\\" ping"'
    assert redacted_twice(text) == '"cmd": "redis-cli -a \\"' + PASSWORD_1 + '\\" ping"'


@pytest.mark.parametrize(
    'text',
    ['"test": ["CMD-SHELL", "redis-cli -a \\"$REDIS_PASSWORD\\" ping"]', '"cmd": "redis-cli -a \\"' + V + ' ping"'],
    ids=['stand-in between escaped quotes', 'no closing escaped quote'],
)
def test_a_stand_in_or_an_unclosed_escaped_quote_stays_as_written(text: str) -> None:
    """Controls on both trees."""
    assert redacted_twice(text) == text


@pytest.mark.parametrize(
    'text',
    [
        f'SQLCMD.EXE -S db -U sa -P {V}',
        f'sqlcmd: -U sa -P {V}',
        'redis-cli -h example.com -p 6379',
        'docker run -p 8080:80 app',
        f'docker -D login -u ci -p {V}',
        'sqlcmd -U sa -P -d master',
        'sqlcmd -U sa -P ; ls',
        'sqlcmd -U sa -P $(cat /run/secrets/db)',
        f'sqlcmd -S db -U sa -P \\\n  {V}',
        '(docker login -u ci -p $PASS)',
        '(docker login -u ci -p [REDACTED:password])',
        'sqlcmd -U sa -P <password>\\\n  -d master',
        'sqlcmd -U sa -P [REDACTED:password]',
        'sqlcmd -U sa -P $env:DB_PASS',
        'docker login -u ci -p changeme registry.example.com',
        'docker login -u ci -p YOUR_PASSWORD registry.example.com',
        'sqlcmd -S db -U sa -P',
        f'sqlcmd -S db\nmytool -U sa -P {V}',
        f'sqlcmd -U sa -P {PASSWORD_1} -d x',
        f'test: ["CMD", "redis-cli", "-a", "{V}"]',
        f'mongosh -u admin -p{V}',
        f'mysql -u root -p {V}',
    ],
)
def test_what_is_no_password_after_a_client_option_stays_as_written(text: str) -> None:
    """Controls on both trees."""
    assert redacted_twice(text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('Note that sqlcmd -P is insecure', f'Note that sqlcmd -P {PASSWORD_1} insecure'),
        (f'(docker login -u ci -p {V})', f'(docker login -u ci -p {PASSWORD_1}'),
        (f'sqlcmd -U sa -P {V}, then', f'sqlcmd -U sa -P {PASSWORD_1} then'),
        ('mongosh -u admin -p admin', f'mongosh -u {PASSWORD_1} -p {PASSWORD_1}'),
        ('cqlsh -u cassandra -p 42', f'cqlsh -u cassandra -p {PASSWORD_1}'),
        ('sqlcmd -U sa -P DB_PASSWORD', f'sqlcmd -U sa -P {PASSWORD_1}'),
    ],
    ids=['prose', 'closing parenthesis', 'sentence mark', 'placeholder word and its copy', 'two digits', 'capitals'],
)
def test_the_stated_costs(text: str, expected: str) -> None:
    assert redacted_twice(text) == expected


@pytest.mark.parametrize(
    'text',
    [
        f'sqlcmd -U sa -P {PASSWORD_1} -d x -P {V}',
        f'sqlcmd -S {SECRET_1} -U sa -P {V}',
        f'redis-cli --password={PASSWORD_1} ssh -a host',
        f'docker login -u {SECRET_1} -p {V} registry.example.com',
        f'sqlcmd -Q "select \'{PASSWORD_1}\'" -U sa -P {V}',
    ],
    ids=['value of an earlier option', 'host', 'earlier option value', 'user', 'inside a quoted argument'],
)
def test_a_password_whose_option_stands_behind_a_placeholder_after_the_client_stays_as_written(text: str) -> None:
    """The stated cost of the end at a placeholder; these read as on the base, so they are controls there."""
    assert redacted_twice(text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'redis-cli --password={V}; ssh -a host', f'redis-cli --password={PASSWORD_1} ssh -a host'),
        (f'redis-cli --password={V}& ssh -a host', f'redis-cli --password={PASSWORD_1} ssh -a host'),
        (f'redis-cli --password={V}| ssh -a host', f'redis-cli --password={PASSWORD_1} ssh -a host'),
        (f'redis-cli --pass={V}; ssh -a host', f'redis-cli --pass={PASSWORD_1} ssh -a host'),
        (f'redis-cli TOKEN={V}; ssh -a host', 'redis-cli TOKEN=' + '[redacted ' + 'token 1] ssh -a host'),
        (f'redis-cli api_key={V}{W}; ssh -a host', 'redis-cli api_key=' + '[redacted ' + 'api key 1] ssh -a host'),
        (f'sqlcmd -Q "TOKEN={V}; go" -U sa -P {W}', 'sqlcmd -Q "TOKEN=' + '[redacted ' + f'token 1] go" -U sa -P {W}'),
    ],
    ids=['semicolon', 'ampersand', 'bar', 'pass option', 'token', 'api key', 'inside a quoted argument'],
)
def test_a_control_character_gone_with_a_value_leaves_a_later_option_unread_on_the_second_pass(
    text: str, expected: str
) -> None:
    """Controls on the base, which reads no such option: they hold the end of the reach at a placeholder."""
    assert redacted_twice(text) == expected


def test_an_option_before_a_placeholder_is_read_and_one_after_it_is_not() -> None:
    text = f'sqlcmd -P {V} {SECRET_1} -P {W}'
    assert redacted_twice(text) == f'sqlcmd -P {PASSWORD_1} {SECRET_1} -P {W}'


@pytest.mark.parametrize(
    'text',
    [
        f'{SECRET_1} sqlcmd -U sa -P {V}',
        f'redis-cli -a {PASSWORD_1} && sqlcmd -U sa -P {V}',
        f'sqlcmd -U sa -P {V} -d {SECRET_1}',
        f'sqlcmd -S [REDACTED:host] -U sa -P {V}',
    ],
    ids=['placeholder before the client', 'placeholder before a later client', 'placeholder after the value', 'other mark'],
)
def test_a_placeholder_before_the_client_or_after_the_value_ends_nothing(text: str) -> None:
    once = redacted_twice(text)
    assert V not in once
    assert f'-P {PASSWORD_1}' in once or f'-P {PASSWORD_2}' in once


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'mysql -u {SECRET_1} -p{V} db', f'mysql -u {SECRET_1} -p{V} db'),
        (f'mysql -u root -p{V} db', f'mysql -u root -p{PASSWORD_1} db'),
        (f'mysql -e "use {SECRET_1}" -u root -p{V} db', f'mysql -e "use {SECRET_1}" -u root -p{PASSWORD_1} db'),
    ],
    ids=['placeholder between', 'no placeholder', 'placeholder inside a quoted argument'],
)
def test_the_glued_reader_keeps_its_own_reading_of_a_placeholder(text: str, expected: str) -> None:
    """Controls on both trees."""
    assert redacted_twice(text) == expected


@pytest.mark.parametrize(
    'entry', ['sqlcmd -P', 'redis-cli -a', 'redis-cli --pass', 'docker login -p', 'ldapsearch -w'], ids=lambda entry: entry
)
def test_the_word_password_after_an_option_stands_under_its_own_name(entry: str) -> None:
    client, option = entry.rsplit(' ', 1)
    text = f'{client} -u ci {option} password x\n{PROSE}'
    assert redacted_twice(text) == f'{client} -u ci {option} {PASSWORD_1} x\n{PROSE}'


@pytest.mark.parametrize(
    ('line', 'expected'),
    [
        ('sqlcmd -U sa -P "password"', f'sqlcmd -U sa -P "{PASSWORD_1}"'),
        ("sqlcmd -U sa -P 'password'", f"sqlcmd -U sa -P '{PASSWORD_1}'"),
        ('"cmd": "redis-cli -a \\"password\\" ping"', '"cmd": "redis-cli -a \\"' + PASSWORD_1 + '\\" ping"'),
        ('sqlcmd -U password -P password', f'sqlcmd -U password -P {PASSWORD_1}'),
    ],
    ids=['double quotes', 'single quotes', 'escaped quotes', 'user name'],
)
def test_the_quoted_word_password_after_an_option_stands_under_its_own_name(line: str, expected: str) -> None:
    assert redacted_twice(f'{line}\n{PROSE}') == f'{expected}\n{PROSE}'


def test_the_same_word_under_another_name_stays_as_written() -> None:
    """The stated cost: no rule reports `MYSQL_PWD=password` alone."""
    text = 'sqlcmd -U sa -P password\nMYSQL_PWD=password'
    assert redacted_twice(text) == f'sqlcmd -U sa -P {PASSWORD_1}\nMYSQL_PWD=password'


@pytest.mark.parametrize('word', ['Password', 'PASSWORD', 'pass_word', 'pass-word'])
def test_the_word_password_in_any_case_or_fold_stands_under_its_own_name(word: str) -> None:
    text = f'sqlcmd -U sa -P {word}\nThe {word} and password words.'
    assert redacted_twice(text) == f'sqlcmd -U sa -P {PASSWORD_1}\nThe {word} and password words.'


def test_the_word_password_with_a_mark_stands_under_its_own_name() -> None:
    text = 'sqlcmd -U sa -P password.\nThe password. And password alone.'
    assert redacted_twice(text) == f'sqlcmd -U sa -P {PASSWORD_1}\nThe password. And password alone.'


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (
            'mongosh -u admin -p password\nredis-cli -a password\nThe password word.',
            f'mongosh -u admin -p {PASSWORD_1}\nredis-cli -a {PASSWORD_1}\nThe password word.',
        ),
        (
            'sqlcmd -U sa -P password\ncurl -u admin:password https://example.com/x\n'
            'MYSQL_PWD=password and the password word.',
            f'sqlcmd -U sa -P {PASSWORD_1}\ncurl -u admin:{PASSWORD_1} https://example.com/x\n'
            'MYSQL_PWD=password and the password word.',
        ),
        (
            'sqlcmd -U sa -P password\nsshpass -ppassword ssh host\nThe password word.',
            f'sqlcmd -U sa -P {PASSWORD_1}\nsshpass -p{PASSWORD_1} ssh host\nThe password word.',
        ),
    ],
    ids=['two options', 'curl password', 'glued copy'],
)
def test_a_position_of_its_own_stays_replaced_while_the_free_word_stays(text: str, expected: str) -> None:
    assert redacted_twice(text) == expected


@pytest.mark.parametrize('word', ['secret', 'pass', 'token', 'admin', V])
def test_any_other_word_after_an_option_takes_every_copy(word: str) -> None:
    text = f'sqlcmd -U sa -P {word} -d x\nThe {word} is set.'
    assert redacted_twice(text) == f'sqlcmd -U sa -P {PASSWORD_1} -d x\nThe {PASSWORD_1} is set.'


@pytest.mark.parametrize(
    ('line', 'expected'),
    [('password=password', f'password={PASSWORD_1}'), ('mysql -u root -ppassword db', f'mysql -u root -p{PASSWORD_1} db')],
    ids=['name equal to the value', 'glued flag'],
)
def test_the_word_password_under_another_reading_keeps_the_prose_word(line: str, expected: str) -> None:
    """Controls on both trees."""
    assert redacted_twice(f'{line}\n{PROSE}') == f'{expected}\n{PROSE}'


def table_redactor(clients: Collection[str]) -> Redactor:
    """Build a rule redactor whose stages and redactor read the same password option clients.

    Returns:
        The redactor.
    """
    return Redactor(default_rules(password_option_clients=sorted(clients)), password_option_clients=tuple(clients))


def test_a_deployment_option_of_several_letters_reads_the_word_password_under_its_own_name() -> None:
    redactor = table_redactor(DEFAULT_PASSWORD_OPTION_CLIENTS | {'dbtool -pw'})

    assert redacted_twice('dbtool -h db -pw password\nThe password word.', redactor) == (
        f'dbtool -h db -pw {PASSWORD_1}\nThe password word.'
    )
    assert redacted_twice('dbtool -h db -pw secret\nThe secret word.', redactor) == (
        f'dbtool -h db -pw {PASSWORD_1}\nThe {PASSWORD_1} word.'
    )


def test_a_mysql_client_and_a_table_client_each_keep_their_own_reading() -> None:
    text = f'mysql -u root -p{V} && sqlcmd -U sa -P {W}'
    assert redacted_twice(text) == f'mysql -u root -p{PASSWORD_1} && sqlcmd -U sa -P {PASSWORD_2}'


def test_an_empty_table_reads_no_client() -> None:
    text = f'sqlcmd -U sa -P {V}'
    assert redacted_twice(text, table_redactor([])) == text


def test_a_deployment_table_adds_clients() -> None:
    added = table_redactor(DEFAULT_PASSWORD_OPTION_CLIENTS | {'oc login -p', 'dbtool -pw'})
    lines = [f'oc login -u dev -p {V}', f'dbtool -h db -pw {V}']

    for line in [*lines, f'sqlcmd -U sa -P {V}']:
        assert redacted_twice(line, added) == line.replace(V, PASSWORD_1)
    for line in lines:
        assert redacted_twice(line) == line


@pytest.mark.parametrize(
    'build',
    [
        lambda: Redactor(default_rules(password_option_clients=['oc login -p'])),
        lambda: Redactor(default_rules(), password_option_clients=['oc login -p']),
        lambda: Redactor([veto(widen(FakeStage('model')), by=Allowlist(password_option_clients=[])), *default_rules()]),
        lambda: Redactor(default_steps(FakeStage('model'), password_option_clients=[])),
    ],
    ids=['rules differ', 'redactor differs', 'allowlist differs', 'default steps differ'],
)
def test_a_redactor_refuses_stages_whose_password_option_clients_differ_from_its_own(build: Callable[[], object]) -> None:
    with pytest.raises(ConfigurationError, match='password option clients'):
        build()


@pytest.mark.parametrize(
    'build',
    [
        lambda: Redactor(default_rules()),
        lambda: Redactor(default_steps(FakeStage('model'), password_option_clients=[]), password_option_clients=[]),
        lambda: Redactor([FakeStage('s')], password_option_clients=[]),
    ],
    ids=['rules', 'same table everywhere', 'stage without the attribute'],
)
def test_a_redactor_whose_stages_read_its_password_option_clients_builds(build: Callable[[], object]) -> None:
    """Controls: the first on both trees, the last two only where the redactor takes the setting."""
    build()


ENTRY_POINTS: dict[str, Callable[[Collection[str]], object]] = {
    'url credentials': lambda value: UrlCredentials(password_option_clients=value),
    'keywords': lambda value: Keywords(password_option_clients=value),
    'allowlist': lambda value: Allowlist(password_option_clients=value),
    'redactor': lambda value: Redactor([FakeStage('s')], password_option_clients=value),
    'default rules': lambda value: default_rules(password_option_clients=value),
    'default steps': lambda value: default_steps(FakeStage('model'), password_option_clients=value),
}


@pytest.mark.parametrize('build', ENTRY_POINTS.values(), ids=ENTRY_POINTS.keys())
@pytest.mark.parametrize('value', ['sqlcmd -P', cast(Any, 5)], ids=['single string', 'number'])
def test_every_entry_point_refuses_a_value_that_is_no_collection_of_strings(
    build: Callable[[Collection[str]], object], value: Collection[str]
) -> None:
    with pytest.raises(ConfigurationError, match='password_option_clients must be a collection of strings'):
        build(value)


@pytest.mark.parametrize('build', ENTRY_POINTS.values(), ids=ENTRY_POINTS.keys())
@pytest.mark.parametrize('value', [['sqlcmd'], ['-P'], [cast(Any, 5)]], ids=['no option', 'no client', 'no string'])
def test_every_entry_point_refuses_a_malformed_entry(build: Callable[[Collection[str]], object], value: list[str]) -> None:
    message = 'password_option_clients entries must be client words followed by one option'
    with pytest.raises(ConfigurationError, match=message):
        build(value)


def test_a_model_finding_on_part_of_the_value_grows_to_the_value_and_leaves_the_option() -> None:
    """Read on one pass: the fixed spans of the stand-in stage point into the first text."""
    text = f'sqlcmd -U sa -P {V}'
    start = text.index(V)
    model = FakeStage('model', spans=[Span(start, start + 4, Kind.SECRET)])
    redactor = Redactor([veto(widen(model), by=Allowlist()), *default_rules()])
    assert redactor.redact(text) == f'sqlcmd -U sa -P {PASSWORD_1}'

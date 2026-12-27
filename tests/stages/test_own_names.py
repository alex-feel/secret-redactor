"""Tests of the reading of a value written right after a name that equals it.

Every value is a plain word or is built from parts at run time.
"""

from typing import SupportsIndex

import pytest

from secret_redactor.stages._own_names import under_own_name
from secret_redactor.stages._own_names import value_core
from secret_redactor.stages._password_option_clients import DEFAULT_PASSWORD_OPTION_CLIENTS
from secret_redactor.stages._password_option_clients import password_options

URL_USER = 'https://' + 'token:token' + '@example.com/'


def own(text: str, value: str) -> bool:
    """Read the last occurrence of a value in a text.

    Returns:
        Whether that occurrence stands under its own name.
    """
    start = text.rindex(value)
    return under_own_name(text, start, start + len(value))


UNDER_ITS_OWN_NAME = {
    'equals sign': ('password=password', 'password'),
    'after a semicolon': ('Server=db;Password=Password;', 'Password'),
    'colon and equals sign': ('pwd:=pwd', 'pwd'),
    'quoted name and arrow': ("'password' => password", 'password'),
    'option with blanks around the sign': ('--password = password', 'password'),
    'quoted name and quoted value': ('"password": "password"', 'password'),
    'quoted name glued to the sign': ('"password"="password"', 'password'),
    'last part of a dotted name': ('config.password=password', 'password'),
    'one dash and a blank': ('-password password', 'password'),
    'two dashes and a blank': ('--password password', 'password'),
    'two dashes before a quoted name': ('--"password" = password', 'password'),
    'query parameter': ('https://example.com/login?user=app&password=password', 'password'),
    'name with an underscore': ('api_key=apikey', 'apikey'),
    'attribute with blanks': ('self.token = token', 'token'),
    'longer name with an underscore': ('db_password=dbpassword', 'dbpassword'),
    'value with a trailing comma': ('Password=Password,', 'Password,'),
    'header name': ('X-Api-Key: X-Api-Key:', 'X-Api-Key:'),
    'URL user name that names a secret': (URL_USER, 'token'),
    'name in another alphabet': ('пароль=пароль', 'пароль'),
}

NOT_UNDER_ITS_OWN_NAME = {
    'another value': ('pwd:=pwd1', 'pwd1'),
    'a longer value': ('password=xpassword', 'xpassword'),
    'glued to the name': ('passwordpassword', 'password'),
    'name inside a hyphenated word': ('x-password=password', 'password'),
    'value under another name': ('password: secret', 'secret'),
    'name that names no secret': ('user=user', 'user'),
    'URL user name that names no secret': ('root:root@', 'root'),
    'pair of plain words': ('admin:admin', 'admin'),
    'option value under another name': ('--password=root', 'root'),
    'value of marks only': ('password=_-_', '_-_'),
    'a blank without dashes': ('password password', 'password'),
}


@pytest.mark.parametrize(('text', 'value'), UNDER_ITS_OWN_NAME.values(), ids=UNDER_ITS_OWN_NAME.keys())
def test_a_value_right_after_a_name_equal_to_it_that_names_a_secret_stands_under_its_own_name(text: str, value: str) -> None:
    assert own(text, value)


@pytest.mark.parametrize(('text', 'value'), NOT_UNDER_ITS_OWN_NAME.values(), ids=NOT_UNDER_ITS_OWN_NAME.keys())
def test_a_value_after_another_name_or_no_name_does_not_stand_under_its_own_name(text: str, value: str) -> None:
    assert not own(text, value)


def long_name(length: int) -> str:
    """Build a name of a given length that ends in `_password`.

    Returns:
        The name.
    """
    return 'n' * (length - len('_password')) + '_password'


LENGTHS = [20, 79, 80, 81, 400]


@pytest.mark.parametrize('length', LENGTHS)
def test_a_name_of_any_length_is_read_before_a_sign(length: int) -> None:
    name = long_name(length)
    assert own(name + '=' + name, name)


@pytest.mark.parametrize('length', LENGTHS)
def test_a_quoted_name_of_any_length_is_read(length: int) -> None:
    name = long_name(length)
    assert own('{"' + name + '": "' + name + '"}', name)


@pytest.mark.parametrize('length', LENGTHS)
def test_an_option_name_of_any_length_is_read(length: int) -> None:
    name = long_name(length)
    assert own('run --' + name + ' ' + name, name)


@pytest.mark.parametrize('blanks', [1, 90, 400])
def test_a_name_is_read_across_any_run_of_blanks_around_its_sign(blanks: int) -> None:
    assert own('password' + ' ' * blanks + '=' + '\t' * blanks + 'password', 'password')


@pytest.mark.parametrize('length', LENGTHS)
def test_a_name_longer_than_its_value_is_no_such_name(length: int) -> None:
    assert not own(long_name(length + len('password')) + '=password', 'password')


AFTER_A_PASSWORD_FLAG = {
    'flag': 'mysql -u root -ppassword',
    'quote before the flag': '"-p\'password',
    'quote after the flag': 'mysql -p"password',
    'escaped double quote': 'mysql -p\\"password',
    'escaped single quote': "mysql -p\\'password",
    'capital letter': 'mysql -pPassword',
    'another tool': 'sshpass -ppassword',
}


@pytest.mark.parametrize('text', AFTER_A_PASSWORD_FLAG.values(), ids=AFTER_A_PASSWORD_FLAG.keys())
def test_the_word_password_glued_to_a_p_flag_at_a_token_start_stands_under_the_flags_name(text: str) -> None:
    value = text[text.index('-p') + 2 :].lstrip('\\"\'')
    assert own(text, value)


NOT_AFTER_A_PASSWORD_FLAG = {
    'another naming word': ('mysql -psecret', 'secret'),
    'pass': ('mysql -ppass', 'pass'),
    'passwd': ('mysql -ppasswd', 'passwd'),
    'token': ('mysql -ptoken', 'token'),
    'no token start': ('x-ppassword', 'password'),
}


@pytest.mark.parametrize(('text', 'value'), NOT_AFTER_A_PASSWORD_FLAG.values(), ids=NOT_AFTER_A_PASSWORD_FLAG.keys())
def test_another_word_after_a_p_flag_or_a_flag_inside_a_word_stands_under_no_name(text: str, value: str) -> None:
    """Controls on both trees."""
    assert not own(text, value)


def test_the_word_password_after_a_p_flag_and_a_blank_stands_under_no_name() -> None:
    """A control on both trees."""
    assert not own('mysql -p password', 'password')


def own_after_option(text: str, value: str, options: frozenset[str] | None = None) -> bool:
    """Read the last occurrence of a value in a text with the options of a password-option table.

    Returns:
        Whether that occurrence stands under its own name.
    """
    start = text.rindex(value)
    table = password_options(DEFAULT_PASSWORD_OPTION_CLIENTS) if options is None else options
    return under_own_name(text, start, start + len(value), password_options=table)


AFTER_A_PASSWORD_OPTION = {
    'sqlcmd': ('sqlcmd -P password', 'password'),
    'redis-cli': ('redis-cli -a password', 'password'),
    'redis-cli pass': ('redis-cli --pass password', 'password'),
    'docker login': ('docker login -p password', 'password'),
    'ldapsearch': ('ldapsearch -w password', 'password'),
    'tab': ('sqlcmd -P\tpassword', 'password'),
    'capital letter': ('sqlcmd -P Password', 'Password'),
    'capitals': ('sqlcmd -P PASSWORD', 'PASSWORD'),
    'double quote': ('sqlcmd -P "password', 'password'),
    'single quote': ("sqlcmd -P 'password", 'password'),
    'escaped quote': ('redis-cli -a \\"password', 'password'),
    'two blanks': ('sqlcmd -P  password', 'password'),
    'underscore': ('sqlcmd -P Pass_Word', 'Pass_Word'),
    'dash': ('sqlcmd -P pass-word', 'pass-word'),
    'sentence mark': ('sqlcmd -P password.', 'password.'),
    'marks at both ends': ('sqlcmd -P *password*', '*password*'),
}


@pytest.mark.parametrize(('text', 'value'), AFTER_A_PASSWORD_OPTION.values(), ids=AFTER_A_PASSWORD_OPTION.keys())
def test_the_word_password_after_a_password_option_and_blanks_stands_under_the_options_name(text: str, value: str) -> None:
    assert own_after_option(text, value)


NOT_AFTER_A_PASSWORD_OPTION = {
    'glued': ('sqlcmd -Ppassword', 'password'),
    'option inside a word': ('x-P password', 'password'),
    'user option': ('sqlcmd -u password', 'password'),
    'other option': ('tool -x password', 'password'),
    'secret': ('sqlcmd -P secret', 'secret'),
    'pass': ('sqlcmd -P pass', 'pass'),
    'passwd': ('sqlcmd -P passwd', 'passwd'),
    'token': ('sqlcmd -P token', 'token'),
    'longer word': ('sqlcmd -P password1', 'password1'),
}


@pytest.mark.parametrize(('text', 'value'), NOT_AFTER_A_PASSWORD_OPTION.values(), ids=NOT_AFTER_A_PASSWORD_OPTION.keys())
def test_another_word_or_another_option_stands_under_no_options_name(text: str, value: str) -> None:
    """Controls on both trees."""
    assert not own_after_option(text, value)


def test_the_word_password_after_an_option_reads_the_options_it_is_given() -> None:
    assert not own('sqlcmd -P password', 'password')
    assert own_after_option('dbtool -h db -pw password', 'password', password_options(frozenset({'dbtool -pw'})))
    assert not own_after_option('dbtool -h db -pw password', 'password')


class CountedText(str):
    """A text that counts the characters read from it one at a time."""

    read = 0

    def __getitem__(self, key: SupportsIndex | slice, /) -> str:
        if not isinstance(key, slice):
            self.read += 1
        return super().__getitem__(key)


MEGABYTE = 1_000_000
LONG_RUNS = {
    'letters': 'n' * MEGABYTE + '=',
    'letters and underscores': 'n_' * (MEGABYTE // 2) + '=',
    'quoted letters': '"' + 'n' * MEGABYTE + '": "',
    'letters after two dashes': '--' + 'n' * MEGABYTE + ' ',
}


@pytest.mark.parametrize('run', LONG_RUNS.values(), ids=LONG_RUNS.keys())
def test_a_megabyte_of_name_characters_is_read_only_as_far_as_the_value_is_long(run: str) -> None:
    text = CountedText(run + 'password')
    start = len(run)

    assert not under_own_name(text, start, len(text))
    assert text.read < 100


@pytest.mark.parametrize(
    ('value', 'core'),
    [
        ('password,', 'password'),
        ('(password)', 'password'),
        ('"Pass_Word"', 'password'),
        ('_db-password_', 'dbpassword'),
        ('X-Api-Key:', 'xapikey'),
        ('_-_', ''),
    ],
)
def test_the_core_of_a_value_drops_its_edge_marks_and_folds_case_underscores_and_dashes(value: str, core: str) -> None:
    assert value_core(value) == core

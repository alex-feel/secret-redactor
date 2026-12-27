"""Tests of the setting that names the clients taking their password as the word after one of their options."""

from collections.abc import Collection
from typing import Any
from typing import cast

import pytest

from secret_redactor import ConfigurationError
from secret_redactor.stages._password_option_clients import DEFAULT_PASSWORD_OPTION_CLIENTS
from secret_redactor.stages._password_option_clients import password_option_clients_setting
from secret_redactor.stages._password_option_clients import password_options

DEFAULT_ENTRIES = {
    'sqlcmd -P',
    'bcp -P',
    'osql -P',
    'mosquitto_pub -P',
    'mosquitto_sub -P',
    'redis-cli -a',
    'redis-cli --pass',
    'sshpass -p',
    'mongosh -p',
    'mongodump -p',
    'mongorestore -p',
    'mongoexport -p',
    'mongoimport -p',
    'cqlsh -p',
    'docker login -p',
    'podman login -p',
    'nerdctl login -p',
    'cf login -p',
    'helm registry login -p',
    'ldapsearch -w',
    'ldapmodify -w',
    'ldapadd -w',
    'ldapdelete -w',
    'ldapwhoami -w',
}


def test_the_default_holds_the_documented_entries() -> None:
    assert frozenset(DEFAULT_ENTRIES) == DEFAULT_PASSWORD_OPTION_CLIENTS
    assert isinstance(DEFAULT_PASSWORD_OPTION_CLIENTS, frozenset)


def test_the_setting_keeps_single_spaces_between_the_words_of_an_entry() -> None:
    checked = password_option_clients_setting(['helm  registry\tlogin -p'])

    assert checked == frozenset({'helm registry login -p'})
    assert isinstance(checked, frozenset)


@pytest.mark.parametrize('value', ['sqlcmd -P', 5], ids=['single string', 'number'])
def test_a_value_that_is_no_collection_of_strings_is_refused(value: object) -> None:
    with pytest.raises(ConfigurationError, match='password_option_clients must be a collection of strings'):
        password_option_clients_setting(cast(Any, value))


@pytest.mark.parametrize(
    'entries',
    [
        [5],
        [''],
        ['sqlcmd'],
        ['-P'],
        ['sqlcmd P'],
        ['sqlcmd -P -U'],
        ['sqlcmd ---pass'],
        ['sqlcmd --pass=x'],
        ['sqlcmd -'],
        ['sqlcmd --'],
        ['sqlcmd -9'],
        ['-x sqlcmd -P'],
        ['.x -p'],
        ['sql/cmd -P'],
    ],
    ids=[
        'no string',
        'empty',
        'no option',
        'no client',
        'no dash',
        'option before the last word',
        'three dashes',
        'equals sign',
        'one dash alone',
        'two dashes alone',
        'digit after the dash',
        'client word opening with a dash',
        'client word opening with a dot',
        'slash in a client word',
    ],
)
def test_an_entry_that_is_not_client_words_followed_by_one_option_is_refused(entries: list[object]) -> None:
    message = 'password_option_clients entries must be client words followed by one option'
    with pytest.raises(ConfigurationError, match=message):
        password_option_clients_setting(cast(Any, entries))


@pytest.mark.parametrize(
    'entries',
    [[], ['redis-cli --pass'], ['dbtool -pw'], ('sqlcmd -P',), {'sqlcmd -P'}],
    ids=['empty', 'two dashes', 'option of several letters', 'tuple', 'set'],
)
def test_every_collection_of_well_formed_entries_is_accepted(entries: Collection[str]) -> None:
    assert password_option_clients_setting(entries) == frozenset(entries)


def test_the_options_of_a_table_are_the_last_word_of_each_entry() -> None:
    assert password_options(DEFAULT_PASSWORD_OPTION_CLIENTS) == {'-P', '-a', '--pass', '-p', '-w'}
    assert password_options(frozenset({'dbtool -pw'})) == {'-pw'}
    assert password_options(frozenset()) == frozenset()

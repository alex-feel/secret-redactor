"""Acceptance tests of a copy of a found value right after a one-letter option, through the public API.

Every value is made up and built from parts at run time.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules

V = 'Qz7' + 'mwK2pL'
U = 'app' + 'user1'
K = 'sec-' + 'token-' + '77'
P = 'my-' + 'token-12'
W = 'Zx9Qw' + '3Lm7'

PASSWORD_1 = '[redacted ' + 'password 1]'
SECRET_1 = '[redacted ' + 'secret 1]'
TOKEN_1 = '[redacted ' + 'token 1]'
TOKEN_2 = '[redacted ' + 'token 2]'


def redacted_twice(text: str) -> str:
    """Redact a text with the rules and check that a second call changes nothing.

    Returns:
        The redacted text.
    """
    redactor = Redactor(default_rules())
    once = redactor.redact(text)
    assert redactor.redact(once) == once
    return once


REPLACED = {
    'sshpass': (
        'password: ' + V + '\nsshpass -p' + V + ' ssh deploy@example.com',
        'password: ' + PASSWORD_1 + '\nsshpass -p' + PASSWORD_1 + ' ssh deploy@example.com',
    ),
    'backtick': (
        'password=' + V + ' then run `mysql -p' + V + '`',
        'password=' + PASSWORD_1 + ' then run `mysql -p' + PASSWORD_1 + '`',
    ),
    'json array': (
        'password=' + V + '\ntest: ["CMD", "mysqladmin", "ping", "-p' + V + '"]',
        'password=' + PASSWORD_1 + '\ntest: ["CMD", "mysqladmin", "ping", "-p' + PASSWORD_1 + '"]',
    ),
    'single quote': (
        'password=' + V + " and '-p" + V + "'",
        'password=' + PASSWORD_1 + " and '-p" + PASSWORD_1 + "'",
    ),
    'parenthesis': ('password=' + V + ' (-p' + V + ')', 'password=' + PASSWORD_1 + ' (-p' + PASSWORD_1 + ')'),
    'bracket': ('password=' + V + ' [-p' + V + ']', 'password=' + PASSWORD_1 + ' [-p' + PASSWORD_1 + ']'),
    'brace': ('password=' + V + ' {-p' + V + '}', 'password=' + PASSWORD_1 + ' {-p' + PASSWORD_1 + '}'),
    'start of the text': ('-p' + V + ' is password=' + V, '-p' + PASSWORD_1 + ' is password=' + PASSWORD_1),
    'tab': ('password=' + V + '\t-p' + V, 'password=' + PASSWORD_1 + '\t-p' + PASSWORD_1),
    'no-break space': ('password=' + V + '\xa0-p' + V, 'password=' + PASSWORD_1 + '\xa0-p' + PASSWORD_1),
    'line break': ('password=' + V + '\n-p' + V, 'password=' + PASSWORD_1 + '\n-p' + PASSWORD_1),
    'capital letter': ('password=' + V + ' -P' + V, 'password=' + PASSWORD_1 + ' -P' + PASSWORD_1),
    'sentence mark': ('password=' + V + ' -p' + V + '.', 'password=' + PASSWORD_1 + ' -p' + PASSWORD_1 + '.'),
}


def test_a_password_typed_again_after_a_one_letter_option_takes_the_number_of_its_first_place() -> None:
    """After a MySQL client the value glued to `-p` is found there and keeps the number of its first place."""
    text = 'DB_PASSWORD=' + V + '\nmysql -u app -p' + V + ' shop'
    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert redaction.text == 'DB_PASSWORD=' + PASSWORD_1 + '\nmysql -u app -p' + PASSWORD_1 + ' shop'
    assert [finding.stages == () for finding in redaction.findings] == [False, False]
    assert redacted_twice(text) == redaction.text


@pytest.mark.parametrize(('text', 'expected'), REPLACED.values(), ids=REPLACED.keys())
def test_a_copy_right_after_a_one_letter_option_at_a_token_start_is_replaced(text: str, expected: str) -> None:
    assert redacted_twice(text) == expected


def test_two_values_each_copied_after_an_option_keep_their_own_numbers() -> None:
    text = 'password=' + V + ' secret=' + U + 'x9\nmysql -p' + V + ' -s' + U + 'x9'
    assert redacted_twice(text).endswith('\nmysql -p' + PASSWORD_1 + ' -s' + SECRET_1)


LEFT = {
    'two letters': ' -xp' + V,
    'long option': ' --p' + V,
    'digit as the option': ' -1' + V,
    'letter outside ascii': ' -ж' + V,
    'dash glued to a word': ' abc-p' + V,
    'dash after an equals sign': ' OPTS=-p' + V,
    'dash after a comma': ' a,-p' + V,
    'dash after an angle bracket': ' <-p' + V + '>',
    'dash after a guillemet': ' »-p' + V,
    'letter after the value': ' -p' + V + 'x',
}


@pytest.mark.parametrize('tail', LEFT.values(), ids=LEFT.keys())
def test_an_occurrence_after_anything_but_a_one_letter_option_at_a_token_start_stays_as_written(tail: str) -> None:
    assert redacted_twice('password=' + V + tail) == 'password=' + PASSWORD_1 + tail


def test_a_one_letter_option_argument_equal_to_a_found_value_is_replaced_with_it() -> None:
    """A one-letter option argument equal to a found value is replaced with it, as a copy of that value."""
    namespace = 'token=' + V + '\nkubectl -n' + V + ' get pods'
    user_name = 'password=' + U + '\nmysql -u' + U + ' -p' + U

    assert redacted_twice(namespace) == 'token=' + TOKEN_1 + '\nkubectl -n' + TOKEN_1 + ' get pods'
    assert redacted_twice(user_name) == 'password=' + PASSWORD_1 + '\nmysql -u' + PASSWORD_1 + ' -p' + PASSWORD_1


def test_a_naming_word_inside_a_copy_after_a_one_letter_option_names_nothing_after_it() -> None:
    """A naming word inside the copy after a one-letter option names nothing after it, so the value there stays."""
    text = 'password=' + K + '\nmysql -p' + K + ' next: ' + W
    assert redacted_twice(text) == 'password=' + PASSWORD_1 + '\nmysql -p' + PASSWORD_1 + ' next: ' + W


def test_a_value_replaced_only_inside_a_longer_finding_is_replaced_after_a_one_letter_option() -> None:
    """A credential value that a rule reports alone inside a longer finding is copied after a one-letter option.

    The value starts and ends with a letter or digit, so its occurrence after `-p` is replaced, and the
    naming word inside it names nothing after it, so a second pass changes nothing. After a MySQL
    client the value glued to `-p` is found where it stands, as a password position.
    """
    text = 'AUTH_TOKEN="Authorization: Bearer ' + P + '"\nmysql -p' + P + ' `repo/admin`'

    assert redacted_twice(text) == 'AUTH_TOKEN="' + TOKEN_1 + '"\nmysql -p' + PASSWORD_1 + ' `repo/admin`'

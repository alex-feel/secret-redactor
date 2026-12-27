"""Acceptance tests of the field written after a short own value of a naming word, as in `password=P2, appName=...`.

A field written after a short symbol of letters and digits that a naming word carries, glued to the
word's own separator, is the next field of a list, not the word's value: it comes back as written,
while a later value in hexadecimal digits alone that holds a digit, as a digest or a signature is
written, is still read and replaced. Every secret-like value is made up and built from parts at run
time.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules
from tests.stages import russian

HEX40 = ('3f9a1c07be52' + 'd84e6a0f') * 2
HEX32 = HEX40[:32]
HEX8 = HEX40[:8]
HEX64 = HEX40 + HEX40[:24]
RANDOM = 'Hk4qZ8wN' + '2pR7tV5mX3bJ'
"""Twenty letters and digits."""
UUID = '-'.join((HEX40[:8], HEX40[8:12], '4' + HEX40[12:15], 'a' + HEX40[15:18], HEX40[18:30]))
APP = 'appName="Kiosk QA"'
APPLICATION = 'приложение'
"""'application', the next name of a list written in Russian."""
T1 = '[redacted ' + 'token 1]'
P1 = '[redacted ' + 'password 1]'

RULES = Redactor(default_rules())


def redacted(text: str) -> str:
    """Redact with the default rules and check that a second call changes nothing.

    Returns:
        The redacted text.
    """
    first = RULES.redact(text)
    assert RULES.redact(first) == first
    return first


@pytest.mark.parametrize(
    'separator',
    [', ', '; ', ' ', '   ', '\t'],
    ids=['comma', 'semicolon', 'one blank', 'several blanks', 'tab'],
)
def test_the_next_field_after_a_short_own_value_comes_back_as_written(separator: str) -> None:
    line = 'token=v1' + separator + APP

    assert redacted(line) == line


@pytest.mark.parametrize(
    'line',
    [
        'token=a, ' + APP,
        'token=v1, appName:="Kiosk QA"',
        'token=v1, appName: "Kiosk QA"',
        'token:v1, ' + APP,
        'token:=v1, ' + APP,
        'token—v1, ' + APP,
        'token=v1 --branch=release/2026-12',
        'login=L2, password=P2, ' + APP,
        'login=L2, password=P2 ' + APP,
        'login=L4&password=P4&client="Atlas Portal"',
        'passphrase=P2, ' + APP,
        russian.PASSWORD + '=v1, ' + APPLICATION + '="Kiosk QA"',
        'token=v1, ' + APP + ', sig=' + HEX40,
    ],
    ids=[
        'one-character own value',
        'next field with a colon and an equals sign',
        'next field with a colon',
        'own colon',
        'own colon and equals sign',
        'own dash',
        'next option',
        'test step with a comma',
        'test step with a blank',
        'connection-string parameters',
        'another naming word',
        'names in another alphabet',
        'hexadecimal value after the first long value',
    ],
)
def test_a_listed_field_after_a_short_own_value_comes_back_as_written(line: str) -> None:
    assert redacted(line) == line


@pytest.mark.parametrize(
    ('line', 'expected'),
    [
        ('token=ab12cd3, ' + APP, 'token=' + T1 + ', ' + APP),
        ('password=ab1, ' + APP, 'password=' + P1 + ', ' + APP),
        ('--password=ab1, ' + APP, '--password=' + P1 + ', ' + APP),
        ('password=P2XYZW1, ' + APP, 'password=' + P1 + ', ' + APP),
    ],
    ids=[
        'own value one below the minimum length',
        'own value in a credential position',
        'own option value in a credential position',
        'seven-character own value before a list comma',
    ],
)
def test_a_replaced_own_value_leaves_the_next_field_as_written(line: str, expected: str) -> None:
    assert redacted(line) == expected


@pytest.mark.parametrize(
    'line',
    [
        'token=v1, note=' + RANDOM,
        'token=v1, note="' + RANDOM + '"',
        'token=v1, apiId=' + UUID,
        'token=v1, digest=sha256:' + HEX64,
        'token=v1, machine=' + ':'.join((HEX8,) * 3),
        'token=v1, sig=0X' + HEX40.upper(),
        'token=v1, sig=' + HEX40 + '.' + ' done',
        'token=v1, sig=' + HEX40 + ')' + ' done',
        'token=v1, sig=' + HEX40 + ']' + ' done',
        'token=v1, sig=' + HEX40 + '>' + ' done',
        'token=v1, sig=' + HEX40 + ':' + ' done',
        'token=v1, sig=' + HEX40 + '!' + ' done',
        'token=v1, sig=' + HEX40 + '?' + ' done',
        'token=v1, sig=' + HEX40 + '&ts=1700000000',
        'token=v1, region=eu1, note=' + RANDOM,
    ],
    ids=[
        'random value',
        'quoted random value',
        'uuid',
        'prefixed digest',
        'colon-separated ids',
        'upper-case prefix',
        'hex before a period',
        'hex before a closing parenthesis',
        'hex before a closing bracket',
        'hex before a closing angle bracket',
        'hex before a colon',
        'hex before an exclamation mark',
        'hex before a question mark',
        'hex before a query field',
        'random value in a third field',
    ],
)
def test_a_later_value_of_another_form_is_left_to_the_other_stages(line: str) -> None:
    """The cost: such a value after a short own value is left to the other stages and to a model stage."""
    assert redacted(line) == line


@pytest.mark.parametrize(
    ('line', 'expected'),
    [
        ('token=v1, sig=' + HEX8, 'token=v1, sig=' + T1),
        ('token=v1, sig=' + HEX32, 'token=v1, sig=' + T1),
        ('token=v1, sig=' + HEX64, 'token=v1, sig=' + T1),
        ('token=v1, digest=' + HEX40, 'token=v1, digest=' + T1),
        ('token=v1, sig=0x' + HEX40, 'token=v1, sig=' + T1),
        ('token=v1, sig=' + HEX40.upper(), 'token=v1, sig=' + T1),
        ('token=v1, sig=' + HEX40 + ', user=ops', 'token=v1, sig=' + T1 + ', user=ops'),
        ('token=v1, sig=' + HEX40 + ';', 'token=v1, sig=' + T1),
        ('token=v1, region=eu1, sig=' + HEX40, 'token=v1, region=eu1, sig=' + T1),
        ('token=v1, region=eu1, tier=b2, sig=' + HEX40, 'token=v1, region=eu1, tier=b2, sig=' + T1),
        ('password=P2, token=' + RANDOM, 'password=P2, token=' + T1),
        ('token=v1, password=' + RANDOM, 'token=v1, password=' + P1),
        ('token=v1, commit=' + HEX40, 'token=v1, commit=' + T1),
        ('token=v1, deviceId="' + HEX32 + '"', 'token=v1, deviceId="' + T1 + '"'),
    ],
    ids=[
        '8 hex digits',
        '32 hex digits',
        '64 hex digits',
        'digest',
        'lowercase prefix',
        'upper-case digits',
        'final comma before another field',
        'final semicolon',
        'third field',
        'fourth field',
        'later naming word after a step symbol',
        'later naming word with its own value',
        'harmless commit id',
        'harmless quoted device id',
    ],
)
def test_a_hexadecimal_later_value_or_a_later_naming_word_stays_replaced(line: str, expected: str) -> None:
    assert redacted(line) == expected


def test_a_later_naming_word_replaces_its_value_under_its_own_kind() -> None:
    assert redacted('token=v1, secret=' + RANDOM) == 'token=v1, secret=[redacted ' + 'secret 1]'


@pytest.mark.parametrize(
    'line',
    [
        'token= v1, ' + APP,
        'token =v1, ' + APP,
        'token=P-2, ' + APP,
        'token=p.2, ' + APP,
        'token=***, ' + APP,
        'token="v1", ' + APP,
        'token: , ' + APP,
    ],
    ids=[
        'blank after the separator',
        'blank before the separator',
        'own value with a dash',
        'own value with a period',
        'masked own value',
        'quoted own value',
        'no own value',
    ],
)
def test_the_field_after_a_value_of_another_form_stays_replaced(line: str) -> None:
    assert redacted(line) == line.replace('"Kiosk QA"', '"' + T1 + '"')


@pytest.mark.parametrize(
    ('line', 'expected'),
    [
        ('token=ab12cd34, ' + APP, 'token=' + T1 + ', ' + APP),
        ('token=v1, ---app="Kiosk QA"', 'token=v1, ---app="' + T1 + '"'),
        ('token=v1, 9app="Kiosk QA"', 'token=v1, 9app="' + T1 + '"'),
        ('token=t1 then "Refund flow two"', 'token=t1 then "' + T1 + '"'),
        ('token=t1 then "' + HEX40 + '"', 'token=t1 then "' + T1 + '"'),
        ('password changed for user=alice@example.com', 'password changed for user=' + P1),
        ('https://ops:ab1@example.com/x, ' + APP, 'https://ops:' + P1 + '@example.com/x, ' + APP),
        (
            'Server=db.example.com;Password=ab1;Application Name=Kiosk QA Main',
            'Server=db.example.com;Password=' + P1 + ';Application Name=Kiosk QA Main',
        ),
        ('token=v1 https://example.com/x ' + APP, 'token=v1 https://example.com/x appName="' + T1 + '"'),
    ],
    ids=[
        'own value of the minimum length',
        'three dashes',
        'digit first',
        'prose',
        'hex value in prose',
        'another name after a naming word without an own value',
        'url password',
        'connection-string password',
        'url between the fields',
    ],
)
def test_a_line_outside_the_rule_reads_as_before(line: str, expected: str) -> None:
    assert redacted(line) == expected


@pytest.mark.parametrize(
    ('line', 'expected'),
    [
        ('token=v1,' + APP, 'token=' + T1 + '"Kiosk QA"'),
        ('password=P4,' + APP, 'password=' + P1 + '"Kiosk QA"'),
    ],
    ids=['comma after a naming word', 'comma after a connection-string parameter'],
)
def test_a_mark_glued_to_the_next_name_is_read_into_the_own_value(line: str, expected: str) -> None:
    assert redacted(line) == expected


def test_an_ampersand_glued_to_the_next_name_gives_the_name_back_as_an_empty_field() -> None:
    assert redacted('token=v1&' + APP) == 'token=' + T1 + '&' + APP


def test_an_ampersand_glued_to_the_next_name_ends_the_value_of_a_connection_string_parameter() -> None:
    line = 'password=P4&' + APP

    assert redacted(line) == line


@pytest.mark.parametrize(
    'line',
    [
        'login=L2, password=P2, region=eu1',
        'token=[redacted token 1], ' + APP,
        'token=v1, appName=[redacted password 1]',
        'token=v1,\n' + APP,
    ],
    ids=['step symbol before a plain field', 'placeholder as own value', 'placeholder in the later field', 'line break'],
)
def test_a_line_outside_the_rule_comes_back_as_written(line: str) -> None:
    assert redacted(line) == line

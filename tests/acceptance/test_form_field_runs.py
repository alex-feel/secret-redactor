"""Acceptance tests of a run of form fields joined by `&` beside a secret: its plain fields come back.

A finding a rule stage reads across such a run loses each field whose name names no secret and whose
value is a lowercase word, a mail address, an http(s) URL or nothing, while a quoted value, the value
of a setting, a signed run, a run inside a URL and a run joined by `\\&` stay replaced as before. Every
secret-like value is made up and built from parts at run time.
"""

import random

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import default_rules

_RNG = random.Random(20261226)
V = 'K' + synth.random_string(_RNG, synth.ALNUM, 16) + '7'
"""A made-up secret of 18 letters and digits."""
W = 'Z' + synth.random_string(_RNG, synth.ALNUM, 16) + '4'
"""A second made-up value of the same form."""
TOKEN = 'gh' + 'p_' + synth.random_string(_RNG, synth.ALNUM, 36)
"""A made-up token of a provider shape, built at run time."""
P1 = '[redacted ' + 'password 1]'
T1 = '[redacted ' + 'token 1]'

RULES = Redactor(default_rules())


def redacted(text: str, redactor: Redactor = RULES) -> str:
    """Redact and check that a second call changes nothing.

    Returns:
        The redacted text.
    """
    first = redactor.redact(text)
    assert redactor.redact(first) == first
    return first


def test_plain_fields_beside_a_password_come_back() -> None:
    assert redacted(f'username=bob&password={V}&scope=read') == f'username=bob&password={P1}&scope=read'


@pytest.mark.parametrize(
    'field',
    ['contact=bob@example.com', 'redirect_uri=https%3A%2F%2Fexample.org%2Fcb', 'state='],
    ids=['mail address', 'percent-encoded url', 'empty value'],
)
def test_a_mail_address_an_encoded_url_and_an_empty_value_come_back(field: str) -> None:
    assert redacted(f'username=bob&password={V}&{field}') == f'username=bob&password={P1}&{field}'


def test_a_number_stays_replaced() -> None:
    assert redacted(f'username=bob&password={V}&limit=5') == f'username=bob&password={P1}'


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'"secret": "{V}&scope=read"', '"secret": "[redacted secret 1]"'),
        (f'secret: {V}&scope=read', 'secret: [redacted secret 1]'),
        (f'X-Api-Key: {V}&scope=read', 'X-Api-Key: [redacted api key 1]'),
        (f'secret = {V}&scope=read', 'secret = [redacted secret 1]'),
        (f'export SECRET_KEY={V}&scope=read', 'export SECRET_KEY=[redacted secret 1]'),
        (f'username=bob&password={V}&scope=read&sig={W}', f'username={P1}'),
        (
            f'https://example.org/cb?username=bob&password={V}&scope=read',
            f'https://example.org/cb?username=bob&password={P1}&scope=read',
        ),
        (f'curl -d user=bob\\&password={V}\\&scope=read', f'curl -d user={P1}'),
    ],
    ids=[
        'quoted value',
        'yaml value',
        'header value',
        'spaced assignment',
        'environment assignment',
        'signed run',
        'url',
        'escaped',
    ],
)
def test_a_kept_position_stays_replaced_as_before(text: str, expected: str) -> None:
    """A control: each line reads so without the cut too; dropping the guard of its position turns it."""
    assert redacted(text) == expected


def test_a_form_body_quoted_as_a_whole_gives_its_plain_fields_back() -> None:
    text = f'curl -d "user=bob&password={V}&scope=read"'

    assert redacted(text) == f'curl -d "user=bob&password={P1}&scope=read"'


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'"пароль": "{V}&scope=read"', f'"пароль": "{P1}"'),
        (f"'password' => '{V}&scope=read'", f"'password' => '{P1}'"),
        (f'password := {V}&scope=read', f'password := {P1}'),
        (f"$config['password'] = '{V}&scope=read'", f"$config['password'] = '{P1}'"),
        (f'data[password]: {V}&scope=read', f'data[password]: {P1}'),
    ],
    ids=['name in other letters', 'hash arrow', 'colon equals', 'bracketed name quoted', 'bracketed name with a colon'],
)
def test_a_value_under_a_widened_kept_position_stays_replaced_as_before(text: str, expected: str) -> None:
    """A control: each line reads so without the cut too; reading only the measured names would turn it."""
    assert redacted(text) == expected


def test_a_form_body_under_a_naming_word_of_another_script_stays_replaced_as_before() -> None:
    """A control: the line reads so without the cut too."""
    assert redacted(f'"пароль": "user=bob&password={V}&scope=read"') == f'"пароль": "{P1}"'


def test_a_form_body_under_a_name_that_names_nothing_gives_its_plain_fields_back() -> None:
    text = f'"тело": "user=bob&password={V}&scope=read"'

    assert redacted(text) == f'"тело": "user=bob&password={P1}&scope=read"'


@pytest.mark.parametrize('value', [V, TOKEN, '***'], ids=['random secret', 'provider token', 'stand-in'])
@pytest.mark.parametrize(
    ('before', 'after'),
    [
        ('PASSWORD ?= ', ''),
        ('PASSWORD += ', ''),
        ('password ||= "', '"'),
        ("$password .= '", "'"),
        ('if password == "', '":'),
    ],
    ids=['makefile conditional', 'makefile append', 'or-assign', 'php append', 'comparison'],
)
def test_a_value_after_an_operator_that_ends_in_equals_stays_replaced_as_before(value: str, before: str, after: str) -> None:
    """A control: each line reads so without the cut too; reading `=` as the only separator would turn it."""
    kind = T1 if value is TOKEN else P1

    assert redacted(f'{before}{value}&scope=read{after}') == f'{before}{kind}{after}'


def test_a_form_body_after_an_operator_under_a_name_that_names_nothing_gives_its_plain_fields_back() -> None:
    text = f'BODY ?= user=bob&password={V}&scope=read'

    assert redacted(text) == f'BODY ?= user=bob&password={P1}&scope=read'


def test_a_bracketed_field_name_glued_to_the_equals_sign_gives_its_plain_fields_back() -> None:
    assert redacted(f'user[name]=bob&user[password]={V}&scope=read') == f'{P1}&scope=read'


def test_a_form_body_quoted_as_a_whole_after_a_hash_arrow_gives_its_plain_fields_back() -> None:
    text = f"'body' => 'user=bob&password={V}&scope=read'"

    assert redacted(text) == f"'body' => 'user=bob&password={P1}&scope=read'"


def test_a_stand_in_beside_a_cut_field_comes_back() -> None:
    assert redacted(f'password=***&id={W}&scope=read') == f'password=***&id={P1}&scope=read'


def test_a_later_copy_of_the_secret_carries_the_placeholder_of_the_value_in_the_run() -> None:
    text = f'username=bob&password={V}&scope=read\nretry with {V} later'

    assert redacted(text) == f'username=bob&password={P1}&scope=read\nretry with {P1} later'


def test_with_three_letters_on_the_redactor_and_the_rules_a_two_letter_field_stays_replaced() -> None:
    redactor = Redactor(default_rules(min_field_name_letters=3), min_field_name_letters=3)
    text = f'username=bob&password={V}&sc=read'

    assert redacted(text, redactor) == f'username=bob&password={P1}'
    assert redacted(text) == f'username=bob&password={P1}&sc=read'

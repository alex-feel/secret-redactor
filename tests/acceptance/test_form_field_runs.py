"""Acceptance tests of a run of form fields joined by `&` beside a secret: its plain fields come back.

A finding a rule stage reads across such a run loses each field whose name names no secret and whose
value is a lowercase word, a mail address, an http(s) URL or nothing, while a quoted value, the value
of a setting, a signed run, a run inside a URL and a run joined by `\\&` stay replaced as before. Every
secret-like value is made up and built from parts at run time.
"""

import base64
import random
import re
from collections.abc import Callable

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


def _encoded(size: int, encode: Callable[[bytes], bytes], form: str) -> str:
    """Return an encoding of `size` random bytes that matches `form`."""
    while True:
        value = encode(_RNG.randbytes(size)).decode()
        if re.fullmatch(form, value):
            return value


PADDED = _encoded(32, base64.b64encode, '[A-Za-z][A-Za-z0-9]{42}=')
"""A made-up base64 value of letters and digits and one `=` of padding, which opens like a name and its `=`."""
PADDED_URL = _encoded(32, base64.urlsafe_b64encode, '[A-Za-z](?=.*[-_])[A-Za-z0-9_-]{42}=')
"""A made-up base64url value with `-` or `_` and one `=` of padding."""
TWO_PADS = _encoded(31, base64.b64encode, '[A-Za-z][A-Za-z0-9]{41}==')
"""A made-up base64 value with two `=` of padding."""
NO_PAD = _encoded(33, base64.b64encode, '[A-Za-z][A-Za-z0-9]{43}')
"""A made-up base64 value without padding."""
A1 = '[redacted ' + 'api key 1]'
P1 = '[redacted ' + 'password 1]'
S1 = '[redacted ' + 'secret 1]'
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


def test_kept_fields_that_follow_one_another_stay_one_finding() -> None:
    assert redacted(f'username=bob&password={V}&token={W}&scope=read') == f'username=bob&password={P1}&scope=read'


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


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'state={PADDED}&format=json', f'state={S1}&format=json'),
        (f'code={PADDED}&format=json&lang=en', f'code={S1}&format=json&lang=en'),
        (f'state={PADDED_URL}&format=json', f'state={S1}&format=json'),
        (
            f'curl -X POST -d "data={PADDED}&format=json" https://api.example.com/v1',
            f'curl -X POST -d "data={S1}&format=json" https://api.example.com/v1',
        ),
        (f'state={PADDED}&format=json&token={W}', f'state={S1}&format=json&token={T1}'),
    ],
    ids=['one plain field', 'two plain fields', 'base64url', 'form body in curl', 'beside a second secret'],
)
def test_a_value_that_ends_in_one_equals_sign_before_a_plain_field_stays_replaced(text: str, expected: str) -> None:
    assert redacted(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'password={PADDED}&format=json', f'password={P1}&format=json'),
        (
            f'grant_type=client_credentials&client_secret={PADDED}&scope=read',
            f'grant_type=client_credentials&client_secret={S1}&scope=read',
        ),
        (
            f'curl -d "grant_type=client_credentials&client_secret={PADDED}&scope=read" https://login.example.com/token',
            f'curl -d "grant_type=client_credentials&client_secret={S1}&scope=read" https://login.example.com/token',
        ),
        (
            f'client_id=app&client_secret={PADDED}&grant_type=client_credentials',
            f'client_id=app&client_secret={S1}&grant_type=client_credentials',
        ),
        (f'api_key={PADDED}&format=json&lang=en', f'api_key={A1}&format=json&lang=en'),
        (f'token={PADDED}&user=bob', f'token={T1}&user=bob'),
    ],
    ids=['password', 'token request', 'token request in curl', 'secret between plain fields', 'api key', 'token'],
)
def test_a_value_that_ends_in_one_equals_sign_under_a_secret_name_gives_the_plain_fields_after_it_back(
    text: str, expected: str
) -> None:
    assert redacted(text) == expected


@pytest.mark.parametrize(
    'head',
    ['a1', '__EVENTTARGET', '_csrf', 'grant__type', 'scope_'],
    ids=['digit', 'postback head', 'opening underscore', 'doubled mark', 'closing mark'],
)
def test_an_empty_first_field_whose_name_no_form_writes_is_taken_for_a_value_and_stays_replaced(head: str) -> None:
    text = f'data={head}=&user=bob&password={W}&scope=read'

    assert redacted(text) == f'data={S1}&user=bob&password={P1}&scope=read'


def test_a_setting_that_ends_in_one_equals_sign_stays_replaced_whole() -> None:
    assert redacted(f'STATE={PADDED}&format=json') == f'STATE={S1}'


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'BODY=user=&password={W}&scope=read', f'BODY=user=&password={P1}&scope=read'),
        (f'export BODY=user=&password={W}&scope=read', f'export BODY=user=&password={P1}&scope=read'),
        (f'user=bob&state={PADDED}&format=json', f'user=bob&state={S1}&format=json'),
        (f'state={PADDED}', f'state={S1}'),
        (f'state={PADDED}&limit=5', f'state={S1}'),
        (f'secret=user=&pass={W}&scope=read', f'secret={P1}'),
        (f'BODY=token=&user=bob&password={W}&scope=read', f'BODY=token=&user=bob&password={P1}&scope=read'),
        (f'data=token=&user=bob&password={W}&scope=read', f'data=token=&user=bob&password={P1}&scope=read'),
        (f'body=x=&user=bob&password={W}&scope=read', f'body=x=&user=bob&password={P1}&scope=read'),
        (f'state={TWO_PADS}&format=json', f'state={S1}&format=json'),
        (f'state={NO_PAD}&format=json', f'state={S1}&format=json'),
        ('token=v1&appName="Kiosk QA"', f'token={T1}&appName="Kiosk QA"'),
        (f'SAS_TOKEN=sv=2020-08-04&ss=b&srt=sco&sp=r&sig={PADDED}', f'SAS_TOKEN={T1}'),
        (f'sas_token=sv=2020-08-04&ss=b&srt=sco&sp=r&sig={PADDED}', f'sas_token={T1}'),
    ],
    ids=[
        'plain name with an empty value',
        'plain name with an empty value after export',
        'later field',
        'no field',
        'numeric field',
        'plain name with an empty value under a secret name',
        'secret-naming field name with an empty value',
        'secret-naming field name with an empty value under a lowercase name',
        'one-letter field name with an empty value',
        'two padding signs',
        'no padding',
        'short value before a name',
        'signed run under a setting',
        'signed run under a secret name',
    ],
)
def test_a_neighbor_of_a_value_that_ends_in_equals_reads_as_before(text: str, expected: str) -> None:
    """A control: each line reads so without the reading of a value that ends in `=` too."""
    assert redacted(text) == expected


def test_with_three_letters_on_the_redactor_and_the_rules_a_two_letter_field_stays_replaced() -> None:
    redactor = Redactor(default_rules(min_field_name_letters=3), min_field_name_letters=3)
    text = f'username=bob&password={V}&sc=read'

    assert redacted(text, redactor) == f'username=bob&password={P1}'
    assert redacted(text) == f'username=bob&password={P1}&sc=read'

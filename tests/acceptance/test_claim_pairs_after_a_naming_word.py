"""Acceptance tests of claim pairs after a naming word, through the public API.

After a word that names a secret, written text often says which claim a token carries or which
grant a client uses: `plc=shared`, `grant_type=client_credentials`, or the documented
`--from-literal=username=admin`. A lowercase name that holds no secret fragment, `=` and letters
joined by single `-`, `_` or `.` comes back as written, while a digit or another mark in the value,
a capital or a fragment in the name, a pair in brackets, a glued mark the reading keeps and every
credential position keep their reading. The cost, a password written as such a pair, is pinned as
such. Every secret-like value is built from parts at run time, and every case asserts that a second
call changes nothing.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import AuthHeaders
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import default_rules

RANDOM = 'q7Rt' + 'W2mZ' + '9pLk' + '4vXs'
"""A made-up random value of letters and digits, built from parts."""
WORD = 'hun' + 'ter'
"""A made-up plain-word password, built from parts."""
PAIR = 'user=' + 'Sum' + 'mer'
"""A made-up password written as a lowercase name, `=` and a word, built from parts."""
CLAIM = 'role=' + 'admin-' + 'readers'
"""A made-up claim pair glued to a credential position, built from parts."""
KUBECTL = 'kubectl create secret generic db-user-pass'
"""The documented command that stores a login and a password as a secret."""


def redact(text: str, redactor: Redactor | None = None) -> str:
    """Return the redacted text, after asserting that a second call gives it back unchanged."""
    redactor = redactor or Redactor(default_rules())
    redacted = redactor.redact(text)
    assert redactor.redact(redacted) == redacted
    return redacted


def assert_replaced(text: str, value: str, redactor: Redactor | None = None) -> None:
    redacted = redact(text, redactor)
    assert value not in redacted
    assert '[redacted ' in redacted


@pytest.mark.parametrize(
    'text',
    [
        f'{KUBECTL} --from-literal=username=admin',
        'the token claim `plc=shared` is set',
        'token grant `grant_type=client_credentials`',
        'the token is role=admin-readers',
        'token: role=admin-readers',
        'token plc=shared.',
        'token --scope=plc=shared',
        'TOKEN=plc=shared',
        'secret_role = "grant_type=client_credentials"',
        'token: plc=shared, role=admin',
        'token: grant_type=password',
        'Authorization: ApiKey a1=shared',
    ],
)
def test_a_claim_pair_after_a_naming_word_comes_back_as_written(text: str) -> None:
    assert redact(text) == text


@pytest.mark.parametrize(
    ('text', 'redactor'),
    [
        (f'{KUBECTL} --from-literal=username=admin', Redactor([Keywords()])),
        ('TOKEN=plc=shared', Redactor([KeyValues()])),
        ('secret_role = "grant_type=client_credentials"', Redactor([KeyValues()])),
        ('Authorization: ApiKey a1=shared', Redactor([AuthHeaders()])),
    ],
)
def test_the_stage_alone_leaves_a_claim_pair(text: str, redactor: Redactor) -> None:
    assert redact(text, redactor) == text


def test_the_documented_command_keeps_the_login_and_replaces_the_password() -> None:
    text = f'{KUBECTL} --from-literal=username=admin --from-literal=password={RANDOM}'

    assert redact(text) == f'{KUBECTL} --from-literal=username=admin --from-literal=password=[redacted password 1]'


@pytest.mark.parametrize(
    ('text', 'redacted'),
    [
        ('password changed for user=alice@example.com', 'password changed for user=[redacted password 1]'),
        (f'{KUBECTL} --from-literal=username=Admin7x', f'{KUBECTL} --from-literal=[redacted secret 1]'),
    ],
)
def test_a_value_outside_the_form_after_another_names_separator_is_replaced(text: str, redacted: str) -> None:
    assert redact(text) == redacted


@pytest.mark.parametrize('value', [RANDOM, WORD])
def test_a_password_under_the_password_inner_name_is_replaced(value: str) -> None:
    assert_replaced(f'{KUBECTL} --from-literal=password={value}', value)


def test_a_random_value_after_a_naming_word_is_replaced() -> None:
    assert_replaced(f'token: {RANDOM}', RANDOM)


@pytest.mark.parametrize(
    'value',
    [
        '1a=shared',
        '_a=shared',
        'APP_ENV=production',
        'App=production',
        'my-role=admin',
        'роль=admin',
        'passport=shared',
        'keyword=shared',
        'monkey=banana',
        'author=shared',
        'credit=shared',
        'secretary=shared',
        'pwdx=shared',
        'tokens=shared',
        'loginname=shared',
        'login=letmein',
        'role=admin2',
        'role=admin--x',
        'role=admin-.x',
        'role=-admin',
        'role=admin-',
        'role=a=bcdef',
        'role=a b',
        'role=admin readers',
        'role=cafe\u0301',
        'user=alice@example.com',
        'username=Xy7!pw12',
        'scope=read/write',
    ],
)
def test_a_value_outside_the_form_keeps_its_reading(value: str) -> None:
    assert_replaced(f'token `{value}`', value)


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('token: (plc=shared)', 'plc=shared'),
        ('the token (plc=shared) expired', 'plc=shared'),
        ('token: plc=shared,', 'plc=shared'),
        ('token: plc=shared.', 'plc=shared'),
        ('token: role=admin/readers', 'role=admin/readers'),
        ('secret: scope=read/write', 'scope=read/write'),
        ('Authorization: ApiKey role=admin2readers', 'role=admin2readers'),
    ],
)
def test_brackets_glued_marks_and_mixed_values_keep_their_reading(text: str, value: str) -> None:
    assert_replaced(text, value)


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'password={CLAIM}', CLAIM),
        (f'pwd={CLAIM}', CLAIM),
        (f'PASSWORD={PAIR}', PAIR),
        (f'--password={PAIR}', PAIR),
        ('https://user:role=admin@example.com/x', 'role=admin'),
        (f'X-Api-Key: {CLAIM}', CLAIM),
        (f'Authorization: Bearer {CLAIM}', CLAIM),
    ],
)
def test_a_credential_position_replaces_a_claim_pair(text: str, value: str) -> None:
    assert_replaced(text, value)


@pytest.mark.parametrize('redactor', [Redactor([KeyValues()]), Redactor([Keywords()])])
def test_the_stage_alone_leaves_a_claim_pair_glued_to_a_credential_name(redactor: Redactor) -> None:
    text = f'password={CLAIM}'

    assert redact(text, redactor) == text
    assert_replaced(text, CLAIM)


@pytest.mark.parametrize(
    'text',
    [
        f'password {PAIR}',
        f'password: {PAIR}',
        f'token `{PAIR}`',
        f'creds admin:{PAIR}',
        f'--password {PAIR}',
    ],
)
def test_a_password_written_as_a_claim_pair_is_left_by_the_rules(text: str) -> None:
    assert redact(text) == text

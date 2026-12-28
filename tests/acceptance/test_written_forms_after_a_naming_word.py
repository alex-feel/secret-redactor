"""Acceptance tests of key templates, interface labels and generic casts after a naming word, through the public API.

After a word that names a secret, written text says what a secret looks like or where it goes: a
key template such as `user:{id}:lock`, a quoted interface label such as "Enter new password" and
a generic cast such as `(List<String>)`. These come back as written, while a lone placeholder, the
colon form of a prompt, a sentence inside a label, a plain cast in parentheses and every credential
position keep their reading. The bounds are settings of `Keywords` and `KeyValues`; the costs, a
passphrase of plain words holding a naming word and a password written as a template or a cast,
are pinned as such. Every secret-like value is built from parts at run time, and every case
asserts that a second call changes nothing.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import AuthHeaders
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords
from secret_redactor.stages import default_rules

MIXED = 'Xk9$' + 'mQ2!vL7p'
"""A made-up password of mixed characters, built from parts."""
DIGITS = 'q7Rt' + 'W2mZ' + '9pLk' + '4vXs'
"""A made-up random value of letters and digits, built from parts."""
WORD = 'kenn' + 'wort'
"""A made-up naming word of a deployment's own word file."""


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
        'key "<dimension>:<value>"',
        'Redis key "{tenant}:{orderId}:lock" is set by the worker.',
        'The cache key is `<tenant>/<user_id>/<session>`',
        'api key format: `<prefix>_<random>`',
        'the password is "Enter new password"',
        'password: "Forgot your password?"',
        '{"new_password": "Enter new password"}',
        'пароль: "Введите новый пароль"',
        'for (Object key : (List<?>) scan.get(1))',
        'for (String key : (List<?>) scan.get(1))',
        'key = "(java.util.Map<String,Long>)"',
    ],
)
def test_a_written_form_after_a_naming_word_comes_back_as_written(text: str) -> None:
    assert redact(text) == text


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('the lock key {tenant}:{orderId}:lock is set by the worker', '{tenant}:{orderId}:lock'),
        ('the api key <prefix>_<random> goes here', '<prefix>_<random>'),
        ('the key (List<String>) comes from the scan', '(List<String>)'),
    ],
)
def test_an_unquoted_written_form_right_after_a_naming_word_comes_back_as_written(text: str, value: str) -> None:
    assert redact(text) == text
    assert redact(text, Redactor([Keywords()])) == text
    assert_replaced(text, value, Redactor([Keywords(max_form_length=0)]))


def test_key_values_alone_leaves_a_label_under_a_secret_name() -> None:
    text = '{"new_password": "Enter new password"}'

    assert redact(text, Redactor([KeyValues()])) == text


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('key "User:{id}:lock"', 'User:{id}:lock'),
        ('password: "Wrong password. Try again."', 'Wrong password. Try again.'),
        ('password: "Enter new password:"', 'Enter new password:'),
        (
            'password: "please enter the new password for this account now"',
            'please enter the new password for this account now',
        ),
        ('token "(Collection<? extends Key>)"', '(Collection<? extends Key>)'),
        ('key = "(String)"', '(String)'),
        ('key = "(List<>)"', '(List<>)'),
        (f'password: {MIXED}', MIXED),
        ('password=(List<String>)', '(List<String>)'),
        ('pwd="Enter new password"', 'Enter new password'),
        ('Authorization: Bearer tenant1:{id}:lock', 'tenant1:{id}:lock'),
    ],
)
def test_other_values_and_credential_positions_keep_their_reading(text: str, value: str) -> None:
    assert_replaced(text, value)


@pytest.mark.parametrize('value', ['tenant1:{id}:lock', '(Map<K1,V2>)'])
def test_a_written_form_after_a_vendor_scheme_word_comes_back_as_written(value: str) -> None:
    text = f'Authorization: ApiKey {value}'

    assert redact(text) == text
    assert redact(text, Redactor([AuthHeaders()])) == text


def test_a_random_value_after_a_vendor_scheme_word_and_a_named_header_keep_their_reading() -> None:
    assert_replaced(f'Authorization: ApiKey {DIGITS}', DIGITS)
    assert_replaced(f'Authorization: ApiKey {DIGITS}', DIGITS, Redactor([AuthHeaders()]))
    assert_replaced('X-API-Key: tenant1:{id}:lock', 'tenant1:{id}:lock')


def test_the_bounds_are_settings_of_the_stages() -> None:
    template = 'Redis key "{tenant}:{orderId}:lock" is set by the worker.'
    assert redact(template, Redactor([Keywords()])) == template
    assert_replaced(template, '{tenant}:{orderId}:lock', Redactor([Keywords(max_form_length=20)]))

    label = 'the password is "Enter new password"'
    assert redact(label, Redactor([Keywords()])) == label
    assert_replaced(label, 'Enter new password', Redactor([Keywords(max_label_words=2)]))

    assignment = 'new_password = "Reset password"'
    assert redact(assignment, Redactor([KeyValues()])) == assignment
    assert_replaced(assignment, 'Reset password', Redactor([KeyValues(min_label_words=3)]))


def test_the_label_words_are_the_naming_words_of_the_stage() -> None:
    words = NamingWords(kinds={'secret': [WORD]}, identifiers={'secret': [WORD]})
    keywords = Redactor([Keywords(naming_words=words)])
    key_values = Redactor([KeyValues(naming_words=words)])
    own_label = 'Neues Kennwort eingeben'

    assert_replaced(f'{WORD}: {MIXED}', MIXED, keywords)
    assert redact(f'{WORD}: "{own_label}"', keywords) == f'{WORD}: "{own_label}"'
    assert_replaced(f'{WORD}: "Enter new password"', 'Enter new password', keywords)

    assert_replaced(f'NEW_{WORD.upper()} = {MIXED}', MIXED, key_values)
    assert redact(f'NEW_{WORD.upper()} = "{own_label}"', key_values) == f'NEW_{WORD.upper()} = "{own_label}"'
    assert_replaced(f'NEW_{WORD.upper()} = "Enter new password"', 'Enter new password', key_values)


@pytest.mark.parametrize(
    'value',
    [
        'Purple ' + 'monkey ' + 'password',
        '<Xk9>' + ':' + '<q2W>',
        '(Tiger' + '<?>)',
    ],
)
def test_a_secret_written_as_a_form_is_left_by_the_rules(value: str) -> None:
    text = f'password: "{value}"'

    assert redact(text) == text


@pytest.mark.parametrize(
    'value',
    [
        'Purple ' + 'monkey ' + 'password',
        '<Xk9>' + ':' + '<q2W>',
        '(Tiger' + '<?>)',
    ],
)
def test_a_secret_written_as_a_form_under_a_secret_name_is_left_by_the_rules(value: str) -> None:
    text = f'DB_PASSWORD="{value}"'

    assert redact(text) == text
    assert redact(text, Redactor([KeyValues()])) == text

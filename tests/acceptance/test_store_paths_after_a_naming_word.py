"""Acceptance tests of store paths after a naming word, through the public API.

After a word that names a secret, written text often says where the secret is kept rather than
giving it: a path of a secret store such as `secret/data/billing/ci-token`, a secret type such as
`kubernetes.io/tls` or a MIME type such as `application/json`. A value of two or more lowercase
parts joined by single `/`, with an optional `#field`, comes back as written, while a digit, a
capital, any other mark, a store path in brackets and every credential position keep their
reading; a store path in brackets that is a relative path to a file as well comes back as written.
The cost, a password of lowercase words joined by `/`, is pinned as such. Every
secret-like value is built from parts at run time, and every case asserts that a second call
changes nothing.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import KeyValues
from secret_redactor.stages import default_rules

DIGITS = 'q7Rt' + 'W2mZ' + '9pLk' + '4vXs'
"""A made-up random value of letters and digits, built from parts."""
PAIR = 'ilove' + 'you/' + 'forever'
"""A made-up password of lowercase words joined by `/`, built from parts."""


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
        'secret path `secret/data/billing/ci-token`',
        'secret kept in Vault `kv/billing/prod/keycloak#billing-ci`',
        'secret type `kubernetes.io/tls`',
        'token content type `application/json`',
        'token scopes `read/write`',
        'api_key: config/keys/server',
        'secret_name = "prod/db/main"',
        'SECRET_PATH=secret/data/app',
        'the token is secret/data/app, see',
        'secret: src/main/resources/token.properties',
        'Authorization: ApiKey secret/data/app',
        'secret path `billing`',
        'secret path `/secret/data`',
    ],
)
def test_a_store_path_after_a_naming_word_comes_back_as_written(text: str) -> None:
    assert redact(text) == text


def test_key_values_alone_leaves_a_store_path_under_a_secret_name() -> None:
    text = 'secret_name = "prod/db/main"'

    assert redact(text, Redactor([KeyValues()])) == text


@pytest.mark.parametrize(
    'value',
    [
        'secret/data/app/',
        'secret//data/app',
        'secret/-data/app',
        'secret/data-/app',
        '.github/token',
        'dir/.env',
        'secret/da--ta/app',
        'secret/da-.ta/app',
        'secret/data2/app',
        'kv/app2/prod/db',
        'secret/Data/app',
        'Secret/Billing/Prod',
        'secret/data/app#Field',
        'secret/données/app',
        'secret/' + chr(0x17F) + 'ecret/app',
        'secret/data/app#',
        'secret/data/app#-field',
        'secret/data/app#fi/eld',
        '#field/data',
        'secret/data/#field',
        'secret/data/app#fi#eld',
        'secret/da ta/app',
        'secret/data:app',
        'secret\\data\\app',
        'secret/data+app',
        'secret/data=app',
    ],
)
def test_a_value_outside_the_form_keeps_its_reading(value: str) -> None:
    assert_replaced(f'secret path `{value}`', value)


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('token: (secret/data/app)', 'secret/data/app'),
        ('token: secret/data/app,', 'secret/data/app'),
        ('token: secret/data/app.', 'secret/data/app'),
        (f'secret: {DIGITS}', DIGITS),
        (f'password={PAIR}', PAIR),
        (f'https://user:{PAIR}@example.com/x', PAIR),
        ('X-Api-Key: secret/data/app', 'secret/data/app'),
        ('Authorization: Bearer secret/data/app', 'secret/data/app'),
    ],
)
def test_brackets_glued_marks_and_credential_positions_keep_their_reading(text: str, value: str) -> None:
    assert_replaced(text, value)


@pytest.mark.parametrize(
    'text',
    [
        'token: (secret/data/app.json)',
        'token: [secret/data/app.json]',
        'the secret (prod/db/main.json) is read at start',
    ],
)
def test_a_store_path_in_brackets_that_is_a_relative_file_path_comes_back_as_written(text: str) -> None:
    assert redact(text) == text


def test_the_form_bound_is_a_setting_of_the_stage() -> None:
    text = 'secret: kv/app'

    assert redact(text, Redactor([KeyValues()])) == text
    assert_replaced(text, 'kv/app', Redactor([KeyValues(max_form_length=5)]))


@pytest.mark.parametrize('text', [f'password: {PAIR}', f'credentials: {PAIR}', f'creds admin:{PAIR}'])
def test_a_password_of_lowercase_words_joined_by_a_slash_is_left_by_the_rules(text: str) -> None:
    assert redact(text) == text

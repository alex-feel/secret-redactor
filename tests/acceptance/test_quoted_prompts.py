"""Acceptance tests of how the default rules read a quoted prompt, through the public API.

Code that reads a password or a token prints a prompt first, and the prompt stands right after
the naming word or the secret-named name, as in `password = input("Password: ")`. A value between
two equal quotes or backticks that is words of letters joined by single blanks and ends in a colon
and one blank comes back as written, while a prompt with a digit or another mark, two blanks, a
blank before the colon or no blank after it keeps its reading. The rules page documents the
prompt rule and its cost; the span between two string literals and the first word of a header
value are pinned here as the readings other rules give such lines. Every secret-like value is built from parts at run time, and
every case asserts that a second call changes nothing.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules

TOK = 'zQ8v' + 'R2mL5kT1'
"""A made-up token of letters and digits, built from parts."""

MIXED = 'Xk9$' + 'mQ2!vL7p'
"""A made-up password of mixed characters, built from parts."""

PHRASE = 'purple monkey ' + 'dishwasher: '
"""A made-up password of words that ends in a colon and a blank, built from parts."""


def redact(text: str) -> str:
    """Return the redacted text, after asserting that a second call gives it back unchanged."""
    redactor = Redactor(default_rules())
    redacted = redactor.redact(text)
    assert redactor.redact(redacted) == redacted
    return redacted


def stages(text: str) -> list[set[str]]:
    return [set(finding.stages) for finding in Redactor(default_rules()).redact_with_findings(text).findings]


@pytest.mark.parametrize(
    'text',
    [
        'password = input("Password: ")',
        "password = input('Password: ')",
        'password = input(`Password: `)',
        'api_key = input("API key: ")',
        "token = input('Access token: ')",
        'password = input("Пароль: ")',
        'password = input("Password for the admin account: ")',
        'const password = await rl.question("Enter password: ");',
        'The password prompt reads `Enter passphrase for key: ` here.',
        'PASSWORD_PROMPT = "Enter password: "',
        'password_prompt: "Vault password: "',
        'password = input("Password: ")\nprint("Password: ")',
    ],
)
def test_a_quoted_prompt_comes_back_as_written(text: str) -> None:
    assert redact(text) == text


@pytest.mark.parametrize(
    'text',
    [
        'password = input("Password for %s: ")',
        'password = input("Password (again): ")',
        'password = input("Enter  password: ")',
        'password = input("Password : ")',
        'password = input("Password:")',
    ],
)
def test_a_prompt_outside_the_bound_is_still_replaced(text: str) -> None:
    assert redact(text) == 'password = input("[redacted password 1]")'


def test_a_later_value_on_the_line_is_still_read_under_its_own_name() -> None:
    text = 'password = input("Password: "); token = "' + TOK + '"'
    assert redact(text) == 'password = input("Password: "); token = "[redacted token 1]"'


def test_a_later_quoted_value_after_a_prompt_is_no_finding() -> None:
    text = 'password = input("Password: ") or "' + MIXED + '"'
    assert redact(text) == text


@pytest.mark.parametrize(
    ('text', 'redacted'),
    [
        ('PASSWORD="' + 'hunter two: ' + '"', 'PASSWORD="[redacted password 1]"'),
        ('pwd="Enter password: "', 'pwd="[redacted password 1]"'),
    ],
)
def test_a_credential_position_still_replaces_what_stands_in_it(text: str, redacted: str) -> None:
    assert redact(text) == redacted
    assert stages(text) == [{'url-credentials'}]


def test_the_span_between_two_string_literals_is_read_as_a_value_of_its_own() -> None:
    """The span between two string literals that a naming word inside a literal opens is read as a value of its own."""
    text = 'password = ask("Password: ") { |q| q.echo = "*" }'
    assert redact(text) == 'password = ask("Password: "[redacted password 1]"*" }'


def test_a_header_value_keeps_its_first_word_replaced() -> None:
    text = 'X-Api-Key: "Enter key: "'
    assert redact(text) == 'X-Api-Key: "[redacted api key 1] key: "'
    assert stages(text) == [{'auth-headers'}]


@pytest.mark.parametrize(
    'text',
    [
        'api_token = "' + PHRASE + '"',
        'DB_PASSWORD="' + 'open sesame: ' + '"',
        'password: "' + 'blue whale: ' + '"',
        'the password is "' + 'blue whale: ' + '"',
    ],
)
def test_a_password_of_words_ending_in_a_colon_and_a_blank_is_left_by_the_rules(text: str) -> None:
    """A password of words ending in a colon and a blank inside quotes is left by the rules.

    It is left unless it stands in a credential position.
    """
    assert redact(text) == text

"""A step symbol written for a password, as `P2`, `P12` or `Px`, stays as written.

Test specifications and protocol notes name a password by a symbol defined elsewhere in the
document and write steps such as `login=L2, password=P2`. The default rules leave such a symbol,
one ASCII capital letter followed by one or two digits or by a lowercase `x`, as written in every
credential position, while a value with a lowercase first letter, a second capital, more
characters or a mark the value keeps after it stays replaced. The cost: a real password of exactly that
form, as `A1` or `Q7`, is not reported by the rules.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules


def redacted(text: str) -> str:
    redactor = Redactor(default_rules())
    first = redactor.redact(text)
    assert redactor.redact(first) == first
    return first


@pytest.mark.parametrize(
    'line',
    [
        'password=P2',
        'pwd=Px',
        '--password=P12',
        'mysql -u app --password=P4 app',
        'postgresql://app:P2@db.example.com/app',
        'Server=db.example.com;Database=app;User Id=app;Password=Px;',
        'curl -u admin:P2 https://example.com',
        'Authorization: Basic P2',
        'X-Api-Key: K7',
        'https://example.com/api?password=P2',
        'login=L2, password=P2',
        'user=U1 password=P1 host=db.example.com',
    ],
)
def test_a_step_symbol_in_a_credential_position_comes_back_as_written(line: str) -> None:
    assert redacted(line) == line


@pytest.mark.parametrize(
    ('line', 'expected'),
    [
        ('password=p2', 'password=[redacted password 1]'),
        ('password=PA', 'password=[redacted password 1]'),
        ('password=Pw1', 'password=[redacted password 1]'),
        ('password=P123', 'password=[redacted password 1]'),
        ('password=P2x9', 'password=[redacted password 1]'),
        ('password=P2,', 'password=[redacted password 1]'),
        ('password=P2.', 'password=[redacted password 1]'),
        ('set password=P2, then retry', 'set password=[redacted password 1] then retry'),
        ('mysql --password=P4; echo done', 'mysql --password=[redacted password 1] echo done'),
    ],
)
def test_a_value_beside_the_form_stays_replaced(line: str, expected: str) -> None:
    assert redacted(line) == expected


def test_the_field_after_a_freed_symbol_stays_replaced_as_the_value_of_password() -> None:
    line = 'login=L2, password=P2 appName="Kiosk QA"'

    assert redacted(line) == 'login=L2, password=P2 appName="[redacted password 1]"'


@pytest.mark.parametrize(
    'line',
    [
        'postgresql://app:A1@db.example.com/app',
        'password=Q7',
        'password=A0',
        'password=Mx',
        'password=Z00',
    ],
)
def test_a_real_password_of_exactly_the_form_is_left_by_the_rules(line: str) -> None:
    assert redacted(line) == line


def test_a_step_symbol_before_the_comma_of_a_list_is_left_as_written() -> None:
    line = 'login=L2, password=P2, region=eu1'

    assert redacted(line) == line


def test_a_step_symbol_with_the_next_name_glued_to_its_comma_is_replaced_with_that_name() -> None:
    assert redacted('login=L2, password=P2,region=eu1') == 'login=L2, password=[redacted password 1]'

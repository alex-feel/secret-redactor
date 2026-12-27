"""A step symbol written for a password, as `P2`, `Pw1` or `PA`, stays as written.

Test specifications and protocol notes name a password by a symbol defined elsewhere in the
document and write steps such as `login=L2, password=P2`. The default rules leave such a symbol as
written in every credential position: one ASCII capital letter followed by one or two digits or by
a lowercase `x`, one ASCII capital letter, one ASCII lowercase letter and one or two digits, or two
ASCII capital letters. A value with a lowercase first letter, more characters or a mark the value
keeps after it stays replaced. The cost: a real password of exactly one of those forms, as `A1`,
`Q7`, `Ab1` or `KQ`, is not reported by the rules.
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
        ('password=PAB', 'password=[redacted password 1]'),
        ('password=Pwd1', 'password=[redacted password 1]'),
        ('password=pw1', 'password=[redacted password 1]'),
        ('password=Pw123', 'password=[redacted password 1]'),
        ('password=PA1', 'password=[redacted password 1]'),
        ('password=pA', 'password=[redacted password 1]'),
        ('password=Pw123.', 'password=[redacted password 1]'),
        ('password=PAB)', 'password=[redacted password 1]'),
        ('set password=PAB, then retry', 'set password=[redacted password 1] then retry'),
        ('password=P123', 'password=[redacted password 1]'),
        ('password=P2x9', 'password=[redacted password 1]'),
        ('password=P123,', 'password=[redacted password 1]'),
        ('password=P123.', 'password=[redacted password 1]'),
        ('set password=P123, then retry', 'set password=[redacted password 1] then retry'),
        ('mysql --password=P123; echo done', 'mysql --password=[redacted password 1] echo done'),
    ],
)
def test_a_value_beside_the_form_stays_replaced(line: str, expected: str) -> None:
    assert redacted(line) == expected


def test_the_field_after_a_freed_symbol_comes_back_as_written() -> None:
    """The symbol is the password's own value, and the field after it is the next field of the list."""
    line = 'login=L2, password=P2 appName="Kiosk QA"'

    assert redacted(line) == line


def test_the_field_after_a_freed_wider_symbol_comes_back_as_written() -> None:
    """The wider symbol is the password's own value, and the field after it is the next field of the list."""
    line = 'login=L2, password=PA, appName="Kiosk QA"'

    assert redacted(line) == line


@pytest.mark.parametrize(
    'line',
    [
        'password=Pw1',
        'pwd=Pq12',
        'password=PA',
        '--password=Pw1',
        'mysql -u app --password=PA app',
        'postgresql://app:Pw1@db.example.com/app',
        'Server=db.example.com;Database=app;User Id=app;Password=PA;',
        'curl -u admin:Pw1 https://example.com',
        'Authorization: Basic PA',
        'X-Api-Key: Pw1',
        'https://example.com/api?password=PA',
        'login=L2, password=Pw1, region=eu1',
        'login=L2, password=PA, region=eu1',
        'user=U1 password=PA host=db.example.com',
    ],
)
def test_a_wider_step_symbol_in_a_credential_position_comes_back_as_written(line: str) -> None:
    assert redacted(line) == line


@pytest.mark.parametrize(
    'line',
    [
        'password=Ab1',
        'password=Tm42',
        'password=KQ',
        'postgresql://app:Xy7@db.example.com/app',
    ],
)
def test_a_real_password_of_exactly_a_wider_form_is_left_by_the_rules(line: str) -> None:
    assert redacted(line) == line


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

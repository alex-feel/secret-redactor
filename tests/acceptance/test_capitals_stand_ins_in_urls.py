"""Acceptance tests of a capitals stand-in in a URL credential position, through the public API."""

import random

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

SEED = 20261224

GEOCODING = 'GET https://maps.example.com/api/geocode/json?address=Main+St&key={value}'
PAGE = '\n'.join(
    [
        GEOCODING.format(value='MAPS_API_KEY'),
        'curl https://api.example.com/v1/items?api_key=API_KEY_HERE&page=2',
        'curl https://api.example.com/v1/me?token=API_TOKEN_HERE',
        'login at https://example.com/x?user=admin&password=MY_PASS',
        'open https://example.com/cb#access_token=REPLACE_ME&state=x in the browser',
        'REDIS_URL=redis://:CACHE_PASSWORD@cache.example.com:6379',
        'DATABASE_URL=postgresql://app:DB_PASSWORD@db.example.com:5432/orders',
    ]
)


def generated_value() -> str:
    """Return a random value of letters and digits that ends in a digit-bearing tail."""
    rng = random.Random(SEED)
    return synth.random_string(rng, synth.ALNUM, 18) + 'Q7'


def redacted_twice(redactor: Redactor, text: str) -> str:
    """Redact a text, check that a second pass changes nothing, and return the first output.

    Returns:
        The redacted text.
    """
    first = redactor.redact(text)
    assert redactor.redact(first) == first
    return first


def rules() -> Redactor:
    return Redactor(default_rules())


def with_model(value: str) -> Redactor:
    """Return the default rules beside a model that reports every occurrence of a value, vetoed by the allowlist."""
    model = FakeStage('model', values={value: Kind.SECRET})
    return Redactor([veto(widen(model), by=Allowlist()), *default_rules()])


def test_a_page_of_capitals_stand_ins_in_url_credential_positions_comes_back_with_no_finding() -> None:
    redaction = rules().redact_with_findings(PAGE)

    assert redaction.text == PAGE
    assert redaction.findings == ()
    assert redacted_twice(rules(), PAGE) == PAGE


@pytest.mark.parametrize(
    'text',
    [
        'https://example.com/x?key=API_KEY_HERE see also API_KEY_HERE in the docs',
        '"https://example.com/x?key=API_KEY_HERE"',
        '`https://example.com/x?key=API_KEY_HERE`',
        '[docs](https://example.com/x?key=API_KEY_HERE)',
        'echo $(curl -s https://example.com/x?key=API_KEY_HERE)',
    ],
)
def test_a_stand_in_its_copy_and_a_quoted_or_linked_url_come_back_as_written(text: str) -> None:
    assert redacted_twice(rules(), text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('https://example.com/x?key=TOKEN', 'https://example.com/x?key=[redacted api key 1]'),
        ('https://example.com/x?key=API_KEY_2', 'https://example.com/x?key=[redacted api key 1]'),
        ('https://example.com/x?key=API_KEY2', 'https://example.com/x?key=[redacted api key 1]'),
        ('https://example.com/x?key=API_KEY_HERE.', 'https://example.com/x?key=[redacted api key 1]'),
        ('(https://example.com/x?key=API_KEY_HERE)', '(https://example.com/x?key=[redacted api key 1]'),
        (
            'See https://example.com/x?key=API_KEY_HERE, then retry.',
            'See https://example.com/x?key=[redacted api key 1] then retry.',
        ),
        ('Server=db.example.com;Password=DB_PASSWORD;', 'Server=db.example.com;Password=[redacted password 1];'),
        ('curl -u admin:DB_PASSWORD https://example.com', 'curl -u admin:[redacted password 1] https://example.com'),
        ('Authorization: Bearer API_KEY_HERE', 'Authorization: Bearer [redacted token 1]'),
        ('X-Api-Key: API_KEY_HERE', 'X-Api-Key: [redacted api key 1]'),
    ],
)
def test_the_neighbors_of_a_url_stand_in_stay_replaced(text: str, expected: str) -> None:
    assert redacted_twice(rules(), text) == expected


def test_a_rule_finding_on_a_copy_of_a_url_stand_in_takes_the_url_occurrence_with_it() -> None:
    text = 'Server=db.example.com;Password=DB_PASSWORD; or postgresql://app:DB_PASSWORD@db.example.com/orders'

    expected = (
        'Server=db.example.com;Password=[redacted password 1]; or postgresql://app:[redacted password 1]@db.example.com/orders'
    )
    assert redacted_twice(rules(), text) == expected


def test_a_naming_word_after_a_stand_in_still_reads_its_value() -> None:
    text = f'Call https://api.example.com/v1?api_key=MAPS_API_KEY and keep MAPS_API_KEY token {generated_value()} safe'

    expected = 'Call https://api.example.com/v1?api_key=MAPS_API_KEY and keep MAPS_API_KEY token [redacted token 1] safe'
    assert redacted_twice(rules(), text) == expected


def test_a_stand_in_after_an_access_token_user_changes_only_the_placeholder_word() -> None:
    text = 'git clone https://x-access-token:GITHUB_TOKEN@git.example.com/org/repo.git'

    assert redacted_twice(rules(), text) == 'git clone https://x-access-token:[redacted token 1]'


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (GEOCODING.format(value='YOUR_API_KEY'), 'YOUR_API_KEY'),
        (GEOCODING.format(value='YOUR_API_KEY'), 'key=YOUR_API_KEY'),
        ('curl "https://api.example.com/v1/items?token=YOUR_API_KEY&page=2"', 'YOUR_API_KEY&page=2'),
        ('open https://example.com/cb#access_token=REPLACE_ME&state=x in the browser', 'REPLACE_ME'),
        ('REDIS_URL=redis://:YOUR_PASSWORD@cache.example.com:6379', 'YOUR_PASSWORD'),
        ('DATABASE_URL=postgresql://app:DB_PASSWORD@db.example.com:5432/orders', 'app:DB_PASSWORD'),
        (GEOCODING.format(value='MAPS_API_KEY'), 'MAPS_API_KEY'),
        (GEOCODING.format(value='MAPS_API_KEY'), 'key=MAPS_API_KEY'),
        ('REDIS_URL=redis://:CACHE_PASSWORD@cache.example.com:6379', 'CACHE_PASSWORD'),
        ('curl https://api.example.com/v1/me?token=API_TOKEN_HERE', 'API_TOKEN_HERE'),
        ('login at https://example.com/x?user=admin&password=MY_PASS', 'MY_PASS'),
        ('open https://example.com/cb#token=API_TOKEN_HERE in the browser', 'API_TOKEN_HERE'),
    ],
)
def test_a_model_finding_on_a_url_stand_in_is_cut_by_the_allowlist(text: str, value: str) -> None:
    redaction = with_model(value).redact_with_findings(text)

    assert redaction.text == text
    assert redaction.findings == ()
    assert redacted_twice(with_model(value), text) == text


@pytest.mark.parametrize(
    ('text', 'value', 'expected'),
    [
        (
            'Server=db.example.com;Password=DB_PASSWORD;',
            'DB_PASSWORD',
            'Server=db.example.com;Password=[redacted password 1]',
        ),
        (
            'https://example.com/x?db_password=DB_PASS_HERE',
            'DB_PASS_HERE',
            'https://example.com/x?db_password=[redacted secret 1]',
        ),
        (
            'API_URL_SECRET=https://example.com/x?key=API_KEY_HERE',
            'API_KEY_HERE',
            'API_URL_SECRET=https://example.com/x?key=[redacted secret 1]',
        ),
        (
            'echo $(curl -s https://auth.example.com/token?key=MAPS_API_KEY)',
            'MAPS_API_KEY',
            'echo $(curl -s https://auth.example.com/token?key=[redacted secret 1])',
        ),
    ],
)
def test_a_model_finding_on_a_capitals_value_the_allowlist_still_leaves_open_stands(
    text: str, value: str, expected: str
) -> None:
    assert redacted_twice(with_model(value), text) == expected


def test_a_model_finding_on_a_bare_copy_of_a_url_stand_in_takes_the_url_occurrence_with_it() -> None:
    text = 'https://example.com/x?key=API_KEY_HERE see also API_KEY_HERE in the docs'

    expected = 'https://example.com/x?key=[redacted secret 1] see also [redacted secret 1] in the docs'
    assert redacted_twice(with_model('API_KEY_HERE'), text) == expected


def test_a_stand_in_password_is_marked_while_a_random_token_beside_it_stays_replaced() -> None:
    secret = generated_value()
    text = f'https://user:DB_PASSWORD@example.com/x?token={secret}'

    assert redacted_twice(with_model(secret), text) == 'https://user:DB_PASSWORD@example.com/x?token=[redacted token 1]'


def test_a_password_of_capital_words_in_a_url_is_shown_with_and_without_the_model() -> None:
    text = 'mongodb+srv://admin:ADMIN_PASS@cluster0.example.net/app'

    assert redacted_twice(rules(), text) == text
    assert redacted_twice(with_model('ADMIN_PASS'), text) == text

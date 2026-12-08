"""Tests of the stage that finds values assigned to secret names."""

import random

import pytest
from hypothesis import given
from hypothesis import settings

from benchmark import synth
from secret_redactor import ConfigurationError
from secret_redactor import Kind
from secret_redactor import PlaceholderFormat
from secret_redactor.stages import KeyValues
from secret_redactor.stages import NamingWords
from secret_redactor.stages.key_values import name_components
from tests.stages.chat_texts import assert_no_span_touches_a_placeholder
from tests.stages.chat_texts import chat_texts

VALUE = synth.make_password(random.Random(21), 14)


def found(text: str, stage: KeyValues | None = None) -> list[tuple[str, str]]:
    return [(text[span.start : span.end], span.kind) for span in (stage or KeyValues()).detect(text)]


@pytest.mark.parametrize(
    ('name', 'components'),
    [
        ('DB_PASSWORD', ['db', 'password']),
        ('db.password', ['db', 'password']),
        ('api-key', ['api', 'key']),
        ('dbPassword', ['db', 'password']),
        ('APIKey', ['api', 'key']),
        ('clientSecret2', ['client', 'secret', '2']),
    ],
)
def test_names_split_at_separators_and_camel_case(name: str, components: list[str]) -> None:
    assert name_components(name) == components


@pytest.mark.parametrize(
    ('name', 'kind'),
    [
        ('DB_PASSWORD', Kind.PASSWORD),
        ('db_pwd', Kind.PASSWORD),
        ('AUTH_TOKEN', Kind.TOKEN),
        ('apiKey', Kind.API_KEY),
        ('API_KEY', Kind.API_KEY),
        ('apikey', Kind.API_KEY),
        ('SECRET_ACCESS_KEY', Kind.API_KEY),
        ('SECRET_KEY', Kind.SECRET),
        ('client_secret', Kind.SECRET),
        ('GITHUB_CREDENTIALS', Kind.SECRET),
        ('DB_PASS', Kind.PASSWORD),
        ('AUTH', Kind.SECRET),
        ('MY_API_KEY', Kind.API_KEY),
        ('ACCESS_TOKEN', Kind.TOKEN),
        ('DB_PASSWD', Kind.PASSWORD),
        ('access_token', Kind.TOKEN),
        ('PASS_WORD', Kind.PASSWORD),
    ],
)
def test_secret_names_give_the_kind_of_their_last_naming_word(name: str, kind: Kind) -> None:
    assert KeyValues().name_kind(name) == kind


NO_SECRET_NAMES = ['KEY', 'KEY_ID', 'API_KEY_ID', 'AWS_ACCESS_KEY_ID', 'HOSTNAME', 'PASSAGE', 'keyboard', 'mykey']


@pytest.mark.parametrize('name', NO_SECRET_NAMES)
def test_other_names_name_no_secret(name: str) -> None:
    assert KeyValues().name_kind(name) is None


@pytest.mark.parametrize(
    'text',
    [
        f'DB_PASSWORD={VALUE}',
        f'export DB_PASSWORD={VALUE}',
        f'db_password: {VALUE}',
        f'db_password := {VALUE}',
        f'db_password:={VALUE}',
        f'"db_password": "{VALUE}"',
        f"'db_password': '{VALUE}'",
        f'DB_PASSWORD="{VALUE}"',
        f'# .env\nDB_HOST=db.example.com\nDB_PASSWORD={VALUE}\n',
    ],
)
def test_each_assignment_form_gives_its_value(text: str) -> None:
    assert found(text) == [(VALUE, Kind.PASSWORD)]


@pytest.mark.parametrize(
    'value',
    [
        'short',
        '${DB_PASSWORD}',
        'changeme',
        '/run/secrets/db_password',
        '--from-file',
        'https://vault.example.com/v1/secret',
        'some_setting_name',
        'module.attribute.name',
    ],
)
def test_values_failing_the_value_shape_test_are_not_reported(value: str) -> None:
    assert found(f'DB_PASSWORD={value}') == []


@pytest.mark.parametrize(
    'text',
    [
        'Server=db.example.com;User Id=app;Password=Xy7&pw;rd;',
        'Server=db.example.com;Password=Xy7&pw;rd;Encrypt=true',
        'Password=Xy7&pw;rd;Server=db.example.com;',
        'conn = "Server=db.example.com;Password=Xy7&pw;rd;"',
        'Password=Xy7&pw;rd;',
        'Pwd=Xy7&pw;rd; next',
        'host=db.example.com user=app password=Xy7&pw;rd;',
    ],
)
def test_a_connection_string_parameter_ends_where_the_next_one_starts_or_the_string_ends(text: str) -> None:
    assert found(text) == [('Xy7&pw;rd', Kind.PASSWORD)]


@pytest.mark.parametrize(
    'text',
    [
        'Server=db.example.com;Password=changeme;',
        'Password=changeme;',
        'host=db.example.com password=changeme;',
    ],
)
def test_an_inert_connection_string_value_before_a_final_semicolon_stays_inert(text: str) -> None:
    assert found(text) == []


def test_names_inside_urls_are_left_to_the_url_rules() -> None:
    assert found(f'https://example.com/cb?db_password={VALUE}') == []


def test_a_name_in_a_token_cut_by_a_placeholder_anchors_nothing() -> None:
    assert found(f'[redacted token 1]DB_PASSWORD={VALUE}') == []
    assert found(f'DB_PASSWORD=[redacted password 1] API_KEY={VALUE}') == [(VALUE, Kind.API_KEY)]


def test_min_length_is_a_setting() -> None:
    assert found('PASSWORD=abc12') == []
    assert found('PASSWORD=abc12', KeyValues(min_length=5)) == [('abc12', Kind.PASSWORD)]
    with pytest.raises(ConfigurationError):
        KeyValues(min_length=0)


def test_naming_words_are_a_setting() -> None:
    words = NamingWords(identifiers={'password': ['kennwort'], 'token': ['zugangstoken']})

    stage = KeyValues(naming_words=words)

    assert found(f'DB_KENNWORT={VALUE} DB_PASSWORD={VALUE}', stage) == [(VALUE, Kind.PASSWORD)]
    assert found(f'APP_ZUGANGSTOKEN={VALUE}', stage) == [(VALUE, Kind.TOKEN)]
    assert found(f'APP_KEY={VALUE}', stage) == [(VALUE, Kind.SECRET)]


def test_the_stage_recognizes_its_own_placeholder_form() -> None:
    stage = KeyValues(placeholder=PlaceholderFormat('<<{kind}#{n}>>'))

    assert found(f'<<token#1>>DB_PASSWORD={VALUE}', stage) == []


@pytest.mark.parametrize(
    ('text', 'value', 'kind'),
    [
        ('cache.example.net:6380,password=Xy7!pw9,ssl=True', 'Xy7!pw9', Kind.PASSWORD),
        ('Data Source=db,1433;Initial Catalog=x;Password=Xy7;pw9;User ID=app', 'Xy7;pw9', Kind.PASSWORD),
        ('AccountName=acct;AccountKey=ab+cd/ef==;EndpointSuffix=core.example.net', 'ab+cd/ef==', Kind.SECRET),
        ('Endpoint=sb://ns.example.net/;SharedAccessKeyName=Root;SharedAccessKey=ab+cd/ef=', 'ab+cd/ef=', Kind.API_KEY),
    ],
)
def test_connection_string_parameters_give_their_value_alone(text: str, value: str, kind: Kind) -> None:
    assert found(text) == [(value, kind)]


@settings(max_examples=200, deadline=None)
@given(chat_texts())
def test_no_span_touches_a_placeholder(text: str) -> None:
    assert_no_span_touches_a_placeholder(KeyValues(), text)

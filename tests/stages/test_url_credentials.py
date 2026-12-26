"""Tests of the stage that finds credentials by their position in URLs, connection strings and curl arguments."""

import random

import pytest
from hypothesis import given
from hypothesis import settings

from benchmark import synth
from secret_redactor import ConfigurationError
from secret_redactor import Kind
from secret_redactor import PlaceholderFormat
from secret_redactor import Span
from secret_redactor.stages import UrlCredentials
from tests.stages.chat_texts import assert_nothing_reported_beside_a_placeholder
from tests.stages.chat_texts import chat_texts


def found(text: str, stage: UrlCredentials | None = None) -> list[tuple[str, str]]:
    spans = (stage or UrlCredentials()).detect(text)
    return [(text[span.start : span.end], span.kind) for span in spans]


def test_userinfo_password_is_found_whatever_it_looks_like() -> None:
    assert found('connect to postgres://app:a@db.example.com/main') == [('a', Kind.PASSWORD)]
    assert found('redis://:letmein@cache.example.net:6379') == [('letmein', Kind.PASSWORD)]


def test_generated_credential_urls_give_their_password() -> None:
    rng = random.Random(6)
    for _ in range(50):
        placed = synth.make_credential_url(rng, synth.make_password(rng, rng.randint(6, 30)))
        text = f'use {placed.text} please'

        assert UrlCredentials().detect(text) == [Span(placed.start + 4, placed.end + 4, Kind.PASSWORD)]


@pytest.mark.parametrize(
    ('name', 'kind'),
    [
        ('password', Kind.PASSWORD),
        ('access_token', Kind.TOKEN),
        ('Api-Key', Kind.API_KEY),
        ('client_secret', Kind.SECRET),
        ('sig', Kind.SECRET),
    ],
)
def test_credential_query_values_take_the_kind_their_name_names(name: str, kind: Kind) -> None:
    rng = random.Random(name)
    placed = synth.make_query_url(rng, name, synth.make_password(rng, 20))

    assert UrlCredentials().detect(placed.text) == [Span(placed.start, placed.end, kind)]


def test_other_query_values_and_url_parts_are_left_alone() -> None:
    assert found('https://example.com/a/b?page=2&sort=name#top') == []


def test_a_query_value_holding_an_ampersand_is_found_whole() -> None:
    assert found('https://example.com/cb?token=ab&cd;ef&next=1') == [('ab&cd;ef', Kind.TOKEN)]


@pytest.mark.parametrize(
    'text',
    [
        'Driver={SQL Server};Server=db.example.com;Uid=app;Pwd=Xy7&pw;rd',
        'Server=db.example.com;User Id=app;Password=Xy7&pw;rd;Encrypt=true',
        'host=db.example.com user=app password=Xy7&pw;rd dbname=main',
        'jdbc:sqlserver://db.example.com:1433;user=app;password=Xy7&pw;rd',
    ],
)
def test_connection_string_passwords_are_found_whole(text: str) -> None:
    assert found(text) == [('Xy7&pw;rd', Kind.PASSWORD)]


@pytest.mark.parametrize(
    'text',
    [
        'Server=db.example.com;User Id=app;Password=Xy7&pw;rd;',
        'Server=db.example.com;User Id=app;Password=Xy7&pw;rd;\nnext line',
        'conn = "Server=db.example.com;Password=Xy7&pw;rd;"',
        'host=db.example.com user=app password=Xy7&pw;rd;',
    ],
)
def test_a_semicolon_that_ends_a_connection_string_is_no_part_of_the_password(text: str) -> None:
    assert found(text) == [('Xy7&pw;rd', Kind.PASSWORD)]


def test_an_inert_value_before_a_final_semicolon_stays_inert() -> None:
    assert found('Server=db.example.com;Password=changeme;') == []
    assert found('Server=db.example.com;Password=${DB_PASSWORD};') == []


def test_a_semicolon_inside_a_password_stays_in_it() -> None:
    assert found('Server=db;Password=Xy7;pw;rd; Encrypt=true') == [('Xy7;pw;rd', Kind.PASSWORD)]
    assert found('Server=db;Password=Xy7;pw;rd;x') == [('Xy7;pw;rd;x', Kind.PASSWORD)]


@pytest.mark.parametrize(
    'text',
    [
        '[redacted token 1]curl -u admin:Pw-12345 https://example.com',
        'curl [redacted token 1]-u admin:Pw-12345',
        'curl x[redacted token 1]--user admin:Pw-12345',
        '[redacted token 1];Password=Pw-12345',
        '[redacted token 1]a;Pwd=Pw-12345',
        '[redacted token 1]password=Pw-12345',
        'host=db [redacted token 1]password=Pw-12345',
        'curl -u admin:Pw-12345@db.example.com/x[redacted token 1]',
        '[redacted token 1]postgres://app:Pw-12345@db.example.com',
        'x[redacted token 1]https://example.com/cb?token=Pw-12345',
    ],
)
def test_an_anchor_in_a_token_a_placeholder_borders_anchors_nothing(text: str) -> None:
    assert found(text) == []


def test_anchors_set_apart_from_a_placeholder_still_anchor() -> None:
    text = '[redacted token 1] curl -u admin:Pw-12345 && psql "host=db password=Pw-67890"'

    assert found(text) == [('Pw-12345', Kind.PASSWORD), ('Pw-67890', Kind.PASSWORD)]


def test_curl_user_passwords_are_found_after_the_first_colon() -> None:
    assert found('curl -u admin:pa:ss https://example.com') == [('pa:ss', Kind.PASSWORD)]
    assert found('curl --user deploy:Pw-12 -X GET https://example.com') == [('Pw-12', Kind.PASSWORD)]


def test_a_bot_token_path_segment_is_a_token() -> None:
    rng = random.Random(3)
    identifier = synth.random_string(rng, synth.DIGITS, 10)
    body = synth.random_string(rng, synth.WORD_DASH, 35)
    text = f'GET https://api.example.org/bot{identifier}:{body}/getMe'

    assert found(text) == [(f'{identifier}:{body}', Kind.TOKEN)]


@pytest.mark.parametrize(
    'text',
    [
        'postgres://app:${DB_PASSWORD}@db.example.com/main',
        'postgres://app:***@db.example.com/main',
        'https://example.com/?token=$TOKEN',
        'https://example.com/?token={.data.token}',
        'Server=db;Password=changeme;Encrypt=true',
        'curl -u admin:xxxx https://example.com',
    ],
)
def test_inert_values_are_not_reported(text: str) -> None:
    assert found(text) == []


def test_min_length_drops_shorter_values() -> None:
    stage = UrlCredentials(min_length=4)

    assert found('postgres://app:abc@db.example.com https://example.com/?token=abcd', stage) == [('abcd', Kind.TOKEN)]


def test_min_length_below_one_is_a_configuration_error() -> None:
    with pytest.raises(ConfigurationError):
        UrlCredentials(min_length=0)


def test_a_value_bordering_a_placeholder_is_not_reported() -> None:
    assert found('Server=db;Password=[redacted password 1]x;') == []
    assert found('Server=db;Password=abc[redacted password 1];Encrypt=true') == []


def test_the_rest_of_a_url_cut_by_a_placeholder_yields_nothing() -> None:
    text = 'postgres://app:[redacted password 1]@db.example.com/next=redis://cache:Pw-12345@cache.example.net'

    assert found(text) == []


def test_a_url_after_a_placeholder_and_a_space_is_read_whole() -> None:
    assert found('[redacted password 1] postgres://app:Pw-1@db.example.com') == [('Pw-1', Kind.PASSWORD)]


def test_the_stage_recognizes_its_own_placeholder_form() -> None:
    stage = UrlCredentials(placeholder=PlaceholderFormat('<<{kind}#{n}>>'))

    assert found('Server=db;Password=<<password#1>>x;', stage) == []
    assert found('Server=db;Password=[redacted password 1]x;', stage) == [('[redacted', Kind.PASSWORD)]


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('cache.example.net:6380,password=Xy7!pw,ssl=True', 'Xy7!pw'),
        ('cache.example.net:6380,password=Xy7!pw', 'Xy7!pw'),
        ('Data Source=db,1433;Initial Catalog=x;Password=Xy7;pw;User ID=app', 'Xy7;pw'),
        ('tags=a,password=Xy7!pw', 'Xy7!pw'),
    ],
)
def test_connection_string_passwords_end_where_the_next_parameter_starts(text: str, value: str) -> None:
    assert found(text) == [(value, Kind.PASSWORD)]


def test_a_comma_password_outside_a_redis_host_list_is_no_position() -> None:
    assert found('mode=fast,tags=a,password=Xy7!pw') == []


@pytest.mark.parametrize(
    'text',
    [
        'https://maps.example.com/api/geocode/json?address=Main+St&key=MAPS_API_KEY',
        'https://api.example.com/v1/items?api_key=API_KEY_HERE&page=2',
        'https://example.com/cb#access_token=REPLACE_ME&state=x',
        'https://example.com/x?password=MY_PASS',
        'https://example.com/x?signature=SIGNATURE_VALUE',
        'https://example.com/x?key=A_B',
        'https://example.com/x?key=AB_CD_EF_GH_IJ_KL_MN_OP_QR',
        'redis://:CACHE_PASSWORD@cache.example.com:6379',
        'postgresql://app:DB_PASSWORD@db.example.com:5432/orders',
        'https://user:API_KEY_HERE@example.com/x?token=MY_TOKEN',
    ],
)
def test_a_capitals_stand_in_in_a_url_credential_position_is_not_reported(text: str) -> None:
    assert UrlCredentials().detect(text) == []


@pytest.mark.parametrize(
    'value',
    [
        'TOKEN',
        'APIKEY',
        'API_KEY_2',
        'API_KEY2',
        'KEY1_KEY2',
        'API__KEY',
        '_API_KEY',
        'API_KEY_',
        'API-KEY',
        'API.KEY',
        'Api_Key',
        'api_key',
        '\u041a\u041b\u042e\u0427_\u0410\u041f\u0418',
        '\u00c9T\u00c9_KEY',
        'API%5FKEY_HERE',
        '%41PI_KEY',
        'API_KEY_HERE.',
        'API_KEY_HERE,',
        'API_KEY_HERE)',
    ],
)
def test_a_value_outside_the_capitals_bound_is_still_reported(value: str) -> None:
    assert found(f'https://example.com/x?key={value}') == [(value, Kind.API_KEY)]


@pytest.mark.parametrize(
    'text',
    [
        'Server=db.example.com;Password=DB_PASSWORD;',
        'password=DB_PASSWORD',
        'mysql --password=DB_PASSWORD app',
        'curl -u admin:DB_PASSWORD https://example.com',
        'redis://cache.example.net:6380;password=DB_PASSWORD',
    ],
)
def test_a_capitals_value_in_another_credential_position_is_still_reported(text: str) -> None:
    assert found(text) == [('DB_PASSWORD', Kind.PASSWORD)]


def test_a_capitals_value_read_twice_is_still_reported_by_its_connection_string_reading() -> None:
    assert set(found('https://example.com/a?x=1;password=DB_PASSWORD')) == {('DB_PASSWORD', Kind.PASSWORD)}


def test_a_stand_in_beside_a_value_is_left_alone_and_the_value_reported() -> None:
    assert found('https://example.com/x?signature=SIGNATURE_VALUE&X-Amz-Signature=0') == [('0', Kind.SECRET)]


GLUED = 'Xy7' + 'kQ2'


def test_the_password_glued_to_a_clients_p_is_reported_as_a_password() -> None:
    assert found(f'mysql -u app -p{GLUED} shop') == [(GLUED, Kind.PASSWORD)]


@pytest.mark.parametrize('stand_in', ['$DB_PASS', '%DB_PASS%', 'YOUR_PASSWORD'])
def test_a_stand_in_glued_to_a_clients_p_is_not_reported(stand_in: str) -> None:
    """A control on both trees."""
    assert found(f'mysql -u app -p{stand_in} shop') == []


@pytest.mark.parametrize('flag', ['-p', '--password='])
def test_a_stand_in_with_a_mark_glued_after_it_is_reported_after_the_flag_as_after_the_option(flag: str) -> None:
    """The option form is a control on both trees."""
    assert found(f'mysql -u app {flag}${{DB_PASS}}, shop') == [('${DB_PASS},', Kind.PASSWORD)]


@pytest.mark.parametrize('flag', ['-p', '--password='])
def test_a_capitals_value_after_the_flag_is_reported_as_after_the_option(flag: str) -> None:
    """The option form is a control on both trees."""
    assert found(f'mysql -u app {flag}DB_PASSWORD shop') == [('DB_PASSWORD', Kind.PASSWORD)]


def test_the_client_ports_are_a_setting_of_digit_strings() -> None:
    assert UrlCredentials(client_ports=['3307']).client_ports == frozenset({'3307'})
    with pytest.raises(ConfigurationError, match='client_ports'):
        UrlCredentials(client_ports=['33a6'])


def test_the_word_after_a_clients_password_option_is_a_password() -> None:
    value = 'Qz7' + 'mwK2pL'
    assert found(f'sqlcmd -S db -U sa -P {value} -d x') == [(value, Kind.PASSWORD)]


@pytest.mark.parametrize('stand_in', ['$PASS', '%DB_PASS%', 'YOUR_PASSWORD'])
def test_a_stand_in_after_a_clients_password_option_is_not_reported(stand_in: str) -> None:
    """Controls on both trees."""
    assert found(f'sqlcmd -S db -U sa -P {stand_in}') == []


def test_the_password_option_clients_are_a_setting_of_client_words_and_an_option() -> None:
    assert UrlCredentials(password_option_clients=['oc login -p']).password_option_clients == frozenset({'oc login -p'})
    with pytest.raises(ConfigurationError, match='password_option_clients'):
        UrlCredentials(password_option_clients=['oc login'])


@settings(max_examples=200, deadline=None)
@given(chat_texts())
def test_nothing_is_reported_beside_a_placeholder(text: str) -> None:
    assert_nothing_reported_beside_a_placeholder(UrlCredentials(), text)

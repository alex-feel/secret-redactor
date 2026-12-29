"""Tests of the stage that finds values assigned to secret names."""

import random
import time
from typing import cast

import pytest
from hypothesis import given
from hypothesis import settings

from benchmark import synth
from secret_redactor import ConfigurationError
from secret_redactor import Kind
from secret_redactor import PlaceholderFormat
from secret_redactor import Redactor
from secret_redactor.stages import KeyValues
from secret_redactor.stages import NamingWords
from tests.stages.chat_texts import assert_nothing_reported_beside_a_placeholder
from tests.stages.chat_texts import chat_texts
from tests.stages.code_values import GEN

VALUE = synth.make_password(random.Random(21), 14)
P = ''.join(['Kq7', 'vR2', 'mZ9', 'xW4', 'tL'])
XML_NAME = 'ClearText' + 'Password'
XML_VALUE = synth.random_string(random.Random(1222), synth.ALNUM, 20)


def found(text: str, stage: KeyValues | None = None) -> list[tuple[str, str]]:
    return [(text[span.start : span.end], span.kind) for span in (stage or KeyValues()).detect(text)]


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


@pytest.mark.parametrize('name', ['MAGIC_WORD', 'magic-word', 'magic.word', 'magicWord', 'MY_MAGIC_WORD'])
def test_a_form_of_two_words_matches_two_adjacent_name_components(name: str) -> None:
    stage = KeyValues(naming_words=NamingWords(kinds={'token': ['magic word']}))

    assert stage.name_kind(name) == Kind.TOKEN


@pytest.mark.parametrize('name', ['BIG_MAGIC_WORD', 'bigMagicWord', 'MAGIC_WORD'])
def test_a_form_of_three_words_matches_no_setting_name(name: str) -> None:
    stage = KeyValues(naming_words=NamingWords(kinds={'token': ['big magic word']}))

    assert stage.name_kind(name) is None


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
        f'DB_PASSWORD = "{VALUE}"',
        f'db_password = {VALUE}',
        f'db_password\t=\t{VALUE}',
        f'[database]\nhost = db.example.com\ndb_password = {VALUE}\n',
        f'set db_password = {VALUE} in the config',
        f'в конфиге db_password = {VALUE} и не потеряй',
    ],
)
def test_each_assignment_form_gives_its_value(text: str) -> None:
    assert found(text) == [(VALUE, Kind.PASSWORD)]


@pytest.mark.parametrize('text', [f'db_password ={VALUE}', f'db_password= {VALUE}'])
def test_a_blank_on_one_side_of_the_equals_sign_makes_no_assignment(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(('text', 'value'), [('secret_name = "prod/db/main2"', 'prod/db/main2')])
def test_a_plain_value_under_a_secret_name_is_reported(text: str, value: str) -> None:
    assert [found_value for found_value, _ in found(text)] == [value]


@pytest.mark.parametrize(
    'text',
    [
        'auth_token = get_token()',
        'password = input("Password: ")',
        'access_token = secrets.token_hex(32)',
        'UPDATE account SET access_token = gen_random_uuid() WHERE owner_id = 5;',
        'UPDATE account SET access_token = uuid_in(md5(random()::text || clock_timestamp()::text))::uuid WHERE owner_id = 5;',
        'token: `partition = 3 AND NOT enabled`',
    ],
)
def test_a_call_under_a_secret_name_is_not_reported(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('password = ' + GEN, GEN),
        ('password = Summer(2024)', 'Summer(2024)'),
        ('api_token = ENV.fetch("API_TOKEN")', 'ENV.fetch('),
        ("password = $_POST['pwfield']", '$_POST['),
    ],
)
def test_a_value_that_is_no_code_call_under_a_secret_name_is_still_reported(text: str, value: str) -> None:
    assert [found_value for found_value, _ in found(text)] == [value]


@pytest.mark.parametrize('text', ['password = "404 Not Found"', 'DB_PASSWORD="409 Conflict"', 'password = "Summer2024 DATE"'])
def test_a_status_line_or_a_column_definition_under_a_secret_name_is_not_reported(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'value'),
    [('password = "401 Token Expired"', '401 Token Expired'), ("token: `api_key TEXT DEFAULT ''`", "api_key TEXT DEFAULT ''")],
)
def test_an_unregistered_status_line_or_a_definition_with_a_default_is_still_reported(text: str, value: str) -> None:
    assert [found_value for found_value, _ in found(text)] == [value]


@pytest.mark.parametrize(
    'text',
    [
        'SECRET_KEY = settings.SECRET_KEY,',
        'token: process.env.TOKEN;',
        'password = os.environ.TOKEN)',
        'const apiToken = process.env.API_TOKEN;',
        'token = self._token',
        'password = self._password;',
        'self.password = self.__password,',
        'secret = __API_KEY__',
        'api_key = self.__api_key',
    ],
)
def test_a_name_before_a_code_mark_under_a_secret_name_is_not_reported(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('password: string;', 'string;'),
        ('password: admin,', 'admin,'),
        ('password: sunflowers,', 'sunflowers,'),
        ('token: user_token_1,', 'user_token_1,'),
        ('token = self._token_1,', 'self._token_1,'),
        ('SECRET_KEY = settings.SECRET_KEY.', 'settings.SECRET_KEY.'),
        ('password = settings.SECRET_KEY,foo', 'settings.SECRET_KEY,foo'),
        ('password = (settings.SECRET_KEY)', '(settings.SECRET_KEY)'),
        ('password = self._;', 'self._;'),
        ('password = a.._b;', 'a.._b;'),
    ],
)
def test_a_plain_word_or_a_name_with_a_digit_before_a_code_mark_is_still_reported(text: str, value: str) -> None:
    assert [found_value for found_value, _ in found(text)] == [value]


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


@pytest.mark.parametrize('text', ['TOKEN_SCOPES=read:org', 'token_scopes = read:packages', 'token_scopes: write:packages'])
def test_a_permission_scope_under_a_secret_name_is_not_reported(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'value'), [('TOKEN_SCOPES=repo:status', 'repo:status'), ('TOKEN_SCOPES=read:org2', 'read:org2')]
)
def test_a_scope_outside_the_bounds_under_a_secret_name_is_still_reported(text: str, value: str) -> None:
    assert [found_value for found_value, _ in found(text)] == [value]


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


@pytest.mark.parametrize(
    'template',
    ['password: Ab9#kL4mQ2;Server=db{}', 'API_KEY: Xy7#mQ2kL4=cache.example.net:6380,password=Ab9#kL4,ssl=True{}'],
)
def test_a_value_in_a_token_a_placeholder_borders_is_not_reported(template: str) -> None:
    assert found(template.format('[redacted token 1]')) == []
    assert found(template.format(' [redacted token 1]'))


def test_min_length_is_a_setting() -> None:
    assert found('PASSWORD=abc12') == []
    assert found('PASSWORD=abc12', KeyValues(min_length=5)) == [('abc12', Kind.PASSWORD)]
    with pytest.raises(ConfigurationError):
        KeyValues(min_length=0)


def test_the_written_form_bounds_are_settings() -> None:
    label = 'new_password = "Reset password"'
    template = 'CACHE_KEY = "{tenant}:{orderId}:lock"'

    assert found(label) == []
    assert found(label, KeyValues(min_label_words=3)) == [('Reset password', Kind.PASSWORD)]
    assert found(label, KeyValues(min_label_words=1, max_label_words=1)) == [('Reset password', Kind.PASSWORD)]
    assert found(template) == []
    assert found(template, KeyValues(max_form_length=20)) == [('{tenant}:{orderId}:lock', Kind.SECRET)]
    assert found(template, KeyValues(max_form_length=0)) == [('{tenant}:{orderId}:lock', Kind.SECRET)]
    with pytest.raises(ConfigurationError, match='max_form_length must be at least 0'):
        KeyValues(max_form_length=-1)
    with pytest.raises(ConfigurationError, match='min_label_words must be at least 1'):
        KeyValues(min_label_words=0)
    with pytest.raises(ConfigurationError, match='max_label_words must be at least min_label_words'):
        KeyValues(min_label_words=3, max_label_words=2)


FIELD_VALUE = 'K' + synth.random_string(random.Random(20261226), synth.ALNUM, 16) + '7'
"""A made-up secret of 18 letters and digits for a run of fields joined by `&`."""


def test_the_letters_of_a_field_name_that_can_be_cut_are_a_setting() -> None:
    stage = KeyValues(min_field_name_letters=3)

    assert KeyValues().min_field_name_letters == 2
    assert stage.min_field_name_letters == 3
    assert found(f'username=bob&token={FIELD_VALUE}&scope=read') == [(FIELD_VALUE, Kind.TOKEN)]
    assert found(f'username=bob&token={FIELD_VALUE}&sc=read', stage) == [(f'{FIELD_VALUE}&sc=read', Kind.TOKEN)]


@pytest.mark.parametrize('value', [0, -1, True, 2.0, '2', None])
def test_a_field_name_letter_count_that_is_no_integer_of_one_or_more_is_refused(value: object) -> None:
    with pytest.raises(ConfigurationError, match='min_field_name_letters must be an integer of 1 or more'):
        KeyValues(min_field_name_letters=cast('int', value))


def test_a_quoted_call_argument_is_never_cut() -> None:
    text = f'password = encrypt("{FIELD_VALUE}&scope=read")'

    assert found(text) == [(f'{FIELD_VALUE}&scope=read', Kind.PASSWORD)]


def test_the_form_bound_settles_a_store_location() -> None:
    text = 'SECRET_PATH=secret/data/app/token'

    assert found(text) == []
    assert found(text, KeyValues(max_form_length=21)) == []
    assert found(text, KeyValues(max_form_length=20)) == [('secret/data/app/token', Kind.SECRET)]


def test_the_form_bound_leaves_a_claim_pair_on() -> None:
    off = KeyValues(max_form_length=0)

    assert found('token: secret/data/app', off) == [('secret/data/app', Kind.TOKEN)]
    assert found('token: role=admin-readers', off) == []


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
def test_nothing_is_reported_beside_a_placeholder(text: str) -> None:
    assert_nothing_reported_beside_a_placeholder(KeyValues(), text)


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'password: {P}. next', P),
        (f'password: {P}.', P + '.'),
        (f'DB_PASSWORD={P}. next', P + '.'),
    ],
)
def test_a_sentence_tail_leaves_the_span_only_before_more_words_and_never_after_equals(text: str, value: str) -> None:
    assert [text[span.start : span.end] for span in KeyValues().detect(text)] == [value]


def test_a_stand_in_with_a_sentence_tail_is_inert() -> None:
    assert KeyValues().detect('token: ${NAME}.') == []


@pytest.mark.parametrize(
    ('name', 'kind'),
    [(XML_NAME, Kind.PASSWORD), ('Api' + 'Key', Kind.API_KEY), ('TokenLifetime', Kind.TOKEN)],
)
def test_the_value_of_an_xml_key_value_pair_is_reported_with_the_kind_its_name_names(name: str, kind: Kind) -> None:
    assert found(f'<add key="{name}" value="{XML_VALUE}" />') == [(XML_VALUE, kind)]


def test_the_value_of_an_xml_name_value_pair_is_reported_with_the_kind_its_name_names() -> None:
    assert found(f'<add name="{XML_NAME}" value="{XML_VALUE}" />') == [(XML_VALUE, Kind.PASSWORD)]


@pytest.mark.parametrize('value', ['hunter2', 'correct horse battery staple'])
def test_a_short_password_and_a_passphrase_in_an_xml_pair_are_reported(value: str) -> None:
    assert found(f'<add key="{XML_NAME}" value="{value}" />') == [(value, Kind.PASSWORD)]


@pytest.mark.parametrize(
    'text',
    [
        f'<add key="{XML_NAME}" value="" />',
        f'<add key="{XML_NAME}" value="[redacted password 1]" />',
        f'<add key="{XML_NAME}" value="changeme" />',
        f'<add key="{XML_NAME}" value="true" />',
        f'<add key="{XML_NAME}" value="ab1cd" />',
        '<add key="TokenEndpoint" value="https://login.example.com/oauth2/token" />',
        f'<add key="Username" value="{XML_VALUE}" />',
        f'<add value="{XML_VALUE}" key="{XML_NAME}" />',
    ],
)
def test_nothing_is_reported_in_an_xml_pair_whose_value_or_form_holds_no_secret(text: str) -> None:
    assert found(text) == []


PATH_PASSWORD = '7/K_x3m8' + 'qrtvw.Q'
"""A generated password of path shape whose pieces mix cases and digits."""


@pytest.mark.parametrize('text', ['TOKEN_FILE=keys/sa.json', 'DB_PASSWORD=conf/app.ini', 'password = conf/app.ini'])
def test_a_relative_file_path_written_as_words_is_no_value(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(('text', 'value'), [('DB_PASSWORD=' + PATH_PASSWORD, PATH_PASSWORD), ('token: dir/.env', 'dir/.env')])
def test_a_relative_path_not_written_as_words_is_still_a_value(text: str, value: str) -> None:
    assert [found_value for found_value, _ in found(text)] == [value]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('PASSWORD_PROMPT = "Enter password: "', []),
        ('password_prompt: "Vault password: "', []),
        ('PASSWORD_PROMPT = "Password (again): "', [('Password (again): ', Kind.PASSWORD)]),
    ],
)
def test_a_quoted_prompt_under_a_secret_name_is_no_value(text: str, expected: list[tuple[str, str]]) -> None:
    assert found(text) == expected


@pytest.mark.parametrize('name', ['PublicKeyToken', 'nextPageToken', 'NextToken', 'continuationToken'])
def test_nothing_is_reported_under_a_name_that_ends_in_a_plain_ending(name: str) -> None:
    value = synth.random_string(random.Random(41), synth.ALNUM, 24)

    assert KeyValues().detect(f'{name}={value}') == []


@pytest.mark.parametrize('name', ['page_token', 'NEXT_PUBLIC_API_TOKEN', 'nextPageTokenTtl'])
def test_a_name_that_ends_in_no_plain_ending_keeps_its_value_reported(name: str) -> None:
    value = synth.random_string(random.Random(41), synth.ALNUM, 24)
    text = f'{name}={value}'

    assert [text[span.start : span.end] for span in KeyValues().detect(text)] == [value]


SLOWDOWN = 20
"""How many times longer one line of calls under a secret name may take to redact than plain assignments.

On one line of glued calls every value runs to the line's last value; the copy step takes no text
of a value longer than every stretch no region holds, so those nested values cost nothing there.
"""

KIBIBYTES_32 = 32 << 10


def seconds_to_redact(text: str) -> float:
    """Return the fewest seconds of three redactions of a text by `KeyValues` alone."""
    redactor = Redactor([KeyValues()])
    timings = []
    for _ in range(3):
        started = time.perf_counter()
        redactor.redact(text)
        timings.append(time.perf_counter() - started)
    return min(timings)


def test_one_line_of_calls_under_a_secret_name_is_redacted_about_as_fast_as_plain_assignments() -> None:
    call = 'f(auth=creds)'
    plain = 'auth=creds '

    calls = seconds_to_redact(call * (KIBIBYTES_32 // len(call)))

    assert calls < SLOWDOWN * seconds_to_redact(plain * (KIBIBYTES_32 // len(plain)))

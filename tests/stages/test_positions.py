"""Tests of the credential-position recognizers: URL userinfo passwords, query and fragment values, bot tokens in URL
paths, connection strings, curl user arguments and authorization headers.
"""

import random
import unicodedata
import uuid

import pytest

from benchmark import synth
from secret_redactor._types import Kind
from secret_redactor.stages._positions import CREDENTIAL_HEADERS
from secret_redactor.stages._positions import CREDENTIAL_PARAMETERS
from secret_redactor.stages._positions import VENDOR_SCHEMES
from secret_redactor.stages._positions import CredentialPosition
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_parameter_kind
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView
from tests.stages import russian
from tests.stages.position_reading import PLACEHOLDER
from tests.stages.position_reading import components
from tests.stages.position_reading import found
from tests.stages.position_reading import generated_bot_token

# URL userinfo passwords


def test_userinfo_password_is_a_password_position() -> None:
    text = 'connect to postgres://app:Xy7!pw@example.com/db now'

    assert found(text) == [('Xy7!pw', Kind.PASSWORD, CredentialSource.USERINFO)]


def test_userinfo_password_of_a_prefixed_scheme_is_found() -> None:
    text = 'DATABASE_URL=jdbc:postgresql://app:Xy7!pw@example.com/main'

    assert found(text) == [('Xy7!pw', Kind.PASSWORD, CredentialSource.USERINFO)]


def test_userinfo_password_without_a_user_is_found() -> None:
    assert found('redis://:Xy7!pw@example.com:6379') == [('Xy7!pw', Kind.PASSWORD, CredentialSource.USERINFO)]


def test_a_one_character_userinfo_password_is_found() -> None:
    assert found('ftp://bob:x@example.com') == [('x', Kind.PASSWORD, CredentialSource.USERINFO)]


def test_userinfo_without_a_password_is_no_position() -> None:
    assert found('ssh://git@example.com/repo https://bob:@example.com') == []


# Query and fragment values


def test_credential_named_query_values_are_positions() -> None:
    text = 'https://example.com/cb?access_token=AbC1&state=x&api-key=K9&Client_Secret=s3&sig=z1&password=p&ss;w0rd'

    assert found(text) == [
        ('AbC1', Kind.TOKEN, CredentialSource.QUERY),
        ('K9', Kind.API_KEY, CredentialSource.QUERY),
        ('s3', Kind.SECRET, CredentialSource.QUERY),
        ('z1', Kind.SECRET, CredentialSource.QUERY),
        ('p&ss;w0rd', Kind.PASSWORD, CredentialSource.QUERY),
    ]


def test_credential_named_fragment_values_are_positions() -> None:
    assert found('https://example.com/cb#id_token=AbC1&state=x') == [('AbC1', Kind.TOKEN, CredentialSource.QUERY)]


def test_query_value_without_a_credential_name_is_no_position() -> None:
    assert found('https://example.com/search?q=Xy7!pw&page=2&tokens=3') == []


def test_empty_query_value_is_no_position() -> None:
    assert found('https://example.com/cb?token=&password=&key=#sig=') == []


@pytest.mark.parametrize(('name', 'kind'), sorted(CREDENTIAL_PARAMETERS.items()))
def test_every_credential_parameter_name_has_its_kind(name: str, kind: Kind) -> None:
    assert found(f'https://example.com/?{name}=Xy7') == [('Xy7', kind, CredentialSource.QUERY)]


def test_credential_parameter_names_are_the_documented_list() -> None:
    assert CREDENTIAL_PARAMETERS == {
        'password': Kind.PASSWORD,
        'passwd': Kind.PASSWORD,
        'pwd': Kind.PASSWORD,
        'pass': Kind.PASSWORD,
        'token': Kind.TOKEN,
        'accesstoken': Kind.TOKEN,
        'refreshtoken': Kind.TOKEN,
        'idtoken': Kind.TOKEN,
        'privatetoken': Kind.TOKEN,
        'apitoken': Kind.TOKEN,
        'authtoken': Kind.TOKEN,
        'oauthtoken': Kind.TOKEN,
        'xamzsecuritytoken': Kind.TOKEN,
        'apikey': Kind.API_KEY,
        'key': Kind.API_KEY,
        'subscriptionkey': Kind.API_KEY,
        'auth': Kind.SECRET,
        'secret': Kind.SECRET,
        'clientsecret': Kind.SECRET,
        'signature': Kind.SECRET,
        'sig': Kind.SECRET,
        'xamzsignature': Kind.SECRET,
        'xgoogsignature': Kind.SECRET,
        'oauthsignature': Kind.SECRET,
        'credential': Kind.SECRET,
    }


@pytest.mark.parametrize(
    ('name', 'kind'),
    [('Access-Token', Kind.TOKEN), ('API_KEY', Kind.API_KEY), ('client_secret', Kind.SECRET), ('pass-word', Kind.PASSWORD)],
)
def test_credential_parameter_kind_ignores_case_dashes_and_underscores(name: str, kind: Kind) -> None:
    assert credential_parameter_kind(name) == kind


@pytest.mark.parametrize('name', ['state', 'tokens', 'keys', 'passkey', ''])
def test_other_parameter_names_have_no_kind(name: str) -> None:
    assert credential_parameter_kind(name) is None


# Bot tokens in URL paths


def test_bot_path_segment_is_a_token_position() -> None:
    token = generated_bot_token(1)
    text = f'curl https://api.example.com/bot{token}/getMe'

    assert found(text) == [(token, Kind.TOKEN, CredentialSource.BOT_PATH)]


def test_bot_segment_needs_digits_and_a_colon() -> None:
    assert found('https://example.com/bot/help https://example.com/botany:x https://example.com/bot12:') == []


# Connection strings


def test_connection_string_password_keeps_inner_ampersands_and_semicolons() -> None:
    text = 'Server=db;User Id=app;Password=p@ss;w0rd&x;Database=main'

    assert found(text) == [('p@ss;w0rd&x', Kind.PASSWORD, CredentialSource.CONNECTION_STRING)]


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('Driver={SQL Server};PWD=Xy7!pw;Trusted_Connection=no', 'Xy7!pw'),
        ('host=db user=app password=Xy7!pw dbname=main', 'Xy7!pw'),
        ('Data Source=db;User Password=Xy7!pw;Pooling=true', 'Xy7!pw'),
        ('jdbc:sqlserver://db:1433;user=app;password=Xy7!pw', 'Xy7!pw'),
        ('pwd="Xy 7!pw";x=1', 'Xy 7!pw'),
    ],
)
def test_connection_string_forms(text: str, value: str) -> None:
    assert found(text) == [(value, Kind.PASSWORD, CredentialSource.CONNECTION_STRING)]


def test_connection_string_name_must_stand_alone() -> None:
    assert found('mypassword=x old_pwd=y db.password=z') == []


def test_connection_string_password_after_any_whitespace_is_found() -> None:
    text = 'host=db\u00a0password=Xy7!pw xuser password=Q1w2'

    assert found(text) == [
        ('Xy7!pw', Kind.PASSWORD, CredentialSource.CONNECTION_STRING),
        ('Q1w2', Kind.PASSWORD, CredentialSource.CONNECTION_STRING),
    ]


def test_connection_string_names_are_ascii_only() -> None:
    assert found('Server=db;pa\u017f\u017fword=x') == []


@pytest.mark.parametrize(
    'text',
    [
        'PWD=/home/runner/work/app',
        'OLDPWD=/tmp\nPWD=/var/lib/app',
        'PWD=~/projects/site',
        'PWD=./build',
        'PWD=../shared',
        'export PWD=/opt/tool',
        'pwd=/etc/app/conf.d',
        'password=/srv/app/releases/current',
        'declare -x PWD="/srv/app"',
        'PWD=/srv/app;',
        f'HOME=/root PWD=/srv/{russian.DATA}/app ./run.sh',
        f'password=/{russian.PASSWORD.capitalize()}2024',
        f'pwd=C:\\{russian.USERS}\\{russian.IVAN}',
        f'PWD=/Users/{unicodedata.normalize("NFD", russian.ANDREY)}/work',
    ],
)
def test_a_path_after_a_password_name_at_the_start_of_a_token_is_no_position(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('Server=db.example.com;Pwd=/x1/y2', '/x1/y2'),
        ('Server=db.example.com;Pwd=/x1/y2;', '/x1/y2'),
        ('cache.example.net:6380,password=/x1/y2,ssl=True', '/x1/y2'),
        ('PWD=/x1!y2#z3', '/x1!y2#z3'),
        (f'PWD=/srv/{russian.DATA}#2', f'/srv/{russian.DATA}#2'),
        ('pwd=~x1/y2', '~x1/y2'),
        ('User Password=/x1/y2', '/x1/y2'),
    ],
)
def test_a_password_parameter_keeps_a_value_that_is_no_path_or_follows_a_separator(text: str, value: str) -> None:
    assert found(text) == [(value, Kind.PASSWORD, CredentialSource.CONNECTION_STRING)]


def test_connection_string_with_spaces_around_the_equals_sign_is_no_position() -> None:
    assert found('Password = Xy7!pw') == []


# curl user arguments


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('curl -u alice:Xy7!pw https://example.com', 'Xy7!pw'),
        ('curl --user alice@example.com:Xy7:pw https://example.com', 'Xy7:pw'),
        ('curl -s -ualice:Xy7!pw https://example.com', 'Xy7!pw'),
        ('curl -u "alice:Xy 7!pw" https://example.com', 'Xy 7!pw'),
        ("curl https://example.com -u 'alice:Xy7!pw'", 'Xy7!pw'),
    ],
)
def test_curl_user_password_is_a_password_position(text: str, value: str) -> None:
    assert found(text) == [(value, Kind.PASSWORD, CredentialSource.CURL_USER)]


def test_curl_user_without_a_password_is_no_position() -> None:
    assert found('curl -u alice https://example.com') == []


@pytest.mark.parametrize('line_break', ['\n', '\r\n'])
def test_user_flag_on_a_continuation_line_belongs_to_the_curl(line_break: str) -> None:
    text = f'curl -X POST https://example.com/api \\{line_break}  -H "Accept: text/plain" \\{line_break}  -u alice:Xy7!pw'

    assert found(text) == [('Xy7!pw', Kind.PASSWORD, CredentialSource.CURL_USER)]
    assert components(text)[-2:] == ['alice', 'Xy7!pw']


def test_user_flag_needs_curl_earlier_in_the_same_command() -> None:
    assert found('mysql -u root:Xy7 db') == []
    assert found('curl https://example.com\nsu -u alice:Xy7') == []
    assert found('curl https://example.com \\ \nsu -u alice:Xy7') == []
    assert found('curl https://example.com\\\n\nsu -u alice:Xy7') == []
    assert found('curling -u alice:Xy7') == []


def key_block(label: str = 'RSA PRIVATE KEY') -> str:
    return synth.make_pem_block(random.Random(label), label, size=96)


def curl_passwords(text: str) -> list[str]:
    return [value for value, _, source in found(text) if source is CredentialSource.CURL_USER]


@pytest.mark.parametrize('form', ['{block}', '--key "{block}"', "--key '{block}'"])
def test_a_user_flag_after_a_private_key_block_belongs_to_the_curl_before_it(form: str) -> None:
    text = f'curl https://api.example.com {form.format(block=key_block())} -u admin:Xy7!pw'

    assert curl_passwords(text) == ['Xy7!pw']


def test_a_user_flag_after_a_private_key_block_needs_the_curl_on_the_begin_line_or_after_it() -> None:
    assert curl_passwords(f'curl https://api.example.com\n{key_block()} -u admin:Xy7!pw') == []
    assert curl_passwords(f'curl https://api.example.com {key_block()}\nsu -u admin:Xy7!pw') == []


def test_a_block_whose_begin_line_a_placeholder_borders_ends_the_curl_command() -> None:
    text = f'curl https://api.example.com {PLACEHOLDER}{key_block()} -u admin:Xy7!pw'

    assert curl_passwords(text) == []


def test_a_block_left_after_another_is_replaced_never_joins_more_lines_than_before() -> None:
    label = 'EC PRIVATE KEY'
    lines = key_block(label).split('\n')
    begin, body, end = lines[0], lines[1:-1], lines[-1]
    text = '\n'.join(
        [
            f'[redacted token 1]{begin}',
            *body,
            begin,
            *body,
            f'{end} curl https://api.example.com',
            f'[redacted token 2]{begin}',
            *body,
            f'{end} -u admin:Xy7!pw',
        ]
    )
    middle_start = text.index(begin, text.index(body[-1]))
    middle_end = text.index(end) + len(end)
    redacted = f'{text[:middle_start]}[redacted private key 1]{text[middle_end:]}'

    assert curl_passwords(text) == []
    assert curl_passwords(redacted) == []


# Authorization headers


@pytest.mark.parametrize(
    ('text', 'value', 'kind'),
    [
        ('Authorization: Bearer abc.def-ghi', 'abc.def-ghi', Kind.TOKEN),
        ('authorization:token Xy7pw', 'Xy7pw', Kind.TOKEN),
        ('curl -H "Authorization: Basic QWxhZGRpbjpvcGVu" https://example.com', 'QWxhZGRpbjpvcGVu', Kind.PASSWORD),
        ('{"Authorization": "Bearer Xy7pw"}', 'Xy7pw', Kind.TOKEN),
        ("{'authorization': 'token Xy7pw'}", 'Xy7pw', Kind.TOKEN),
        ('X-Api-Key: K9xy', 'K9xy', Kind.API_KEY),
        ('-H "api-key:K9xy"', 'K9xy', Kind.API_KEY),
        ('{"X-Auth-Token": "Xy7pw"}', 'Xy7pw', Kind.TOKEN),
        ('PRIVATE-TOKEN: Xy7pw', 'Xy7pw', Kind.TOKEN),
        ('x-access-token: Xy7pw', 'Xy7pw', Kind.TOKEN),
    ],
)
def test_authorization_header_values_are_positions(text: str, value: str, kind: Kind) -> None:
    assert found(text) == [(value, kind, CredentialSource.HEADER)]


def test_credential_header_names_are_the_documented_list() -> None:
    assert CREDENTIAL_HEADERS == {
        'x-api-key': Kind.API_KEY,
        'api-key': Kind.API_KEY,
        'x-auth-token': Kind.TOKEN,
        'private-token': Kind.TOKEN,
        'x-access-token': Kind.TOKEN,
    }


def test_a_vendor_scheme_value_is_a_header_position_when_it_has_the_shape_of_a_credential() -> None:
    uuid_value = str(uuid.UUID(int=random.Random(5).getrandbits(128), version=4))

    assert found(f'Authorization: GenieKey {uuid_value}') == [(uuid_value, Kind.API_KEY, CredentialSource.HEADER)]
    assert found('Authorization: GenieKey a1b2c3d') == []


def test_vendor_scheme_words_are_the_documented_list() -> None:
    assert VENDOR_SCHEMES == {
        'splunk': Kind.TOKEN,
        'geniekey': Kind.API_KEY,
        'ssws': Kind.TOKEN,
        'deepl-auth-key': Kind.API_KEY,
        'klaviyo-api-key': Kind.API_KEY,
        'bot': Kind.TOKEN,
        'apikey': Kind.API_KEY,
        'zoho-oauthtoken': Kind.TOKEN,
    }


@pytest.mark.parametrize(
    'text',
    [
        'Authorization: Digest Xy7pw',
        'Authorization: Bearer',
        'Authorization: Bearer\nnext',
        'MyX-Api-Key: K9xy',
        'X-Api-Keys: K9xy',
        'Proxy-Authorization: Bearer Xy7pw',
    ],
)
def test_other_headers_are_no_positions(text: str) -> None:
    assert found(text) == []


# Credential positions as value objects


def test_credential_positions_are_value_objects() -> None:
    assert credential_positions(TextView('ftp://u:p@example.com')) == [
        CredentialPosition(start=8, end=9, kind=Kind.PASSWORD, source=CredentialSource.USERINFO, anchors=(0,))
    ]


@pytest.mark.parametrize(
    ('text', 'anchor_texts'),
    [
        ('see ftp://u:p@example.com', ['ftp']),
        ('-H "Authorization: Bearer abc"', ['Authorization']),
        ('{"X-Api-Key": "abc"}', ['"X-Api-Key', 'X-Api-Key']),
        ('Server=db;Password=abc;', ['Password']),
        ('run curl -s -u admin:abc', ['curl', '-u']),
    ],
)
def test_credential_positions_name_the_offsets_they_anchor_at(text: str, anchor_texts: list[str]) -> None:
    (position,) = credential_positions(TextView(text))

    assert [text.index(anchor) for anchor in anchor_texts] == list(position.anchors)

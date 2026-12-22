"""Tests of the credential-position and assignment recognizers and the widening components."""

import random
import string
import time
import unicodedata
import uuid
from itertools import pairwise

import pytest
from hypothesis import given
from hypothesis import strategies as st

from benchmark import synth
from secret_redactor._intervals import Interval
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Kind
from secret_redactor.stages._positions import CREDENTIAL_HEADERS
from secret_redactor.stages._positions import CREDENTIAL_PARAMETERS
from secret_redactor.stages._positions import VENDOR_SCHEMES
from secret_redactor.stages._positions import Assignment
from secret_redactor.stages._positions import CredentialPosition
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import assignments
from secret_redactor.stages._positions import attribute_names
from secret_redactor.stages._positions import credential_parameter_kind
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._positions import port_parameters
from secret_redactor.stages._positions import token_components
from secret_redactor.stages._text import TextView
from tests.stages import russian
from tests.stages.position_reading import PLACEHOLDER
from tests.stages.position_reading import found

TOKEN_RU = '\u0422\u043e\u043a\u0435\u043d'
"""The Russian word for 'token', written with escapes so the source holds only ASCII."""


def assigned(text: str, placeholder: PlaceholderFormat | None = None) -> list[tuple[str, str]]:
    view = TextView(text) if placeholder is None else TextView(text, placeholder)
    return [(text[slice(*item.name)], text[slice(*item.value)]) for item in assignments(view)]


def components(text: str) -> list[str]:
    return [text[start:end] for start, end in token_components(TextView(text))]


def generated_bot_token(seed: int) -> str:
    generator = random.Random(seed)
    identifier = ''.join(generator.choices(string.digits, k=10))
    body = ''.join(generator.choices(string.ascii_letters + string.digits + '_-', k=34))
    return f'{identifier}:A{body}'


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


# Placeholders are hard delimiters


@pytest.mark.parametrize(
    'text',
    [
        f'https://bob:{PLACEHOLDER}@example.com/x',
        f'https://example.com/?token={PLACEHOLDER}&a=1',
        f'Server=db;Password={PLACEHOLDER};Database=main',
        f'curl -u bob:{PLACEHOLDER} https://example.com',
        f'Authorization: Bearer {PLACEHOLDER}',
        f'X-Api-Key: {PLACEHOLDER}',
        f'https://example.com/bot{PLACEHOLDER}/getMe',
    ],
)
def test_a_placeholder_where_the_value_was_yields_no_position(text: str) -> None:
    assert found(text) == []


def test_a_connection_password_name_glued_to_a_placeholder_still_gives_its_position() -> None:
    text = f'{PLACEHOLDER}password=Xy7!pw'
    [position] = credential_positions(TextView(text))

    assert text[position.start : position.end] == 'Xy7!pw'
    assert position.anchors == (len(PLACEHOLDER),)
    assert found(f'{PLACEHOLDER} password=Xy7!pw') == [('Xy7!pw', Kind.PASSWORD, CredentialSource.CONNECTION_STRING)]


TRICKY_FORM = PlaceholderFormat('<<"x:// curl -u x:{kind} password={n} Authorization: Bearer y>>')
"""A placeholder form whose literals hold a URL separator, a quote, a curl user flag and header and parameter names."""


def tricky(kind: str, n: int) -> str:
    return TRICKY_FORM.render(kind, n)


def test_nothing_anchors_inside_a_placeholder_of_a_tricky_form() -> None:
    text = f'{tricky("token", 1)} {tricky("api key", 2)}x {tricky("password", 3)}'

    assert found(text, TRICKY_FORM) == []
    assert assigned(text, TRICKY_FORM) == []


def test_components_never_enter_a_placeholder_of_a_tricky_form() -> None:
    text = f'a{tricky("token", 1)}b NAME={tricky("password", 2)};x=1'
    view = TextView(text, TRICKY_FORM)
    inside = {position for start, end in view.placeholders for position in range(start, end)}

    for start, end in token_components(view):
        assert not inside & set(range(start, end))


@pytest.mark.parametrize(
    'tail',
    [
        ' Authorization: Bearer ',
        ' X-Api-Key: ',
        ' ;password=',
        ' --password=',
        ' NAME=',
        ' curl -u ',
        ' curl ',
        ' curl -u bob:',
    ],
)
def test_nothing_anchors_on_a_placeholder_that_ends_like_a_name(tail: str) -> None:
    form = PlaceholderFormat('<<{kind} {n}' + tail)
    text = f'{form.render("token", 1)}-u alice:Xy7!pw'

    assert found(text, form) == []
    assert assigned(text, form) == []


# Assignments


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('NAME=value', [('NAME', 'value')]),
        ('export DB_PASS=Xy7!pw', [('DB_PASS', 'Xy7!pw')]),
        ('password: Xy7!pw', [('password', 'Xy7!pw')]),
        ('db.password:\tXy7!pw', [('db.password', 'Xy7!pw')]),
        ('NAME := value', [('NAME', 'value')]),
        ('NAME:=value', [('NAME', 'value')]),
        ('NAME = value', [('NAME', 'value')]),
        ('NAME\t=\tvalue', [('NAME', 'value')]),
        ('db_password = "Xy 7!pw"', [('db_password', 'Xy 7!pw')]),
        ("client_secret = 'Xy7!pw'", [('client_secret', 'Xy7!pw')]),
        ('[default]\naws_secret_access_key = Xy7!pw', [('aws_secret_access_key', 'Xy7!pw')]),
        ('a = b = c', [('a', 'b'), ('b', 'c')]),
        ('Token: `Xy7!pw`', [('Token', 'Xy7!pw')]),
        (
            '{"password": "Xy 7!pw", \'token\':\'t9\', "port": 5432}',
            [('password', 'Xy 7!pw'), ('token', 't9'), ('port', '5432}')],
        ),
        ('A=1\nB="two words"\nC=', [('A', '1'), ('B', 'two words')]),
        ('a=b=c', [('a', 'b=c'), ('b', 'c')]),
        ('--password=Xy7!pw', [('password', 'Xy7!pw')]),
        ('DATABASE_URL=postgres://app:pw@example.com/db', [('DATABASE_URL', 'postgres://app:pw@example.com/db')]),
    ],
)
def test_assignment_forms(text: str, expected: list[tuple[str, str]]) -> None:
    assert assigned(text) == expected


@pytest.mark.parametrize(
    'text',
    [
        f'{TOKEN_RU}: `Xy7!pw`',
        'NAME =value',
        'NAME == value',
        'NAME = ',
        'password:Xy7!pw',
        '---password=Xy7!pw',
        '--password: Xy7!pw',
        '9name=value',
        'https://example.com/?a=b&c=d#e=f',
        'NAME= value',
        f'NAME={PLACEHOLDER}',
    ],
)
def test_no_assignment(text: str) -> None:
    assert assigned(text) == []


def test_assignments_are_value_objects() -> None:
    assert assignments(TextView('a=b')) == [Assignment(name=(0, 1), value=(2, 3))]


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


# Widening components


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('one two', ['one', 'two']),
        (
            'https://alice:pw@example.com:8443/a/b?token=t&q=1#access_token=f&s=2',
            ['https', 'alice', 'pw', 'example.com', '8443', 'a', 'b', 'token', 't', 'q', '1', 'access_token', 'f', 's', '2'],
        ),
        ('[label](https://example.com/x)', ['label', 'https', 'example.com', 'x']),
        ('export DB_PASS=Xy7!pw', ['export', 'DB_PASS', 'Xy7!pw']),
        ('conf=Xy7=kP9q', ['conf', 'Xy7=kP9q']),
        ('conf = Xy7=kP9q', ['conf', '=', 'Xy7', 'kP9q']),
        ('conf: Xy7=kP9q', ['conf', 'Xy7', 'kP9q']),
        ('Cookie: session=abc', ['Cookie', 'session', 'abc']),
        ('Server=db;Password=p&ss;w0rd;Database=main', ['Server', 'db', 'Password', 'p&ss;w0rd', 'Database', 'main']),
        ('curl -u alice@example.com:Xy7!pw', ['curl', '-u', 'alice@example.com', 'Xy7!pw']),
        ('NAME=postgres://u:p@example.com/db', ['NAME', 'postgres', 'u', 'p', 'example.com', 'db']),
        (f'ab{PLACEHOLDER}cd', ['ab', 'cd']),
        ('(Xy7!pw).', ['Xy7!pw).']),
        ('see Xy7!pw. next', ['see', 'Xy7!pw', 'next']),
        ('see Xy7!pw.', ['see', 'Xy7!pw.']),
        ('id=Xy7!pw. next', ['id', 'Xy7!pw.', 'next']),
        ('x = Xy7!pw. next', ['x', '=', 'Xy7!pw', 'next']),
        ('NAME:=v x:y', ['NAME', 'v', 'x', 'y']),
        (
            'jdbc:sqlserver://db:1433;user=app;password=Xy7!pw',
            ['jdbc', 'sqlserver', 'db', '1433', 'user', 'app', 'password', 'Xy7!pw'],
        ),
        (
            'jdbc:jtds:sqlserver://db/main;password=Xy7;w&x',
            ['jdbc', 'jtds:', 'sqlserver', 'db', 'main', 'password', 'Xy7;w&x'],
        ),
        ('https://example.com/page#section-2', ['https', 'example.com', 'page', 'section-2']),
        (
            '127.0.0.1:6379,password=Xy7!pw,ssl=True,abortConnect=False',
            ['127.0.0.1:6379', 'password', 'Xy7!pw', 'ssl', 'True', 'abortConnect', 'False'],
        ),
        ('192.168.1.20:6380,password=Xy7!pw', ['192.168.1.20:6380', 'password', 'Xy7!pw']),
        (
            'DRIVER={ODBC Driver 18 for SQL Server};SERVER=db;UID=app;PWD=Xy7!pw',
            ['DRIVER', '{ODBC', 'Driver', '18', 'for', 'SQL', 'Server}', 'SERVER', 'db', 'UID', 'app', 'PWD', 'Xy7!pw'],
        ),
        ('Server};Uid=app;Pwd=Xy7!pw;Encrypt=yes;', ['Server}', 'Uid', 'app', 'Pwd', 'Xy7!pw', 'Encrypt', 'yes;']),
    ],
)
def test_token_components(text: str, expected: list[str]) -> None:
    assert components(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('PASSWORD=Xy=7q#abc', ['PASSWORD', 'Xy=7q#abc']),
        ('config=a=Xy7#mQ2', ['config', 'a=Xy7#mQ2']),
        ('KEY=abc==', ['KEY', 'abc==']),
    ],
)
def test_a_value_holding_an_equals_sign_stays_one_component(text: str, expected: list[str]) -> None:
    assert components(text) == expected


@pytest.mark.parametrize(
    'text',
    [
        'jdbc:sqlserver://db:1433;user=app;password=Xy7;w&x;encrypt=true',
        'jdbc:jtds:sqlserver://db:1433/main;user=app;password=Xy7!pw',
    ],
)
def test_a_connection_password_inside_a_url_is_its_own_component(text: str) -> None:
    view = TextView(text)
    [position] = credential_positions(view)

    assert position.source == CredentialSource.CONNECTION_STRING
    assert (position.start, position.end) in token_components(view)


def test_bot_path_segment_is_one_component() -> None:
    token = generated_bot_token(2)

    assert components(f'https://example.com/bot{token}/getMe') == ['https', 'example.com', f'bot{token}', 'getMe']


# Linear time on hostile inputs

MEGABYTE = 1 << 20


@pytest.mark.parametrize(
    'unit',
    [
        'a',
        'a=',
        'password=',
        'x://',
        'https://a:b@',
        '?token=a&',
        ';pwd=a',
        'curl -u a:b ',
        'curl -u a:b \\\n',
        '\\\n-u a:b ',
        '-u ',
        'Authorization: Bearer a ',
        'Authorization: Splunk a1b2c3d4 ',
        'k="a ',
        '[](',
        '@:',
        'n=s://h;',
        'n=s://a:b/;',
        'n=s://a:b/@;',
        'n=s://a:b@!/@h;',
        's://a:b@!/@h',
        's://a:b@!/@h,',
        's://a:b@!/@h;',
        'n=s://a:b/@,s://c:d/@h;',
        ',a:',
        's://a?,',
        's://a:b@h/?x=1,',
        's://a:b/@h#x;',
        's://h?n=s://a,',
        's://h?x=1,s://h&a=b,',
        's://a:b/@h?x=1;s://h&a=b,',
        'n=s://a/,s://b/;k=v;',
        ';a:/',
        'key="a" value="b" ',
        'key="a" ',
        'key="a"\n',
        'key="',
        'key="key="',
        PLACEHOLDER,
    ],
)
def test_every_recognizer_finishes_on_a_megabyte_of_repetition(unit: str) -> None:
    text = unit * (MEGABYTE // len(unit))
    view = TextView(text)

    assert all(position.end <= len(text) for position in credential_positions(view))
    found_assignments = assignments(view)
    shaped = sum(view.is_value_shaped(*item.value, min_length=1) for item in found_assignments)

    assert all(item.value[1] <= len(text) for item in found_assignments)
    assert all(end <= len(text) for _, end in attribute_names(view))
    assert shaped <= len(found_assignments)
    assert all(end <= len(text) for _, end in token_components(view))


def test_curl_followed_by_many_user_flags_finishes() -> None:
    text = 'curl ' + '-u a:b ' * (MEGABYTE // 7)

    assert len(found(text)) == MEGABYTE // 7


# Properties

FRAGMENTS = [
    'a',
    'Z9',
    ' ',
    '\n',
    '"',
    "'",
    '`',
    '=',
    ':',
    ': ',
    ';',
    ',',
    '&',
    '?',
    '#',
    '@',
    '/',
    '[',
    '](',
    ')',
    'https://',
    'bot1:',
    'password=',
    'token=',
    'curl ',
    '-u ',
    'Authorization: Bearer ',
    'X-Api-Key: ',
    PLACEHOLDER,
    '[redacted token 12]',
]
hostile_texts = st.lists(st.sampled_from(FRAGMENTS), max_size=40).map(''.join)


def covered(intervals: list[Interval] | tuple[Interval, ...]) -> set[int]:
    return {position for start, end in intervals for position in range(start, end)}


@given(hostile_texts)
def test_positions_and_assignments_are_non_empty_and_never_overlap_a_placeholder(text: str) -> None:
    view = TextView(text)
    in_placeholder = covered(view.placeholders)

    for position in credential_positions(view):
        assert 0 <= position.start < position.end <= len(text)
        assert not in_placeholder & set(range(position.start, position.end))
    for item in assignments(view):
        assert item.name[0] < item.name[1] <= item.value[0] < item.value[1] <= len(text)
        assert not in_placeholder & set(range(*item.name))
        assert not in_placeholder & set(range(*item.value))


@given(hostile_texts)
def test_credential_positions_are_sorted_and_distinct(text: str) -> None:
    positions = credential_positions(TextView(text))

    assert all(
        (left.start, left.end, left.source) < (right.start, right.end, right.source) for left, right in pairwise(positions)
    )


@given(hostile_texts)
def test_components_are_sorted_disjoint_and_inside_tokens(text: str) -> None:
    view = TextView(text)
    parts = token_components(view)

    assert all(start < end for start, end in parts)
    assert all(left_end <= right_start for (_, left_end), (right_start, _) in pairwise(parts))
    assert covered(parts) <= covered(view.tokens)


# port parameters of key-value connection strings

CONNECTION_PASSWORD = synth.random_string(random.Random(20261222), synth.ALNUM, 20)
CONNECTION_PLACEHOLDER = '[redacted password 1]'
ARABIC_INDIC_PORT = '٥٤٣٢'
"""The digits 5432 written in Arabic-Indic digits, which are no ASCII digits."""


def port_values(text: str) -> list[str]:
    return [text[start:end] for start, end in port_parameters(text, assignments(TextView(text)))]


@pytest.mark.parametrize(
    ('text', 'port'),
    [
        ('host=db.example.com port=5432 dbname=app connect_timeout=10', '5432'),
        (f'Host=db.example.com;Port=5432;Database=app;Username=app;Password={CONNECTION_PASSWORD}', '5432'),
        ('Server=db.example.com;Port=1433;Database=app', '1433'),
        ('pg_dump --host=db.example.com --port=5432 --dbname=app', '5432'),
        ('HOST=db.example.com PORT=5432', '5432'),
        ('host=db.example.com port="5432"', '5432'),
        ('connect to host=db.example.com port=5432.', '5432'),
        ('host=db.example.com port=05432', '05432'),
        ('host=db.example.com port=65535', '65535'),
        ('port: 5432 host=db.example.com', '5432'),
        (f'port=5432 password={CONNECTION_PASSWORD}', '5432'),
        (f'Port=5432;Password={CONNECTION_PASSWORD}', '5432'),
        ('host=db.example.com port=5432\r\nuser=app', '5432'),
    ],
)
def test_a_port_beside_a_documented_parameter_is_a_port_parameter(text: str, port: str) -> None:
    assert port_values(text) == [port]


@pytest.mark.parametrize(
    'text',
    [
        'host=db.example.com port=65536',
        'host=db.example.com port=70000',
        'host=db.example.com port=543210',
        f'host=db.example.com port={CONNECTION_PASSWORD}',
        'PGHOST=db.example.com PGPORT=5432',
        'host=db.example.com db_port=5432',
        '{"host": "db.example.com", "port": 5432}',
        'Port = 5432; Host = db.example.com',
        'host=db.example.com\nport=5432',
        'host=db.example.com\r\nport=5432',
        f'port=5432 password={CONNECTION_PLACEHOLDER}',
        f'Port=5432;Password={CONNECTION_PLACEHOLDER}',
        'host=db.example.com port=5432,5433 dbname=app',
        'set port=5432 and retry',
        'Data Source=db.example.com;Port=1433',
        f'host=db.example.com port={ARABIC_INDIC_PORT}',
        'jdbc:sqlserver://db.example.com;port=1433;user=app',
    ],
)
def test_a_port_alone_out_of_range_or_not_beside_a_documented_parameter_is_none(text: str) -> None:
    assert port_values(text) == []


def test_many_port_lines_are_read_in_linear_time() -> None:
    text = '\n'.join('host=db.example.com port=5432 dbname=app user=app' for _ in range(20_000))
    found = assignments(TextView(text))
    started = time.perf_counter()
    ports = port_parameters(text, found)
    assert time.perf_counter() - started < 5
    assert len(ports) == 20_000


def test_one_line_of_many_ports_is_read_in_linear_time() -> None:
    text = '[' + '{"host": "db.example.com", "port": 5432}, ' * 2_000 + ']'
    found = assignments(TextView(text))
    started = time.perf_counter()
    ports = port_parameters(text, found)
    assert time.perf_counter() - started < 5
    assert ports == []

"""Tests of a setting written as two fields, a first field that holds its name and a second that holds its value.

The pair is read as the assignment of its second value to its first value, and the first field's own
name (`key`, `name`, `ParameterKey`) names nothing. Every value is made up and built at run time.
"""

import random
import string

import pytest

from secret_redactor import Redactor
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor.stages import Allowlist
from secret_redactor.stages import Entropy
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords
from secret_redactor.stages import default_rules
from secret_redactor.stages._field_pairs import _pair_pattern
from secret_redactor.stages._field_pairs import field_pairs
from secret_redactor.stages._text import TextView
from tests.stages.pattern_lint import lint_violations

_RNG = random.Random(20261230)
ALNUM = string.ascii_letters + string.digits
B64_ALPHABET = ALNUM + '+/'


def draw(alphabet: str, length: int) -> str:
    return ''.join(_RNG.choice(alphabet) for _ in range(length))


PW = 'Qw7!' + 'mZp4' + '#kTx'
RND = 'aZ3+' + 'kP9/' + 'xQ7m' + 'Wr2L' + 't8Yb' + '5Nc4' + 'Hv6J' + 'd1Fg' + '0Se'
HEX40 = '9f3a1c7e' + '5b2d4f60' + 'a1b2c3d4' + 'e5f60718' + '29304a5b'
HEX32 = 'c0ffee12' + '34ab56cd' + '78ef90a1' + 'b2c3d4e5'
UUID = '3f2a9c1e' + '-7b4d-4e8a-' + '9c1f-' + '2a7b6d0e4f13'
B64 = draw(B64_ALPHABET, 56)
R16 = draw(ALNUM, 16)
L40 = draw(ALNUM, 40)
L43 = draw(ALNUM, 43)
LONG_NAME = 'APPLICATION_PRIMARY_DATABASE_CONNECTION_POOL_REPLICA_READONLY_' + 'ADMIN_PASSWORD'
PASSWORD = '[redacted password 1]'
TOKEN = '[redacted token 1]'
SECRET = '[redacted secret 1]'
HIDDEN = PlaceholderFormat('hidden_{kind}_{n}_')
"""A placeholder form made of name characters, so a placeholder can stand where a first value does."""

BUILTIN = NamingWords.builtin()
RULES = Redactor(default_rules())
ALLOWLIST = Allowlist()

REDACTED = [
    (f'aws ec2 create-tags --tags Key=DbPassword,Value={PW}', PW, PASSWORD),
    (f'{{"Key": "DbPassword", "Value": "{PW}"}}', PW, PASSWORD),
    (f'- name: DB_PASSWORD\n  value: {PW}', PW, PASSWORD),
    (f'key=DbPassword value={PW}', PW, PASSWORD),
    (f'{{"key": "password", "value": "{PW}", "type": "string"}}', PW, PASSWORD),
    (f'<add key="DbPassword" value="{PW}" />', PW, PASSWORD),
    (f'--parameters ParameterKey=DbPassword,ParameterValue={PW}', PW, PASSWORD),
    (f'<add name="ClearTextPassword" value="{PW}" />', PW, PASSWORD),
    (f'<add x:key="ClearTextPassword" value="{PW}" />', PW, PASSWORD),
    (f'<input type="hidden" name="csrf_token" value="{HEX32}">', HEX32, TOKEN),
    (f'Key={LONG_NAME},Value={PW}', PW, PASSWORD),
    (f'--tags Key=ApiToken,Value={PW},Key=Env,Value=prod', f'{PW},Key=Env,Value=prod', TOKEN),
    (f'Key=BuildId,Value={RND}', RND, SECRET),
]
"""Lines whose second value is replaced, with the value as it stands and its placeholder; the first value stays readable."""

AS_WRITTEN = [
    f'Use key DbPassword and value {PW} for the job',
    '<add key="Env" value="production-eu1" />',
    '<add x:key="Env" value="production-eu1" />',
    'aws ec2 create-tags --tags Key=Environment,Value=production-eu1',
    'key: Environment, value: web01',
    'ParameterKey=InstanceType,ParameterValue=t3.micro',
    '- name: LOG_LEVEL\n  value: debug-verbose',
    f'Key=BuildId,Value={HEX40}',
    f'{{"Key": "BuildId", "Value": "{UUID}"}}',
    f'BuildId={HEX40}',
    'Key=DbPassword,Value=production',
    'Key=DbPassword,Value=${DB_PASSWORD}',
    '- name: DB_PASSWORD\n  value: /run/secrets/db_password',
    '{"key": "password", "value": ""}',
    '{"key": "api_key", "value": "string"}',
    '- name: DB_PASSWORD\n  valueFrom: arn:aws:ssm:eu-west-1:123456789012:parameter/db',
    f'Key=PublicKey,Value={B64}',
    f'Key=public_key,Value={HEX40}',
    '<add key="Password1" value="" />',
]
"""Lines the rule stages give back as written."""


def redacted(text: str) -> str:
    """Redact a text with the rule stages and assert that a second pass changes nothing.

    Returns:
        The redacted text.
    """
    output = RULES.redact(text)
    assert RULES.redact(output) == output
    return output


def marked(text: str, kind: str, allowlist: Allowlist = ALLOWLIST) -> list[str]:
    return [text[span.start : span.end] for span in allowlist.detect(text) if str(span.kind) == kind]


def pairs(
    text: str, fields: dict[str, frozenset[str]] | None = None, placeholder: PlaceholderFormat | None = None
) -> list[tuple[str, str, str]]:
    """Return each pair of a text as its first field, its first value and the text from the second value on.

    Returns:
        The pairs, in the order they stand.
    """
    view = TextView(text) if placeholder is None else TextView(text, placeholder)
    table = BUILTIN.fields if fields is None else fields
    return [(text[slice(*pair.head)], text[slice(*pair.first)], text[pair.second :]) for pair in field_pairs(view, table)]


# The rule stages


@pytest.mark.parametrize(('text', 'value', 'placeholder'), REDACTED)
def test_the_second_value_is_replaced_and_the_first_value_stays_readable(text: str, value: str, placeholder: str) -> None:
    assert redacted(text) == text.replace(value, placeholder)


@pytest.mark.parametrize('text', AS_WRITTEN)
def test_a_pair_that_holds_no_secret_comes_back_as_written(text: str) -> None:
    assert redacted(text) == text


def test_a_setting_name_after_key_is_marked() -> None:
    assert marked('<add key="Password1" value="" />', 'setting name') == ['Password1']


# The pairs


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('Key=Name,Value=web-01', ('Key', 'Name', 'web-01')),
        ('{"Key": "Environment", "Value": "production"}', ('Key', 'Environment', '"production"}')),
        ('- name: DB_PASSWORD\n  value: x1', ('name', 'DB_PASSWORD', 'x1')),
        ('{"key": "password", "value": "x1"}', ('key', 'password', '"x1"}')),
        ('ParameterKey=DbPassword,ParameterValue=x1', ('ParameterKey', 'DbPassword', 'x1')),
        ('<add key="Env" value="prod" />', ('key', 'Env', '"prod" />')),
        ('<add name="Env" value="prod" />', ('name', 'Env', '"prod" />')),
        ('<input name="csrf_token" value="abc">', ('name', 'csrf_token', '"abc">')),
        ('Key=Env;Value=prod', ('Key', 'Env', 'prod')),
        ('Key=Env , Value=prod', ('Key', 'Env', 'prod')),
        ('key=Env value=prod', ('key', 'Env', 'prod')),
        ('name: Env\nvalue: prod', ('name', 'Env', 'prod')),
        ('name: Env,\r\n  - value: prod', ('name', 'Env', 'prod')),
        ('- name: Env\n  - value: prod', ('name', 'Env', 'prod')),
        ('<add x:key="Env" value="prod" />', ('key', 'Env', '"prod" />')),
        ('<add KEY="Env" value="prod" />', ('KEY', 'Env', '"prod" />')),
        ('<add key="Env" value=prod />', ('key', 'Env', 'prod />')),
        ('Key=Env,VaLuE=prod', ('Key', 'Env', 'prod')),
        (f'Key={LONG_NAME},Value=prod', ('Key', LONG_NAME, 'prod')),
    ],
)
def test_a_pair_is_read_in_every_form_and_joint(text: str, expected: tuple[str, str, str]) -> None:
    assert pairs(text) == [expected]


@pytest.mark.parametrize(
    'text',
    [
        'value: prod, name: Env',
        'Key=Env,Other=x,Value=prod',
        'name: Env\n\nvalue: prod',
        '- name: DB_PASSWORD\n  valueFrom: arn',
        'key: Movies:ServiceApiKey value: prod',
        '<add apikey="Env" value="prod" />',
        '<add data-key="Env" value="prod" />',
        'Key=Env,ParameterValue=prod',
        'Use key Env and value prod',
    ],
)
def test_no_pair_is_read_outside_the_forms(text: str) -> None:
    assert pairs(text) == []


def test_a_placeholder_inside_a_pair_gives_none() -> None:
    assert pairs('<add key="hidden_password_1_" value="prod" />', placeholder=HIDDEN) == []


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('[redacted secret 1]key="token_x" value="true"', ('key', 'token_x', '"true"')),
        (f'Key=DbPassword,Value={PASSWORD}', ('Key', 'DbPassword', PASSWORD)),
    ],
)
def test_a_placeholder_that_borders_the_first_field_or_stands_as_the_value_leaves_the_pair(
    text: str, expected: tuple[str, str, str]
) -> None:
    assert pairs(text) == [expected]


def test_a_view_keeps_the_pairs_of_each_table_apart() -> None:
    text = 'Key=Env,Value=prod variable: LOG_LEVEL\ndefault: debug'
    view = TextView(text)
    other = {'variable': frozenset({'default'})}

    first = field_pairs(view, BUILTIN.fields)
    assert field_pairs(view, BUILTIN.fields) == first
    assert [text[slice(*pair.first)] for pair in first] == ['Env']
    assert [text[slice(*pair.first)] for pair in field_pairs(view, other)] == ['LOG_LEVEL']
    assert field_pairs(view, BUILTIN.fields) == first


def test_the_pattern_of_the_built_in_table_passes_the_shape_lint() -> None:
    pattern = _pair_pattern(frozenset((head, frozenset(second)) for head, second in BUILTIN.fields.items()))

    assert lint_violations(pattern.pattern) == []


# The skip of each stage


def test_the_keyword_rule_reports_nothing_after_the_first_field_of_a_pair() -> None:
    assert Keywords().detect(f'<add key="Main" value="{R16}"/>') == []


def test_the_key_values_stage_reports_nothing_for_a_first_field_whose_name_names_a_secret() -> None:
    assert KeyValues().detect('ParameterKey=InstanceType,ParameterValue=t3.micro') == []


def test_entropy_scores_the_second_value_alone() -> None:
    text = f'Key=BuildId,Value={RND}'

    assert [text[span.start : span.end] for span in Entropy().detect(text)] == [RND]


@pytest.mark.parametrize('head', ['Key', 'ParameterKey'])
def test_a_page_cursor_under_either_first_field_is_left_and_marked(head: str) -> None:
    text = f'{{"{head}": "NextToken", "{head.replace("Key", "Value")}": "{L40}"}}'

    assert redacted(text) == text
    assert marked(text, 'page cursor') == [L40]


# The first field whose own name names a secret, in the readers that still read its assignment


def test_a_verification_record_after_parameter_key_is_replaced_where_the_key_form_leaves_it() -> None:
    under_key = f'Key=example-site-verification,Value={L43}'
    under_parameter_key = f'ParameterKey=example-site-verification,ParameterValue={L43}'

    assert redacted(under_key) == under_key
    assert marked(under_key, 'verification record') == [L43]
    assert redacted(under_parameter_key) == under_parameter_key.replace(L43, SECRET)


def test_a_host_glued_after_parameter_key_gets_no_mark_where_the_key_form_gets_one() -> None:
    under_key = 'Key=DbHost,Value=db1.example.com,1433'
    under_parameter_key = 'ParameterKey=DbHost,ParameterValue=db1.example.com,1433'

    assert marked(under_key, 'host') == ['db1.example.com,1433']
    assert marked(under_parameter_key, 'host') == []


# A pair whose first value is a public-key name

PUBLIC_KEY_MARKED = [
    f'{{"Name": "PublicKey", "Value": "{B64}"}}',
    f'- name: JWT_PUBLIC_KEY\n  value: {B64}',
    f'key=PublicKey value={B64}',
    f'key: PublicKey, value: {B64}',
    f'<add name="PublicKey" value="{B64}" />',
    f'{{"ParameterKey": "PublicKey", "ParameterValue": "{B64}"}}',
    f'- ParameterKey: PublicKey\n  ParameterValue: {B64}',
]
PUBLIC_KEY_GLUED = [f'Key=PublicKey,Value={B64}', f'ParameterKey=PublicKey,ParameterValue={B64}']


@pytest.mark.parametrize('text', PUBLIC_KEY_MARKED)
def test_a_base64_run_under_a_public_key_first_value_is_left_and_marked(text: str) -> None:
    assert redacted(text) == text
    assert marked(text, 'public key') == [B64]


@pytest.mark.parametrize('text', PUBLIC_KEY_GLUED)
def test_a_base64_run_glued_to_its_public_key_first_value_is_left_unmarked(text: str) -> None:
    assert redacted(text) == text
    assert marked(text, 'public key') == []


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'Key=PublicKey,Value={L40[:20]}.{L43[:36]}', f'{L40[:20]}.{L43[:36]}'),
        (f'- name: JWT_PRIVATE_KEY\n  value: {B64}', B64),
    ],
)
def test_a_dotted_value_or_a_private_key_name_keeps_the_value_replaced(text: str, value: str) -> None:
    output = redacted(text)

    assert value not in output
    assert marked(text, 'public key') == []

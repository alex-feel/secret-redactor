"""A stand-in that holds spaces, as `<your api key>` and `{{ secrets.token }}` do, is never reported.

Each position a rule reads a value from holds such a stand-in, in the angle-bracket form and in the
double-brace form, with and without the `$` in front that a GitHub Actions expression such as
`${{ secrets.GITHUB_TOKEN }}` carries, and in the form of a shell command substitution such as
`$(gcloud auth print-access-token)`, and the default rules report no character of it. The same position with a
generated value still reports the value whole, so reading the stand-in whole costs no secret. The
forms the change leaves alone keep their findings: a bracket that does not close on the line, a
value whose angle brackets hold other punctuation, a bracket form without spaces, the other inert
forms with spaces in them, and a braced name in a connection-string parameter whose name it neither
holds nor sits in, while one that holds the parameter's name stays as written. A
Python environment lookup with a quoted key, as in `os.environ['DB_PASSWORD']`, spans tokens the
same way and is never reported either, whatever follows its closing bracket. A lookup with an
unquoted key is one token and is read as any inert value of one token: alone it stays as written,
and with punctuation glued after its closing bracket it is a value that keeps that punctuation, so
a credential position reports it, unless that punctuation is a sentence tail after a separator or
under a setting name, which the inert test sets aside when the value is not assigned with `=` or `:=`.
"""

import random

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import default_rules

SEED = 20261210

POSITIONS = {
    'an assignment': 'API_KEY={v}',
    'an exported assignment': 'export DB_PASSWORD={v}',
    'an assignment with a colon': 'api_token: {v}',
    'a value after a naming word and a colon': 'the password: {v}',
    'a value after a naming word': 'the password {v}',
    'a value after a naming word and a connector': 'the new password is {v}',
    'a pair word and its user': 'login: admin / {v}',
    'a bearer header': 'Authorization: Bearer {v}',
    'a header inside curl -H': 'curl -H "X-Api-Key: {v}" https://api.example.com/v1',
    'a connection string with semicolons': 'Server=db.example.com;Database=app;User Id=app;Password={v};',
    'a connection string with spaces': 'host=db.example.com port=5432 dbname=app user=app password={v}',
    'a connection string with commas': 'redis.example.com:6380,password={v},ssl=True',
    'a URL userinfo password': 'https://admin:{v}@db.example.com/app',
    'a URL query value': 'https://api.example.com/v1?token={v}&page=2',
    'a URL fragment value': 'https://app.example.com/callback#access_token={v}&state=xyz',
    'a curl -u password': 'curl -u admin:{v} https://api.example.com/v1',
}

STAND_INS = (
    '<insert your api key>',
    '<database password here>',
    '<your access token>',
    '<your password>',
    '${{ secrets.DEPLOY_TOKEN }}',
    '{{ secrets.deploy_token }}',
    '{{ db_password }}',
    '{{ vault api key }}',
    '{{password}}',
    '${{secrets.DB_PASSWORD}}',
    '<password>',
    '<new secret value here please>',
    '$(gcloud auth print-access-token)',
    '$(cat /run/secrets/db_password)',
)


def reported(text: str) -> list[str]:
    return [text[finding.start : finding.end] for finding in Redactor(default_rules()).find(text)]


def generated_value() -> str:
    rng = random.Random(SEED)
    return synth.random_string(rng, synth.ALNUM, 18) + 'Q7'


@pytest.mark.parametrize('template', POSITIONS.values(), ids=POSITIONS.keys())
@pytest.mark.parametrize('stand_in', STAND_INS)
def test_a_stand_in_with_spaces_is_reported_in_no_position(template: str, stand_in: str) -> None:
    assert reported(template.format(v=stand_in)) == []


@pytest.mark.parametrize('template', POSITIONS.values(), ids=POSITIONS.keys())
def test_a_generated_value_in_the_same_position_is_reported_whole(template: str) -> None:
    value = generated_value()
    assert value in reported(template.format(v=value))


@pytest.mark.parametrize(
    'text',
    [
        'curl -H "Authorization: Bearer ${{ secrets.GITHUB_TOKEN }}" https://api.example.com',
        'curl -H "Authorization: Bearer ${{secrets.GITHUB_TOKEN}}" https://api.example.com',
        'docker login --username app --password=${{ secrets.DOCKER_PASSWORD }} registry.example.com',
        'Server=db.example.com;Database=app;User Id=app;Password=${{ secrets.DB }};',
        'password: ${{ secrets.DB_PASSWORD }}',
        'curl -u admin:${{ secrets.API_PASSWORD }} https://api.example.com/v1',
    ],
)
def test_a_github_actions_expression_is_inert_in_every_position(text: str) -> None:
    assert reported(text) == []
    assert Redactor(default_rules()).redact(text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('Authorization: Bearer a${{ secrets.token }}', ['a${{']),
        ('Authorization: Bearer $${{ secrets.token }}', ['$${{']),
        ('Authorization: Bearer ${{ secrets.token', ['${{']),
    ],
)
def test_a_github_actions_expression_glued_to_a_value_or_left_open_is_no_stand_in(text: str, expected: list[str]) -> None:
    assert reported(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('API_KEY=<old key> NEW_KEY={v}', ['{v}']),
        ('Authorization: Bearer ${{{{ secrets.token }}}} and API_KEY={v}', ['{v}']),
        ('Authorization: Bearer {{{{ secrets.token }}}} and API_KEY={v}', ['{v}']),
        ('password: <your password> token: {v}', ['{v}']),
        ('API_KEY=<your api key>\nDB_PASSWORD={v}', ['{v}']),
    ],
)
def test_a_value_after_a_stand_in_on_the_same_line_is_still_reported(text: str, expected: list[str]) -> None:
    value = generated_value()
    assert reported(text.format(v=value)) == [item.format(v=value) for item in expected]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('Authorization: Bearer <your access token', ['<your']),
        ('Authorization: Bearer {{ secrets.token', ['{{']),
        ('Authorization: Bearer <your access\ntoken>', ['<your']),
        ('Authorization: Bearer {{ secrets\ntoken }}', ['{{']),
        ('Authorization: Bearer <your access! token>', ['<your']),
        ('Authorization: Bearer <aB3$ kL9>', ['<aB3$']),
        ('DB_PASSWORD=P<x!y>9', ['P<x!y>9']),
        ('DB_PASSWORD=<aB3$kL9>', ['<aB3$kL9>']),
        ('DB_PASSWORD=<key>abc123', ['<key>abc123']),
        ('Authorization: Bearer ${MY TOKEN}', ['${MY']),
        ('Authorization: Bearer %(api token)s', ['%(api']),
        ('Authorization: Bearer os.environ[API TOKEN]', ['os.environ[API']),
    ],
)
def test_what_is_no_stand_in_with_spaces_keeps_its_finding(text: str, expected: list[str]) -> None:
    assert reported(text) == expected


@pytest.mark.parametrize(
    'text',
    [
        'API_KEY=<your_api_key>',
        'DB_PASSWORD=${DB_PASSWORD}',
        'DB_PASSWORD=$DB_PASSWORD',
        'DB_PASSWORD=%(password)s',
        'DB_PASSWORD={.data.password}',
        'DB_PASSWORD=os.environ[DB_PASSWORD]',
    ],
)
def test_a_stand_in_without_spaces_and_the_other_inert_forms_stay_inert(text: str) -> None:
    assert reported(text) == []


@pytest.mark.parametrize(
    'text',
    [
        "DB_PASSWORD = os.environ['DB_PASSWORD']",
        'DB_PASSWORD = os.environ["DB_PASSWORD"]',
        "DB_PASSWORD=os.environ['DB_PASSWORD']",
        "SECRET_KEY = os.environ['SECRET_KEY']",
        "password = os.environ['DB_PASSWORD']",
        "    'PASSWORD': os.environ['DB_PASSWORD'],",
        "Authorization: Bearer os.environ['API_TOKEN']",
        "the password is os.environ['DB_PASSWORD'] in production",
    ],
)
def test_a_python_environment_lookup_with_a_quoted_key_is_inert(text: str) -> None:
    redactor = Redactor(default_rules())

    assert reported(text) == []
    assert redactor.redact(text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('password = os.environ[DB_PASSWORD_VAR]', []),
        ('connect(\n    password=os.environ[name]\n)', []),
        ("    'PASSWORD': os.environ['DB_PASSWORD'],", []),
        ("connect(password=os.environ['DB_PASSWORD'])", []),
        ("    'PASSWORD': os.getenv[DB_PASSWORD_VAR],", ['os.getenv[DB_PASSWORD_VAR],']),
        ('connect(password=os.getenv[name])', ['os.getenv[name]']),
        ('connect(password=os.environ[name])', []),
        ('the password os.environ[NAME],', []),
        ('the password os.getenv[NAME]).', ['os.getenv[NAME])']),
        ('X-Api-Key: os.getenv[NAME]. next', ['os.getenv[NAME].']),
        ('Server=db.example.com;Password=os.getenv[NAME]. next', ['os.getenv[NAME].']),
    ],
)
def test_a_python_environment_lookup_with_an_unquoted_key_keeps_the_punctuation_glued_after_it(
    text: str, expected: list[str]
) -> None:
    assert reported(text) == expected


def test_a_value_after_a_python_environment_lookup_on_the_same_line_is_still_reported() -> None:
    value = generated_value()
    text = f"DB_PASSWORD = os.environ['DB_PASSWORD']; API_KEY={value}"
    redactor = Redactor(default_rules())
    first = redactor.redact(text)

    assert reported(text) == [value]
    assert first == "DB_PASSWORD = os.environ['DB_PASSWORD']; API_KEY=[redacted api key 1]"
    assert redactor.redact(first) == first


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('Server=db.example.com;Database=app;User Id=app;Password={password};', []),
        ('Server=db.example.com;Database=app;User Id=app;Password={db_password};', []),
        ('Server=db.example.com;Database=app;User Id=app;Pwd={Summer};', ['{Summer}']),
    ],
)
def test_a_braced_name_that_holds_the_parameter_name_is_left_in_a_connection_string(text: str, expected: list[str]) -> None:
    assert reported(text) == expected


def test_a_second_pass_over_a_text_with_stand_ins_changes_nothing() -> None:
    value = generated_value()
    text = '\n'.join(template.format(v=stand_in) for template in POSITIONS.values() for stand_in in STAND_INS[:6])
    text += f'\nAPI_KEY=<old key> NEW_KEY={value}'
    redactor = Redactor(default_rules())
    first = redactor.redact(text)
    assert first.endswith('NEW_KEY=[redacted secret 1]')
    assert first.count('[redacted') == 1
    assert redactor.redact(first) == first

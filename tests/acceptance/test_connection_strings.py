"""Acceptance tests of connection strings and named assignments under the default rules."""

import random
import re

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import default_rules
from tests.helpers import check_redaction

SEED = 20261208
"""The fixed seed of every generated value in these tests."""

FORMS = {
    'npgsql': ('Host=db.example.com;Port=5432;Database=orders;Username=app;Password={password}', 'password'),
    'npgsql closed': ('Host=db.example.com;Port=5432;Database=orders;Username=app;Password={password};', 'password'),
    'ado': ('Server=db.example.com;Database=orders;User Id=app;Password={password};', 'password'),
    'two parameters': ('Server=db.example.com;Password={password}', 'password'),
    'two parameters password first': ('Password={password};Server=db.example.com', 'password'),
    'two parameters pwd first': ('Pwd={password};Data Source=db.example.com', 'password'),
    'ado password first': (
        'Password={password};Persist Security Info=False;User ID=sa;Data Source=db.example.com',
        'password',
    ),
    'odbc': ('Server=db.example.com;Database=orders;Uid=app;Pwd={password};', 'password'),
    'odbc with driver': (
        'Driver={{ODBC Driver 18 for SQL Server}};Server=db.example.com;Database=orders;Uid=app;Pwd={password};',
        'password',
    ),
    'mysql': ('Server=db.example.com;Port=3306;Database=orders;Uid=app;Pwd={password};SslMode=Required', 'password'),
    'spaced names': (
        'Data Source=db.example.com,1433;Initial Catalog=orders;User ID=app;Password={password};TrustServerCertificate=True',
        'password',
    ),
    'lowercase spaced names': (
        'data source=db.example.com,1433;initial catalog=orders;user id=app;password={password};'
        'multipleactiveresultsets=True;application name=EntityFramework',
        'password',
    ),
    'lowercase names first token': (
        'server=db.example.com;port=3306;user id=app;password={password};sslmode=Required',
        'password',
    ),
    'url value with parameters after its host': ('Url=redis://cache.example.net:6380;Password={password}', 'password'),
    'redis': ('cache.example.net:6380,password={password},ssl=True,abortConnect=False', 'password'),
    'libpq': ('host=db.example.com port=5432 dbname=orders user=app password={password}', 'password'),
    'jdbc query': ('jdbc:postgresql://db.example.com:5432/orders?user=app&password={password}', 'password'),
    'jdbc parameters': ('jdbc:sqlserver://db.example.com:1433;databaseName=orders;user=app;password={password};', 'password'),
}
"""Connection strings in the forms vendors document, with the kind their password parameter names."""

KEY_FORMS = {
    'storage account': (
        'DefaultEndpointsProtocol=https;AccountName=acct;AccountKey={key};EndpointSuffix=core.example.net',
        'secret',
    ),
    'storage account with endpoint': (
        'DefaultEndpointsProtocol=https;AccountName=acct;AccountKey={key};BlobEndpoint=https://acct.blob.example.net/;',
        'secret',
    ),
    'service bus': (
        'Endpoint=sb://ns.example.net/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey={key}',
        'api key',
    ),
    'service bus closed': (
        'Endpoint=sb://ns.example.net/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey={key};EntityPath=orders',
        'api key',
    ),
}
"""Connection strings whose secret is a key, with the kind their key parameter names."""

NEXT_PARAMETER = re.compile(r';[A-Za-z_][A-Za-z0-9_. -]*=')
"""A `;` that, by the documented value end, starts the next parameter of a connection string."""

CONTEXTS = {
    'alone': '{form}',
    'backticks in a sentence': 'Connect with `{form}` and restart the service.',
    'json value': '{{"ConnectionStrings": {{"Default": "{form}"}}}}',
    'own line': 'the staging database:\n{form}\nrotate it after the release',
}


def generated_passwords() -> list[str]:
    """Make the passwords of the connection-string tests: generated values of several lengths and inner marks.

    Returns:
        Values of 12, 20, 32 and 44 random letters and digits, and values holding `;`, `&` or `=`.
    """
    rng = random.Random(SEED)
    passwords = [synth.random_string(rng, synth.ALNUM, length) for length in (12, 20, 32, 44)]
    head, tail = synth.random_string(rng, synth.ALNUM, 8), synth.random_string(rng, synth.ALNUM, 7)
    passwords.extend(f'{head}{mark}{digit}{tail}' for mark, digit in zip(';&=', '307', strict=True))
    return passwords


def generated_keys() -> list[str]:
    """Make base64 keys that hold `+`, `/` and the `=` padding, of 44 and 88 characters.

    Returns:
        The keys.
    """
    rng = random.Random(SEED + 1)
    keys = []
    for length, padding in ((41, '='), (84, '==')):
        body = synth.random_string(rng, synth.ALNUM, length)
        keys.append(f'{body[:20]}+{body[20:30]}/{body[30:]}{padding}')
    return keys


def redacted(context: str, form: str) -> str:
    return CONTEXTS[context].format(form=form)


@pytest.mark.parametrize('context', sorted(CONTEXTS))
@pytest.mark.parametrize('name', sorted(FORMS))
def test_a_connection_string_keeps_everything_but_its_password(name: str, context: str) -> None:
    template, kind = FORMS[name]
    redactor = Redactor(default_rules())
    for password in generated_passwords():
        text = redacted(context, template.format(password=password))

        redaction = redactor.redact_with_findings(text)

        check_redaction(text, redaction)
        assert redaction.text == redacted(context, template.format(password=f'[redacted {kind} 1]')), text
        assert redactor.redact(redaction.text) == redaction.text


@pytest.mark.parametrize('context', sorted(CONTEXTS))
@pytest.mark.parametrize('name', sorted(KEY_FORMS))
def test_a_connection_string_keeps_everything_but_its_key(name: str, context: str) -> None:
    template, kind = KEY_FORMS[name]
    redactor = Redactor(default_rules())
    for key in generated_keys():
        text = redacted(context, template.format(key=key))

        redaction = redactor.redact_with_findings(text)

        check_redaction(text, redaction)
        assert redaction.text == redacted(context, template.format(key=f'[redacted {kind} 1]')), text
        assert redactor.redact(redaction.text) == redaction.text


@pytest.mark.parametrize(
    'template',
    [
        'Server=db.example.com;Database=orders;Uid=app;Pwd={password};ApplicationIntent={value};',
        'Host=db.example.com;Port=5432;Options={value};Username=app;Password={password}',
        'Data Source=db.example.com,1433;Initial Catalog=orders;Workstation ID={value};Password={password}',
        'cache.example.net:6380,password={password},name={value},ssl=True',
    ],
)
def test_a_long_random_value_in_a_parameter_no_rule_names_is_found_alone(template: str) -> None:
    rng = random.Random(SEED + 2)
    redactor = Redactor(default_rules())
    for length in (32, 44):
        value = synth.random_string(rng, synth.ALNUM, length)
        password = synth.random_string(rng, synth.ALNUM, 20)
        text = template.format(password=password, value=value)

        assert redactor.redact(text) == template.format(password='[redacted password 1]', value='[redacted secret 1]')


@pytest.mark.parametrize(
    'template',
    [
        'DB_PASSWORD={value}',
        'export DB_PASSWORD={value}',
        'export STAGING_API_TOKEN={value}',
        'adminPassword={value}',
        'client_secret:={value}',
        'smtp.auth.password={value}',
        'AWS_SECRET_ACCESS_KEY={value}',
    ],
)
def test_a_named_assignment_keeps_its_setting_name(template: str) -> None:
    rng = random.Random(SEED + 3)
    redactor = Redactor(default_rules())
    for length in range(16, 32):
        value = synth.random_string(rng, synth.ALNUM, length)
        text = template.format(value=value)

        findings = redactor.find(text)

        assert [text[finding.start : finding.end] for finding in findings] == [value], text


def test_a_value_holding_link_syntax_masks_neither_a_setting_name_nor_a_host() -> None:
    rng = random.Random(SEED + 5)
    redactor = Redactor(default_rules())
    value = f'{synth.random_string(rng, synth.ALNUM, 4)}]({synth.random_string(rng, synth.ALNUM, 14)}'

    assert redactor.redact(f'DB_PASSWORD={value}') == 'DB_PASSWORD=[redacted password 1]'
    assert redactor.redact(f'Server=db.example.com;Database=orders;Uid=app;Pwd={value};') == (
        'Server=db.example.com;Database=orders;Uid=app;Pwd=[redacted password 1];'
    )


def test_generated_named_assignments_mask_the_value_and_never_the_name() -> None:
    rng = random.Random(SEED + 4)
    redactor = Redactor(default_rules())
    names = ('DB_PASSWORD', 'dbPasswd', 'app.secret', 'REDIS_PASS', 'api-token', 'SERVICE_API_KEY', 'smtpCredentials')
    parameters = 0
    for _ in range(500):
        name = rng.choice(names)
        value = synth.make_password(rng, rng.randint(16, 31))
        text = f'{name}={value}'

        covered = {offset for finding in redactor.find(text) for offset in range(finding.start, finding.end)}

        assert not covered & set(range(len(name) + 1)), text
        if NEXT_PARAMETER.search(value):
            parameters += 1
            continue
        assert set(range(len(name) + 1, len(text))) <= covered, text
    assert parameters <= 10, parameters

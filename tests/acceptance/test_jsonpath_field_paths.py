"""A JSONPath field path in braces, as `{.data.password}`, refers to a field and is an inert value.

`kubectl -o jsonpath=...` and other tools that take a JSONPath template name the field whose value
they print, so such a path stands for a value kept elsewhere, as `${NAME}` and `{{ .Values.name }}`
do, and the default rules leave it as written in every credential position. A field path opens
with `{.` and holds only letters, digits, `_`, `.`, `-`, a backslash, `[`, `]` and `*` before its
closing brace. A braced value that holds any other character, as `{.Pa55w0rd!x9}`, stays a value and
is replaced in a credential position; a single name in braces without the dot, as `{password}`, is
a template field read by the inert test of its own. The cost: a real password written in braces
that opens with a dot and holds only those characters, as `PWD={.Pa55w0rdx9}`, is not reported.
"""

import random

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import default_rules

SEED = 20261213


def generated_value(length: int = 18) -> str:
    rng = random.Random(SEED)
    return synth.random_string(rng, synth.ALNUM, length) + 'Q7'


def reported(text: str) -> list[str]:
    return [text[finding.start : finding.end] for finding in Redactor(default_rules()).find(text)]


def redacted(text: str) -> str:
    return Redactor(default_rules()).redact(text)


AS_WRITTEN = (
    "kubectl get secret db-user-pass -o jsonpath='{.data.password}' | base64 --decode",
    'kubectl get secret db-user-pass -o jsonpath="{.data.password}" | base64 --decode',
    'kubectl get secret db-user-pass -o jsonpath={.data.password} | base64 --decode',
    "kubectl get secret my-db -o jsonpath='{.data.postgresql-password}' | base64 -d",
    "kubectl get secret api-token -o jsonpath='{.data.token}' | base64 --decode",
    "kubectl get secrets -o jsonpath='{.items[0].metadata.name}'",
    "kubectl get secrets -o jsonpath='{.items[*].data.password}'",
    "kubectl get secret regcred -o jsonpath='{.data.\\.dockerconfigjson}' | base64 --decode",
    'password: {.data.password}',
    'api_token: {.data.api_token}',
    'Server=db.example.com;Database=app;User Id=app;Password={.data.password};',
)
"""Lines that read a secret's field with a JSONPath template, as the Kubernetes documentation writes them."""


@pytest.mark.parametrize('text', AS_WRITTEN)
def test_a_field_path_in_a_credential_position_stays_as_written(text: str) -> None:
    assert reported(text) == []
    assert redacted(text) == text


@pytest.mark.parametrize(
    'template',
    [
        "kubectl get secret db -o jsonpath='{{.data.password}}' --token={v}",
        'password: {{.data.password}} token: {v}',
        'DB_PASSWORD={{.data.password}}\nAPI_KEY={v}',
    ],
)
def test_a_secret_beside_a_field_path_is_still_reported(template: str) -> None:
    value = generated_value()

    assert reported(template.format(v=value)) == [value]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('PWD={.Pa55w0rd!x9}', '{.Pa55w0rd!x9}'),
        ('password: {.Pa55w0rd#x9}', '{.Pa55w0rd#x9}'),
        ('Pwd={.Pa55w0rd@x9};', '{.Pa55w0rd@x9}'),
    ],
)
def test_a_braced_value_with_another_character_is_replaced(text: str, expected: str) -> None:
    assert reported(text) == [expected]


@pytest.mark.parametrize('text', ['password: {password}', 'password: {VALUE}', 'Password={db_password};'])
def test_a_braced_name_without_the_dot_stays_as_written(text: str) -> None:
    assert reported(text) == []
    assert redacted(text) == text


@pytest.mark.parametrize(
    'text',
    [
        'PWD={.Pa55w0rdx9}',
        'password: {.Pa55w0rdx9}',
        'Server=db.example.com;User Id=app;Pwd={.Pa55w0rdx9};',
    ],
)
def test_a_password_in_braces_that_opens_with_a_dot_and_holds_only_path_characters_is_not_reported(
    text: str,
) -> None:
    assert reported(text) == []


def test_a_second_pass_under_the_rules_changes_nothing() -> None:
    value = generated_value()
    redactor = Redactor(default_rules())
    texts = [
        *AS_WRITTEN,
        f"kubectl get secret db -o jsonpath='{{.data.password}}' --token={value}",
        f'password: {{.data.password}} token: {value}',
        'PWD={.Pa55w0rd!x9} and password: {.data.password}',
    ]

    for text in texts:
        first = redactor.redact(text)
        assert redactor.redact(first) == first, (text, first)

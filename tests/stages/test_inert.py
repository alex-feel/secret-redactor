"""Tests of the inert-value test that the built-in deterministic stages share."""

import tomllib
from importlib.resources import files

import pytest

from secret_redactor.stages._inert import is_inert


def test_inert_values_ship_as_package_data() -> None:
    data = tomllib.loads((files('secret_redactor') / 'data' / 'inert_values.toml').read_text(encoding='utf-8'))

    patterns = [*data['patterns'], *data['spaced_patterns'], *data['substitution_patterns']]

    assert set(data) == {'words', 'patterns', 'spaced_patterns', 'substitution_patterns'}
    assert all(isinstance(word, str) for word in data['words'])
    assert all(isinstance(pattern, str) for pattern in patterns)


@pytest.mark.parametrize(
    'value',
    [
        '',
        '***',
        '*',
        'x',
        'xxxx',
        'XXXX',
        '...',
        '<password>',
        '<your api key>',
        '<db-pass.1>',
        '${DB_PASSWORD}',
        '${DB_PASSWORD:-default}',
        '$VAR',
        '$db_password_2',
        '{{password}}',
        '{{ secrets.DB_PASSWORD }}',
        '${{ secrets.DB_PASSWORD }}',
        '${{secrets.DB_PASSWORD}}',
        '%s',
        '%(password)s',
        '{.data.password}',
        '{.data.postgresql-password}',
        '{.items[0].metadata.name}',
        '{.items[*].data.API_TOKEN}',
        '{.data.\\.dockerconfigjson}',
        '{.Pa55w0rdx9}',
        "os.environ['DB_PASSWORD']",
        'os.environ[KEY]',
        'changeme',
        'ChangeMe',
        'example',
        'null',
        'NULL',
        'none',
        'None',
        'true',
        'True',
        'false',
        'FALSE',
    ],
)
def test_inert_values_are_recognized(value: str) -> None:
    assert is_inert(value)


@pytest.mark.parametrize(
    'value',
    [
        'xx1',
        '**a',
        '....',
        '<Xy7#mQ2!>',
        '<a<b>',
        '${a}b',
        '$1abc',
        '{{a}}b',
        '$${{a}}',
        '${{a}}b',
        '%d',
        '%(a)d',
        '{password}',
        '{.a!}',
        '{.a b}',
        '{.a}b',
        '{.a}{.b}',
        '{.data.password',
        '{data.password}',
        '{.Pa55w0rd!x9}',
        'os.environ',
        'changeme1',
        'examples',
        'nullable',
        'truest',
        'Xy7#mQ2!vL9p',
    ],
)
def test_other_values_are_not_inert(value: str) -> None:
    assert not is_inert(value)


def test_inert_test_reads_only_the_given_range() -> None:
    text = 'k=changeme;more'

    assert is_inert(text, 2, 10)
    assert not is_inert(text, 2, 11)
    assert not is_inert(text)

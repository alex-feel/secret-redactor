"""Tests of the inert-value test that the built-in deterministic stages share: the values it ships with, the plain
inert values, and how it reads a range and a long text.
"""

import time
import tomllib
from importlib.resources import files

import pytest

from secret_redactor.stages._inert import DEFAULT_INERT_VALUES
from secret_redactor.stages._inert import is_filler

is_inert = DEFAULT_INERT_VALUES.is_inert


def test_inert_values_ship_as_package_data() -> None:
    data = tomllib.loads((files('secret_redactor') / 'data' / 'inert_values.toml').read_text(encoding='utf-8'))

    patterns = [*data['patterns'], *data['filler_patterns'], *data['spaced_patterns'], *data['substitution_patterns']]

    assert set(data) == {'words', 'patterns', 'filler_patterns', 'spaced_patterns', 'substitution_patterns'}
    assert all(isinstance(word, str) for word in data['words'])
    assert all(isinstance(pattern, str) for pattern in patterns)


RECOGNIZED = (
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
    '{password}',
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
)
"""Inert values of every form but filler."""


@pytest.mark.parametrize('value', RECOGNIZED)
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


@pytest.mark.parametrize('value', [*RECOGNIZED, 'x' * 15, '*' * 16])
def test_the_other_inert_values_are_no_filler(value: str) -> None:
    assert is_inert(value)
    assert not is_filler(value)


@pytest.mark.parametrize(
    'text',
    [
        '[redacted:' + 'token-' * 170_000,
        '**redacted:' + 'api_' * 250_000,
        '%env(' + 'a:' * 500_000,
        '<%= ENV[' + "'a'" * 330_000,
    ],
    ids=['mark', 'stars', 'symfony', 'erb'],
)
def test_a_long_token_that_opens_a_new_form_and_never_closes_it_is_judged_in_linear_time(text: str) -> None:
    started = time.perf_counter()
    assert not is_inert(text)
    assert time.perf_counter() - started < 5

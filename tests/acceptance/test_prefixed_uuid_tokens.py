"""Acceptance tests of provider tokens that are a fixed prefix joined to a uuid, through the public API.

A token of a published secret format of the kind is replaced by the rule stages with its shape's kind wherever it stands:
in prose, in quotes, in code, under a name, after a naming word and in an `Authorization` header with or without a
scheme word. A value its provider calls public or ships to clients has no shape: it stays as written in prose and code
and is replaced under a secret name. Every prefix is written in two pieces and every uuid is drawn at run time.
"""

import random
import uuid

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules

U = str(uuid.UUID(int=random.Random(20261228).getrandbits(128), version=4))
"""A made-up lowercase uuid of version 4."""

SECRET_PREFIXES = [
    ('api' + '-', 'token'),
    ('sk' + '-lf-', 'api key'),
    ('xaat' + '-', 'token'),
    ('xapt' + '-', 'token'),
    ('access' + '-sandbox-', 'token'),
    ('access' + '-development-', 'token'),
    ('access' + '-production-', 'token'),
    ('processor' + '-sandbox-', 'token'),
    ('processor' + '-production-', 'token'),
    ('sk' + '_test_', 'api key'),
    ('sk' + '_', 'api key'),
    ('rh' + '-api-', 'api key'),
]
"""The prefix of each new shape with the kind its replacement names."""
PUBLIC_PREFIXES = [
    'mob' + '-',
    'pk' + '-lf-',
    'pub' + '-c-',
    'sub' + '-c-',
    'public' + '-sandbox-',
    'link' + '-sandbox-',
    'pk' + '_',
    'pk' + '_test_',
]
"""Prefixes of values their provider calls public or ships to clients."""


def redact(text: str) -> str:
    """Return the text redacted by the rule stages, after asserting that a second call gives it back unchanged."""
    redactor = Redactor(default_rules())
    redacted = redactor.redact(text)
    assert redactor.redact(redacted) == redacted
    return redacted


@pytest.mark.parametrize(('prefix', 'kind'), SECRET_PREFIXES, ids=[prefix for prefix, _ in SECRET_PREFIXES])
@pytest.mark.parametrize(
    'template',
    [
        'use {k} in the client',
        'the client reads "{k}" at start',
        "client = Client('{k}')",
        'API_TOKEN={k}',
        'the token is {k}',
        'Authorization: Bearer {k}',
        'Authorization: {k}',
    ],
    ids=['prose', 'quoted', 'code', 'name', 'naming word', 'header', 'header without scheme'],
)
def test_a_published_secret_token_is_replaced_with_its_kind(prefix: str, kind: str, template: str) -> None:
    assert redact(template.format(k=prefix + U)) == template.format(k=f'[redacted {kind} 1]')


@pytest.mark.parametrize('prefix', PUBLIC_PREFIXES)
@pytest.mark.parametrize('template', ['use {k} in the client', "client = Client('{k}')"], ids=['prose', 'code'])
def test_a_public_value_stays_as_written_in_prose_and_code(prefix: str, template: str) -> None:
    text = template.format(k=prefix + U)
    assert redact(text) == text


@pytest.mark.parametrize('prefix', PUBLIC_PREFIXES)
def test_a_public_value_is_replaced_under_a_secret_name(prefix: str) -> None:
    assert redact(f'API_TOKEN={prefix}{U}') == 'API_TOKEN=[redacted token 1]'

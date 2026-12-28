"""Acceptance tests of a HubSpot private app access token through the public API.

A token, `pat-na1-` or `pat-eu1-` and a lowercase uuid, is replaced as a token by the rule stages wherever it stands:
in prose, in quotes, in code, under a name and in a header. Every uuid is drawn at run time.
"""

import random
import uuid

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules

U = str(uuid.UUID(int=random.Random(5521).getrandbits(128)))
"""A made-up lowercase uuid."""


def redact(text: str) -> str:
    """Return the text redacted by the rule stages, after asserting that a second call gives it back unchanged."""
    redactor = Redactor(default_rules())
    redacted = redactor.redact(text)
    assert redactor.redact(redacted) == redacted
    return redacted


@pytest.mark.parametrize('region', ['na1', 'eu1'])
@pytest.mark.parametrize(
    ('template', 'expected'),
    [
        ('use {k} in the client', 'use [redacted token 1] in the client'),
        ('the client reads "{k}" at start', 'the client reads "[redacted token 1]" at start'),
        ("client = Client('{k}')", "client = Client('[redacted token 1]')"),
        ('HUBSPOT_ACCESS_TOKEN={k}', 'HUBSPOT_ACCESS_TOKEN=[redacted token 1]'),
        ('Authorization: Bearer {k}', 'Authorization: Bearer [redacted token 1]'),
    ],
    ids=['prose', 'quoted', 'code', 'name', 'header'],
)
def test_a_hubspot_private_app_token_is_replaced_as_a_token(region: str, template: str, expected: str) -> None:
    assert redact(template.format(k=f'pat-{region}-{U}')) == expected

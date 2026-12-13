"""Acceptance tests of the vendor credential names among URL query and fragment parameters.

GitLab reads a token from `private_token=`, Azure API Management a key from `subscription-key=`,
OAuth 1.0 sends `oauth_token=` and `oauth_signature=`, and a presigned AWS or Google Cloud link
carries its signature in `X-Amz-Signature=` or `X-Goog-Signature=`, which grants access to anyone
who holds the link until it expires.
"""

import random
from pathlib import Path
from urllib.parse import quote

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import default_rules

SEED = 20261213
"""The fixed seed of every generated value in these tests."""

AWS_NEIGHBORS = (
    'X-Amz-Algorithm=AWS4-HMAC-SHA256',
    'X-Amz-Date=20261212T000000Z',
    'X-Amz-Expires=3600',
    'X-Amz-SignedHeaders=host',
)
GOOGLE_NEIGHBORS = (
    'X-Goog-Algorithm=GOOG4-RSA-SHA256',
    'X-Goog-Date=20261212T000000Z',
    'X-Goog-Expires=600',
    'X-Goog-SignedHeaders=host',
)

HARMLESS = (
    'https://bucket.s3.amazonaws.com/reports/q4.pdf?' + '&'.join(AWS_NEIGHBORS),
    'https://storage.googleapis.com/example-bucket/report.csv?' + '&'.join(GOOGLE_NEIGHBORS),
    'https://api.example.com/1.1/statuses?oauth_signature_method=HMAC-SHA1&oauth_consumer_key=app1&oauth_version=1.0',
    'https://app.example.com/cb?token_type=Bearer&expires_in=3600',
    'https://app.example.com/setup?private_token_url=https://gitlab.example.com/profile/tokens&step=2',
)
"""Links whose parameter names share words with the credential names but name no credential."""

NAMES = (
    ('private_token', 'token'),
    ('api_token', 'token'),
    ('auth_token', 'token'),
    ('oauth_token', 'token'),
    ('X-Amz-Security-Token', 'token'),
    ('subscription-key', 'api key'),
    ('X-Amz-Signature', 'secret'),
    ('X-Goog-Signature', 'secret'),
    ('oauth_signature', 'secret'),
)
"""Each name in its documented spelling, with the kind its placeholder names."""


def presigned_aws_link(rng: random.Random) -> tuple[str, str, str]:
    """Return a presigned S3 link with a session token, its token and its signature."""
    token = quote(synth.random_string(rng, synth.BASE64, 120), safe='')
    signature = synth.make_hex(rng, 64)
    query = '&'.join((*AWS_NEIGHBORS[:3], f'X-Amz-Security-Token={token}', AWS_NEIGHBORS[3], f'X-Amz-Signature={signature}'))
    return f'https://bucket.s3.amazonaws.com/reports/q4.pdf?{query}', token, signature


def presigned_google_link(rng: random.Random) -> tuple[str, str]:
    """Return a signed Cloud Storage link and its signature."""
    signature = synth.make_hex(rng, 512)
    query = '&'.join((*GOOGLE_NEIGHBORS, f'X-Goog-Signature={signature}'))
    return f'https://storage.googleapis.com/example-bucket/report.csv?{query}', signature


def test_the_signature_and_session_token_of_a_presigned_aws_link_are_replaced() -> None:
    link, token, signature = presigned_aws_link(random.Random(SEED))

    redacted = Redactor(default_rules()).redact(link)

    expected = link.replace(token, '[redacted token 1]').replace(signature, '[redacted secret 1]')
    assert redacted == expected
    assert all(neighbor in redacted for neighbor in AWS_NEIGHBORS)


def test_the_signature_of_a_signed_google_cloud_link_is_replaced() -> None:
    link, signature = presigned_google_link(random.Random(SEED))

    redacted = Redactor(default_rules()).redact(link)

    assert redacted == link.replace(signature, '[redacted secret 1]')


@pytest.mark.model
def test_the_default_pipeline_replaces_presigned_signatures_and_keeps_the_other_parameters(model_dir: Path) -> None:
    rng = random.Random(SEED)
    aws_link, token, aws_signature = presigned_aws_link(rng)
    google_link, google_signature = presigned_google_link(rng)

    with Redactor.default(model_dir) as redactor:
        aws = redactor.redact(aws_link)
        google = redactor.redact(google_link)
        harmless = [redactor.redact(text) for text in HARMLESS]

    assert aws_signature not in aws
    assert token not in aws
    assert all(neighbor in aws for neighbor in AWS_NEIGHBORS)
    assert google_signature not in google
    assert all(neighbor in google for neighbor in GOOGLE_NEIGHBORS)
    assert harmless == list(HARMLESS)


@pytest.mark.parametrize('upper', [False, True], ids=['documented', 'upper'])
@pytest.mark.parametrize(('name', 'kind'), NAMES)
def test_a_value_under_a_vendor_credential_name_is_replaced(name: str, kind: str, upper: bool) -> None:
    written = name.upper() if upper else name
    value = synth.random_string(random.Random(SEED), synth.ALNUM, 24)
    text = f'https://api.example.com/v1/items?{written}={value}&page=2'

    assert Redactor(default_rules()).redact(text) == f'https://api.example.com/v1/items?{written}=[redacted {kind} 1]&page=2'


@pytest.mark.parametrize(('name', 'kind'), NAMES)
def test_a_vendor_credential_name_is_read_between_semicolons_and_in_a_fragment(name: str, kind: str) -> None:
    value = synth.random_string(random.Random(SEED), synth.ALNUM, 24)
    redactor = Redactor(default_rules())

    assert (
        redactor.redact(f'https://api.example.com/v1/items?page=2;{name}={value};per_page=50')
        == f'https://api.example.com/v1/items?page=2;{name}=[redacted {kind} 1];per_page=50'
    )
    assert (
        redactor.redact(f'https://app.example.com/cb#{name}={value}&state=x')
        == f'https://app.example.com/cb#{name}=[redacted {kind} 1]&state=x'
    )


@pytest.mark.parametrize('text', HARMLESS)
def test_parameters_that_only_share_words_with_a_credential_name_stay_as_written(text: str) -> None:
    assert Redactor(default_rules()).redact(text) == text


def test_a_short_value_under_a_vendor_credential_name_is_replaced_as_under_key() -> None:
    redactor = Redactor(default_rules())

    assert redactor.redact('https://api.example.com/v1/items?apitoken=demo') == (
        'https://api.example.com/v1/items?apitoken=[redacted token 1]'
    )
    assert redactor.redact('https://api.example.com/v1/items?key=docs') == (
        'https://api.example.com/v1/items?key=[redacted api key 1]'
    )


def test_an_inert_word_under_a_vendor_credential_name_stays_as_written() -> None:
    text = 'https://api.example.com/v1/items?apitoken=true'

    assert Redactor(default_rules()).redact(text) == text

"""Tests of the stage that finds authorization and API-key header values."""

import random
import uuid

import pytest
from hypothesis import given
from hypothesis import settings

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import PlaceholderFormat
from secret_redactor.stages import AuthHeaders
from tests.stages.chat_texts import assert_nothing_reported_beside_a_placeholder
from tests.stages.chat_texts import chat_texts

VALUE = synth.random_string(random.Random(11), synth.ALNUM, 24)


def found(text: str, stage: AuthHeaders | None = None) -> list[tuple[str, str]]:
    return [(text[span.start : span.end], span.kind) for span in (stage or AuthHeaders()).detect(text)]


@pytest.mark.parametrize(
    ('header', 'kind'),
    [
        ('Authorization: Bearer', Kind.TOKEN),
        ('authorization: token', Kind.TOKEN),
        ('Authorization: Basic', Kind.PASSWORD),
        ('X-Api-Key:', Kind.API_KEY),
        ('api-key:', Kind.API_KEY),
        ('X-Auth-Token:', Kind.TOKEN),
        ('Private-Token:', Kind.TOKEN),
        ('X-Access-Token:', Kind.TOKEN),
    ],
)
def test_each_header_form_gives_its_kind(header: str, kind: Kind) -> None:
    assert found(f'{header} {VALUE}') == [(VALUE, kind)]


@pytest.mark.parametrize(
    'text',
    [
        f'curl -H "Authorization: Bearer {VALUE}" https://example.com',
        f"curl -H 'Authorization: Bearer {VALUE}' https://example.com",
        f'{{"Authorization": "Bearer {VALUE}"}}',
        f'headers = {{"Authorization":"Bearer {VALUE}"}}',
        f'send `Authorization: Bearer {VALUE}` with each call',
    ],
)
def test_headers_match_bare_in_curl_and_json_like_text(text: str) -> None:
    assert found(text) == [(VALUE, Kind.TOKEN)]


@pytest.mark.parametrize(
    'text',
    [
        'Authorization: Bearer $TOKEN',
        'Authorization: Bearer ${API_TOKEN}',
        'Authorization: Bearer <token>',
        'Authorization: Bearer {.data.token}',
        'Authorization: Bearer ...',
        'X-Api-Key: ***',
    ],
)
def test_inert_values_are_not_reported(text: str) -> None:
    assert found(text) == []


def test_other_headers_and_glued_names_are_left_alone() -> None:
    assert found(f'Content-Type: {VALUE} MyAuthorization: Bearer {VALUE}') == []


def test_a_value_bordering_a_placeholder_is_not_reported() -> None:
    assert found('Authorization: Bearer [redacted token 1]') == []
    assert found('Authorization: Bearer abc[redacted token 1]') == []


@pytest.mark.parametrize(
    'text',
    [
        f'[redacted token 1]Authorization: Bearer {VALUE}',
        f'[redacted token 1]"Authorization": "Bearer {VALUE}"',
        f'[redacted token 1]X-Api-Key: {VALUE}',
        f'-H [redacted token 1]Private-Token:{VALUE}',
    ],
)
def test_a_header_glued_behind_a_placeholder_anchors_nothing(text: str) -> None:
    assert found(text) == []


def test_a_header_set_apart_from_a_placeholder_is_still_found() -> None:
    assert found(f'[redacted token 1] Authorization: Bearer {VALUE}') == [(VALUE, Kind.TOKEN)]
    assert found(f'[redacted token 1], "Authorization": "Bearer {VALUE}"') == [(VALUE, Kind.TOKEN)]


def test_the_stage_recognizes_its_own_placeholder_form() -> None:
    stage = AuthHeaders(placeholder=PlaceholderFormat('<<{kind}#{n}>>'))

    assert found('Authorization: Bearer abc<<token#1>>', stage) == []


RNG = random.Random(20261222)
UUID = str(uuid.UUID(int=RNG.getrandbits(128), version=4))
NIL_UUID = '-'.join('0' * length for length in (8, 4, 4, 4, 12))
VENDOR_SCHEMES = [
    ('Splunk', Kind.TOKEN),
    ('GenieKey', Kind.API_KEY),
    ('SSWS', Kind.TOKEN),
    ('DeepL-Auth-Key', Kind.API_KEY),
    ('Klaviyo-API-Key', Kind.API_KEY),
    ('Bot', Kind.TOKEN),
    ('ApiKey', Kind.API_KEY),
    ('Zoho-oauthtoken', Kind.TOKEN),
]


def letters(length: int, alphabet: str = synth.LETTERS) -> str:
    return synth.random_string(RNG, alphabet, length)


def with_a_digit(length: int) -> str:
    return synth.random_string(RNG, synth.ALNUM, length - 1) + '7'


@pytest.mark.parametrize(('scheme', 'kind'), VENDOR_SCHEMES)
@pytest.mark.parametrize('value', [UUID, VALUE])
def test_each_vendor_scheme_word_gives_its_kind(scheme: str, kind: Kind, value: str) -> None:
    assert any(character.isdigit() for character in VALUE)
    assert found(f'Authorization: {scheme} {value}') == [(value, kind)]


@pytest.mark.parametrize(
    ('text', 'kind'),
    [
        (f'authorization: splunk {UUID}', Kind.TOKEN),
        (f'AUTHORIZATION: SPLUNK {UUID}', Kind.TOKEN),
        (f'Authorization: deepl-auth-key {UUID}', Kind.API_KEY),
        (f'Authorization: Splunk\t{UUID}', Kind.TOKEN),
        (f'curl -H "Authorization: Splunk {UUID}" https://hec.example.com/services/collector', Kind.TOKEN),
        (f'{{"Authorization": "Splunk {UUID}"}}', Kind.TOKEN),
        (f"{{'Authorization': 'Splunk {UUID}'}}", Kind.TOKEN),
        (f'Authorization: "Splunk {UUID}"', Kind.TOKEN),
    ],
)
def test_a_vendor_scheme_word_matches_in_any_case_and_in_every_header_form(text: str, kind: Kind) -> None:
    assert found(text) == [(UUID, kind)]


@pytest.mark.parametrize(
    'value',
    [
        with_a_digit(8),
        '1234567x',
        'abcdefg8',
        synth.make_hex(RNG, 32),
        synth.make_hex(RNG, 40),
        synth.make_hex(RNG, 64),
        'my-token-1',
    ],
)
def test_a_vendor_scheme_value_of_eight_characters_with_a_digit_is_reported(value: str) -> None:
    assert found(f'Authorization: Splunk {value}') == [(value, Kind.TOKEN)]


@pytest.mark.parametrize(
    'value',
    [
        with_a_digit(7),
        '1234567',
        letters(12) + '+' + letters(12) + '=',
        letters(20),
        letters(40, synth.LETTERS + '_-'),
        NIL_UUID,
        'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx',
        '$SPLUNK_HEC_TOKEN',
        '${HEC_TOKEN}',
        '<hec-token>',
        'YOUR-HEC-TOKEN',
        '[REDACTED]',
    ],
)
def test_a_vendor_scheme_value_needs_eight_characters_and_a_digit(value: str) -> None:
    assert found(f'Authorization: Splunk {value}') == []


@pytest.mark.parametrize('value', ['/etc/splunk/hec-token-1', 'https://hec.example.com:8088/services/collector'])
def test_a_vendor_scheme_value_passes_the_value_shape_test(value: str) -> None:
    assert found(f'Authorization: Splunk {value}') == []


@pytest.mark.parametrize(
    'text',
    [
        f'Authorization: SplunkHEC {UUID}',
        f'Authorization: Bottle {UUID}',
        f'Authorization: Splunk{UUID}',
        f'X-Authorization: Splunk {UUID}',
        f'Authorization: Splunk "{UUID}"',
        f'@{{ Authorization = "Splunk {UUID}" }}',
        f'proxy_set_header Authorization "Splunk {UUID}";',
    ],
)
def test_a_glued_or_colonless_vendor_scheme_word_opens_nothing(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize('text', [f'Authorization: Client-ID {synth.make_hex(RNG, 32)}', f'Authorization: Negotiate {UUID}'])
def test_other_scheme_words_keep_their_reading(text: str) -> None:
    assert found(text) == []


def test_bearer_token_and_basic_keep_their_reading() -> None:
    assert found('Authorization: Bearer my-token') == [('my-token', Kind.TOKEN)]
    assert found('Authorization: Basic abc') == [('abc', Kind.PASSWORD)]


@settings(max_examples=200, deadline=None)
@given(chat_texts())
def test_nothing_is_reported_beside_a_placeholder(text: str) -> None:
    assert_nothing_reported_beside_a_placeholder(AuthHeaders(), text)

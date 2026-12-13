"""Tests of the stage that finds authorization and API-key header values."""

import random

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


@settings(max_examples=200, deadline=None)
@given(chat_texts())
def test_nothing_is_reported_beside_a_placeholder(text: str) -> None:
    assert_nothing_reported_beside_a_placeholder(AuthHeaders(), text)

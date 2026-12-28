"""Tests of the scheme words of the `Authorization` headers whose value the header stage reports."""

import pytest

from secret_redactor import Kind
from secret_redactor.stages import AuthHeaders
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import authorization_schemes
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView
from tests.stages.code_values import HEX_40
from tests.stages.code_values import UUID

V = 'q7' + 'Lm2xR9' + 'vT4kWp8'
"""A made-up credential of letters and digits."""
PAIR = 'YWxpY2U6' + 'czNjcjN0UGFzcw=='
"""A made-up user and password pair in base64."""

REPORTED = [
    (f'Authorization: Bearer {V}', ['Bearer ']),
    (f'Authorization: Basic {PAIR}', ['Basic ']),
    (f'curl -H "Authorization: Token {V}" https://api.example.com/v1/items', ['Token ']),
    (f'{{"Authorization": "Bearer {V}"}}', ['Bearer ']),
    (f'authorization:\tbearer\t{V}', ['bearer\t']),
    (f'Authorization: Splunk {UUID}', ['Splunk ']),
    (f'Authorization: GenieKey {HEX_40}', ['GenieKey ']),
    (f'Authorization: Bearer {V}$(cat suffix)', ['Bearer ']),
    (f'Authorization: Bearer {V}\nAuthorization: SSWS 00{V[::-1]}', ['Bearer ', 'SSWS ']),
]


def words(text: str) -> list[str]:
    return [text[start:end] for start, end in AuthHeaders().scheme_words(TextView(text))]


@pytest.mark.parametrize(('text', 'expected'), REPORTED)
def test_the_scheme_word_of_a_reported_value_is_found(text: str, expected: list[str]) -> None:
    assert words(text) == expected


@pytest.mark.parametrize(
    'text',
    [
        'Authorization: Bearer $TOKEN',
        'Authorization: Bearer [redacted token 1]',
        'Authorization: SSWS abcdefghijklmnop',
        'Authorization: Bearer $(gcloud auth print-access-token --account=<service account>)',
        'Authorization: Bearer $(vault read {{ secret path }})',
    ],
)
def test_no_scheme_word_is_found_where_the_stage_reports_no_whole_value(text: str) -> None:
    assert words(text) == []


@pytest.mark.parametrize('text', [text for text, _ in REPORTED])
def test_the_word_ends_where_the_reported_value_starts_and_the_value_ends_with_the_header_reading(text: str) -> None:
    view = TextView(text)
    pairs = list(authorization_schemes(view))
    values = [(span.start, span.end) for span in AuthHeaders().detect(text)]

    assert AuthHeaders().scheme_words(view) == [word for word, _ in pairs]
    assert values == [(word[1], position.end) for word, position in pairs]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'Authorization: Bearer {V}', [('Bearer ', V, Kind.TOKEN)]),
        (f'Authorization: Basic {PAIR}', [('Basic ', PAIR, Kind.PASSWORD)]),
        (f'Authorization: Splunk {UUID}', [('Splunk ', UUID, Kind.TOKEN)]),
        ('Authorization: Splunk abcdefghijklmnop', []),
    ],
)
def test_the_header_reader_yields_one_pair_per_header(text: str, expected: list[tuple[str, str, Kind]]) -> None:
    pairs = [
        (text[word[0] : word[1]], text[position.start : position.end], position.kind)
        for word, position in authorization_schemes(TextView(text))
    ]

    assert pairs == expected


def test_the_header_positions_are_the_same_with_the_shared_reading() -> None:
    text = f'Authorization: Bearer {V}\nX-Api-Key: {V[::-1]}\nAuthorization: GenieKey {HEX_40}'

    positions = [
        (text[position.start : position.end], position.kind)
        for position in credential_positions(TextView(text))
        if position.source is CredentialSource.HEADER
    ]

    assert positions == [(V, Kind.TOKEN), (V[::-1], Kind.API_KEY), (HEX_40, Kind.API_KEY)]

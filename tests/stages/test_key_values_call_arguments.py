"""Tests of the quoted arguments of a call assigned to a secret name that the key-value stage reports."""

import random
from itertools import pairwise

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor.stages import KeyValues
from tests.stages.code_values import UUID
from tests.stages.code_values import WORD

V = WORD
"""A made-up password of words and digits."""
W = synth.make_password(random.Random(20261225), 14)
"""A second made-up password."""
HEX64 = synth.make_hex(random.Random(20261226), 64)
PLACEHOLDER = '[redacted secret 1]'
ZERO_UUID = '-'.join('0' * length for length in (8, 4, 4, 4, 12))
MEGABYTE = 1 << 20
API_KEY_KIND = KeyValues().name_kind('api_key')


def reported(text: str, stage: KeyValues | None = None) -> list[tuple[str, str]]:
    """Return the arguments the stage reports, after asserting that `detect` reports each of them too.

    Returns:
        The reported arguments with their kinds.
    """
    stage = stage or KeyValues()
    arguments = [(text[span.start : span.end], span.kind) for span in stage.argument_spans(text)]
    detected = [(text[span.start : span.end], span.kind) for span in stage.detect(text)]
    assert all(argument in detected for argument in arguments)
    return arguments


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'password = encrypt("{V}")', [(V, Kind.PASSWORD)]),
        (f'secret = bytes.fromhex("{HEX64}")', [(HEX64, Kind.SECRET)]),
        (f'DB_PASSWORD = f("{V}")', [(V, Kind.PASSWORD)]),
        (f'api_key = client.login("{V}")', [(V, API_KEY_KIND)]),
        (f'password = f(g("{V}"))', [(V, Kind.PASSWORD)]),
        (f'password = encrypt("{V}', [(V, Kind.PASSWORD)]),
        (f'password = encrypt("{V}.', [(f'{V}.', Kind.PASSWORD)]),
        (f'password = encrypt("{V} and more', [(V, Kind.PASSWORD)]),
        (f'password = encrypt("{UUID}")', [(UUID, Kind.PASSWORD)]),
        ('password = encrypt("correct\u00a0horse99")', [('correct\u00a0horse99', Kind.PASSWORD)]),
        ('secret = os.environ.get("app_secret_2")', [('app_secret_2', Kind.SECRET)]),
        ('secret = os.environ.get("2APP_SECRET")', [('2APP_SECRET', Kind.SECRET)]),
        (f'password = st.text_input("{V}")', [(V, Kind.PASSWORD)]),
        ('secret = hashlib.new("sha3_385")', [('sha3_385', Kind.SECRET)]),
        (f'secret = base64.b64decode("{V}").decode("{W}")', [(V, Kind.SECRET)]),
    ],
)
def test_a_quoted_argument_of_a_call_under_a_secret_name_is_reported(text: str, expected: list[tuple[str, str]]) -> None:
    assert reported(text) == expected


def test_a_keyword_name_with_a_blank_after_its_equals_sign_is_no_assignment() -> None:
    text = f'token = fetch(build= "{V}")'

    assert [(text[span.start : span.end], span.kind) for span in KeyValues().detect(text)] == [
        ('fetch(build=', Kind.TOKEN),
        (V, Kind.TOKEN),
    ]


@pytest.mark.parametrize(
    'text',
    [
        'password = encrypt("correct horse battery")',
        'password = encrypt("correct\thorse99")',
        *(
            f'password = {call}("{V}")'
            for call in ('input', 'raw_input', 'getpass', 'askpass', 'prompt', 'question', 'getpass.getpass')
        ),
        f'password = readline.question("{V}")',
        f'password = window.prompt("{V}")',
        'secret = os.environ.get("APP_SECRET_2")',
        'secret = hashlib.new("SHA3_384")',
        'secret = hashlib.new("SHA256")',
        'secret = codecs.encode(data, "base64")',
        'password = password.encode("latin-1")',
        'password = password.encode("ISO-8859-1")',
        'this.secretKey = KeyGenerator.getInstance("HmacSHA256").generateKey();',
        'val passwordHash = MessageDigest.getInstance("SHA-256")',
        f'SECRET_KEY = config("SECRET_KEY", default="{V}")',
        f'token = fetch(build="{V}")',
        f'token = fetch(build = "{V}")',
        f'{PLACEHOLDER}password = encrypt("{V}")',
        f'password = {PLACEHOLDER}encrypt("{V}")',
        f'password = encrypt("{V}{PLACEHOLDER}")',
        f'password = encrypt("{V}{PLACEHOLDER}',
        f'password = encrypt("{PLACEHOLDER}", "{V}")',
        f'password = encrypt("{"0" * 32}")',
        f'password = encrypt("{"0" * 16}")',
        f'password = encrypt("{ZERO_UUID}")',
        'TOKEN_FILE = load("(/etc/app/token.txt)")',
        f'commit = fetch("{V}")',
        f'password = encrypt(\n"{V}")',
    ],
)
def test_an_argument_the_stage_leaves_is_not_reported(text: str) -> None:
    assert reported(text) == []


def test_an_argument_in_a_token_a_placeholder_closes_is_not_reported_while_the_call_name_is_open() -> None:
    text = f'password = encrypt( "{V};user {PLACEHOLDER}id'

    assert reported(text) == []
    assert reported(text.replace(PLACEHOLDER, '')) == [(f'{V};user', Kind.PASSWORD)]


def test_a_placeholder_after_the_closing_quote_leaves_an_argument_reported_as_it_leaves_an_assigned_value() -> None:
    assigned = f'password = "{V}"{PLACEHOLDER}'

    assert reported(f'password = encrypt("{V}"){PLACEHOLDER}') == [(V, Kind.PASSWORD)]
    assert [(assigned[span.start : span.end], span.kind) for span in KeyValues().detect(assigned)] == [(V, Kind.PASSWORD)]


@pytest.mark.parametrize(
    ('min_length', 'expected'),
    [(5, ['ab1d5', 'ab1d5f', 'ab1d5f7']), (6, ['ab1d5f', 'ab1d5f7']), (7, ['ab1d5f7'])],
)
def test_the_shortest_reported_argument_is_the_stage_minimum(min_length: int, expected: list[str]) -> None:
    stage = KeyValues(min_length=min_length)
    texts = [f'password = f("{argument}")' for argument in ('ab1d5', 'ab1d5f', 'ab1d5f7')]

    assert [value for text in texts for value, _ in reported(text, stage)] == expected


def test_the_default_minimum_is_six_characters() -> None:
    texts = [f'password = f("{argument}")' for argument in ('ab1d5', 'ab1d5f', 'ab1d5f7')]

    assert [value for text in texts for value, _ in reported(text)] == ['ab1d5f', 'ab1d5f7']


def test_the_written_form_bounds_bind_an_argument() -> None:
    text = 'CACHE_KEY = cache.get("{tenant}:{orderId}:lock")'

    assert reported(text) == []
    assert reported(text, KeyValues(max_form_length=0)) == [('{tenant}:{orderId}:lock', Kind.SECRET)]


def test_values_and_arguments_come_sorted_by_start() -> None:
    text = f'password = encrypt("{V}")\napi_key={W}'

    assert [(text[span.start : span.end], span.kind) for span in KeyValues().detect(text)] == [
        (V, Kind.PASSWORD),
        (W, API_KEY_KIND),
    ]


@pytest.mark.parametrize('unit', ['password=f("ab1d5f7") ', 'password = encrypt("a", ', 'password=f(token=g("ab1d5f7")) '])
def test_the_stage_finishes_on_a_megabyte_of_repetition(unit: str) -> None:
    text = unit * (MEGABYTE // len(unit))

    spans = KeyValues().detect(text)

    assert all(0 <= span.start < span.end <= len(text) for span in spans)
    assert all(left.start <= right.start for left, right in pairwise(spans))

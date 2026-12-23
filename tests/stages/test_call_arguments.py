"""Tests of the reader of the quoted arguments of a call that is an assigned value."""

from itertools import pairwise

import pytest

from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._assignments import call_arguments
from secret_redactor.stages._text import TextView
from tests.stages.allowlist_marks import hex_value

V = hex_value(1, 32)
W = hex_value(2, 32)
PLACEHOLDER = '[redacted secret 1]'
MEGABYTE = 1 << 20


def arguments(text: str) -> list[str]:
    view = TextView(text)
    values = [item.value for item in assignments(view)]
    return [text[start:end] for start, end in call_arguments(view, values)]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'password = encrypt("{V}")', [V]),
        (f'secret = os.environ.get("API_SECRET", "{V}")', ['API_SECRET', V]),
        (f'secret = jwt.encode(payload, "{V}", algorithm="HS256")', [V, 'HS256']),
        (f'password = encrypt(b"{V}")', [V]),
        (f"password = encrypt(rb'{V}')", [V]),
        (f'password = encrypt(`{V}`)', [V]),
        (f'password = encrypt( "{V}" )', [V]),
        (f'password = encrypt(\t"{V}"\t)', [V]),
        (f'password = f(g("{V}"))', [V]),
        (f'secret = sign(data, key = "{V}")', [V]),
        (f'password = encrypt(self.salt, 16, $x, "{V}")', [V]),
        (f'password = f(token=g("{V}"))', [V]),
        (f'password = encrypt("", "{V}")', [V]),
        (f'password = encrypt("{V}', [V]),
        (f"password = encrypt(\"{V} '{W}')", [V]),
        (f'password = encrypt("{V}") and token = decrypt("{W}")', [V, W]),
        (f'DB_PASSWORD = f("{V}")', [V]),
        (f'token = fetch(build= "{V}")', [V]),
    ],
)
def test_the_quoted_arguments_of_an_assigned_call_are_returned(text: str, expected: list[str]) -> None:
    assert arguments(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'password = encrypt({V})', []),
        (f'password = encrypt(\n"{V}")', []),
        (f'"password = encrypt(\'{V}\')"', []),
        (f'it\'s password = encrypt("{V}")', []),
        (f'it\'s x = f(1); password = encrypt("{V}")', []),
        (f'it\'s "password = encrypt(`{V}`)', []),
        (f'say "hi\rpassword = encrypt("{V}")', []),
        (f'password = encrypt(mode == "{V}")', []),
        (f'password = encrypt(a-b, "{V}")', []),
        (f'password=$(cat "{V}")', []),
        (f'token = Digest::SHA256.hexdigest("{V}")', []),
        (f'api_key = get(x["k"], "{V}")', []),
        (f'password = os.getenv("X") or "{V}"', ['X']),
        (f'secret = base64.b64decode("x").decode("{V}")', ['x']),
        (f'password = encrypt("x", {PLACEHOLDER}, "{V}")', ['x']),
        (f'password = encrypt("{V}{PLACEHOLDER}", "{W}")', []),
        (f'password = encrypt("{V}{PLACEHOLDER}', []),
        ('password = encrypt("")', []),
        (f'password = "{V}"', []),
    ],
)
def test_an_argument_outside_the_read_list_is_not_returned(text: str, expected: list[str]) -> None:
    assert arguments(text) == expected


def test_a_line_ends_at_a_line_feed_alone() -> None:
    text = f'say "hi\npassword = encrypt("{V}")'

    assert arguments(text) == [V]


@pytest.mark.parametrize(
    'unit',
    ['password=f("a") ', '"x" password=f("', "password = f('a', ", 'password=f(token=g("a")) '],
)
def test_the_reader_finishes_on_a_megabyte_of_repetition(unit: str) -> None:
    text = unit * (MEGABYTE // len(unit))
    view = TextView(text)

    found = call_arguments(view, [item.value for item in assignments(view)])

    assert all(0 <= start < end <= len(text) for start, end in found)
    assert all(left[0] < right[0] for left, right in pairwise(found))

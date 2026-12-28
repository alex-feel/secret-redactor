"""Tests of reading a paired escaped double quote as a quote, and of the stages that read the text that way."""

import inspect
import random
from collections.abc import Callable

import pytest

from secret_redactor import Span
from secret_redactor import Stage
from secret_redactor.stages import Allowlist
from secret_redactor.stages import AuthHeaders
from secret_redactor.stages import Entropy
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import LonePasswords
from secret_redactor.stages import PasswordShapes
from secret_redactor.stages import PrivateKeys
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages import _escaped_quotes
from secret_redactor.stages._escaped_quotes import reads_escaped_quotes
from secret_redactor.stages._escaped_quotes import unescaped_quotes

_DRAW = random.Random(20261227)
S = 'Q' + ''.join(_DRAW.choice('ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789') for _ in range(39))
"""A drawn random value of 40 characters."""
_ = ''.join(_DRAW.choice('0123456789abcdef') for _ in range(64))
U = '-'.join(''.join(_DRAW.choice('0123456789abcdef') for _ in range(n)) for n in (8, 4, 4, 4, 12))
"""A drawn uuid."""

B1, B3 = '\\', '\\' * 3


def unescaped(text: str) -> str | None:
    view = unescaped_quotes(text)
    return None if view is None else view.text


@pytest.mark.parametrize('text', ['plain "text" only', 'a \\"b c', 'a \\"b\n\\"c', 'a \\"b \\\\\\"c'])
def test_a_text_without_a_pair_of_escaped_quotes_gives_no_reading(text: str) -> None:
    assert unescaped_quotes(text) is None


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('x \\"v\\" y', 'x "v" y'),
        ('x \\\\\\"v\\\\\\" y', 'x "v" y'),
        ('\\"C:' + B1 * 4 + 'dir' + B1 * 5 + '"', '"C:' + B1 * 4 + 'dir' + B1 * 4 + '"'),
        ('\\"a\\" \\"b\\"', '"a" "b"'),
        ('\\"a\\" \\"b', '"a" \\"b'),
        ('\\"a\n\\"b\\"', '\\"a\n"b"'),
        ('\\"a\r\\"', '"a\r"'),
        ('\\"a' + B3 + '"b\\"', '"a' + B3 + '"b"'),
        ('\\"a' + B3 + '"b' + B3 + '"c\\"', '"a"b"c"'),
    ],
    ids=[
        'level 1',
        'level 2',
        'run of five keeps its value backslashes',
        'pairs in order',
        'a third quote stays',
        'never across a line break',
        'a carriage return ends no line',
        'never across levels',
        'each level pairs on its own',
    ],
)
def test_the_escape_of_each_paired_escaped_quote_is_left_out(text: str, expected: str) -> None:
    assert unescaped(text) == expected


def test_a_span_maps_back_over_the_same_characters() -> None:
    view = unescaped_quotes('x \\"v\\" y')
    assert view is not None

    assert view.back(Span(3, 4, 'token')) == Span(4, 5, 'token')
    assert view.back(Span(3, 5, 'token')) == Span(4, 7, 'token')
    assert view.back(Span(2, 5, 'token')) == Span(3, 7, 'token')


class _Reports:
    """A stage of the test that reports the spans it is set to, whatever the text."""

    name = 'reports'

    def __init__(self, spans: list[Span]) -> None:
        self.spans = spans
        self.texts: list[str] = []

    @reads_escaped_quotes
    def detect(self, text: str, /) -> list[Span]:
        self.texts.append(text)
        return self.spans


def test_a_wrapped_stage_searches_the_unescaped_text_and_its_spans_map_back() -> None:
    stage = _Reports([Span(3, 4, 'token'), Span(2, 2, 'token')])

    spans = stage.detect('x \\"v\\" y')

    assert stage.texts == ['x "v" y']
    assert spans == [Span(4, 5, 'token')]


def test_a_wrapped_stage_gives_its_spans_as_they_are_on_a_text_without_a_pair() -> None:
    stage = _Reports([Span(3, 4, 'token'), Span(2, 2, 'token')])

    spans = stage.detect('x \\"v y')

    assert stage.texts == ['x \\"v y']
    assert spans == [Span(3, 4, 'token'), Span(2, 2, 'token')]


def document(name: str, value: str) -> str:
    return '{\\"' + name + '\\":\\"' + value + '\\"}'


def spans_of(stage: Stage, text: str) -> list[tuple[str, str]]:
    return [(str(span.kind), text[span.start : span.end]) for span in sorted(stage.detect(text), key=lambda s: s.start)]


@pytest.mark.parametrize(
    ('stage', 'text', 'expected'),
    [
        (KeyValues(), document('token', S), [('token', S)]),
        (Keywords(), document('token', S), [('token', S)]),
        (Entropy(), document('note', S), [('secret', S)]),
        (UrlCredentials(), document('url', 'https://api.example.com/v1?access_token=' + S), [('token', S)]),
        (AuthHeaders(), document('Authorization', 'Bearer ' + S), [('token', S)]),
        (PasswordShapes(), document('note', S), []),
        (Allowlist(), 'items: [\\"' + U + '\\", \\"' + U + '\\"]', [('uuid', U), ('uuid', U)]),
    ],
    ids=['KeyValues', 'Keywords', 'Entropy', 'UrlCredentials', 'AuthHeaders', 'PasswordShapes', 'Allowlist'],
)
def test_a_stage_alone_reads_a_value_between_paired_escaped_quotes_as_between_plain_ones(
    stage: Stage, text: str, expected: list[tuple[str, str]]
) -> None:
    assert spans_of(stage, text) == expected


STAGES: list[Callable[[], Stage]] = [
    PrivateKeys,
    TokenShapes,
    UrlCredentials,
    AuthHeaders,
    KeyValues,
    Keywords,
    Entropy,
    LonePasswords,
    PasswordShapes,
    Allowlist,
]


@pytest.mark.parametrize('make', STAGES, ids=lambda make: make.__name__)
def test_each_built_in_rule_stage_asks_for_the_reading_of_the_text_it_is_given(
    make: Callable[[], Stage], monkeypatch: pytest.MonkeyPatch
) -> None:
    recorded: list[tuple[str, object]] = []
    replaced = _escaped_quotes.unescaped_quotes

    def recording(text: str) -> object:
        caller = inspect.currentframe()
        asking = caller.f_back.f_locals.get('self') if caller is not None and caller.f_back is not None else None
        recorded.append((text, asking))
        return replaced(text)

    monkeypatch.setattr(_escaped_quotes, 'unescaped_quotes', recording)
    text = document('token', S)
    stage = make()

    stage.detect(text)

    assert any(asked == text and asking is stage for asked, asking in recorded)

"""Property tests of the veto by the allowlist: it keeps every character a rule could report and removes harmless shapes."""

import random
from collections.abc import Callable
from typing import NamedTuple

from hypothesis import given
from hypothesis import settings
from hypothesis import strategies as st

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import builtin_token_shapes
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.helpers import check_redaction
from tests.stages import russian
from tests.stages.chat_texts import chat_texts

SHAPES = builtin_token_shapes()
TELEGRAM = next(shape for shape in SHAPES if shape.id == 'telegram-bot-token')
GLUED = next(shape for shape in SHAPES if shape.id == 'github-pat')
"""A shape that matches as the last segment of a URL path, where only its match keeps it unmarked."""
WORDS = ('staging', 'build', 'release', 'nightly', 'mirror')
VALUE_ALPHABET = synth.ALNUM + '!#$%*+-=^_~'
"""The characters of a generated value: no quote, backtick, `;` or `&`, so every recognizer reads the value whole."""


class Segment(NamedTuple):
    """One line of a generated text.

    Attributes:
        text: The line.
        protected: The intervals no veto may remove, relative to the line.
        harmless: The intervals the allowlist marks, relative to the line.
    """

    text: str
    protected: tuple[tuple[int, int], ...] = ()
    harmless: tuple[tuple[int, int], ...] = ()


def make_value(rng: random.Random) -> str:
    choice = rng.randrange(4)
    if choice == 0:
        return synth.make_hex(rng, rng.choice([32, 40, 64]))
    if choice == 1:
        return synth.make_password(rng, rng.randint(12, 40), alphabet=VALUE_ALPHABET)
    if choice == 2:
        return synth.random_string(rng, synth.ALNUM, 32)
    return synth.make_password(rng, 32, alphabet=synth.LOWER_HEX + 'Z!')


PROTECTED_TEMPLATES = (
    'Token for {word}: `{value}`',
    russian.TOKEN.capitalize() + ' для {word}: `{value}`',
    'api key {value}',
    'the password is {value}',
    'NAME_KEY={value}',
    'export T={value}',
    '"{word}": "{value}"',
    '{word}_ref: {value}',
    'Commit := {value}',
    'Server=db.example.com;Password={value};',
    'curl -u admin:{value} https://api.example.com/v1',
    'Authorization: Bearer {value}',
    '-H "X-Api-Key: {value}"',
)


def protected_segment(seed: int) -> Segment:
    """Make a line holding a value in a position the allowlist must never mark.

    Returns:
        The line, with the offsets of its value.
    """
    rng = random.Random(seed)
    choice = rng.randrange(len(PROTECTED_TEMPLATES) + 5)
    if choice < len(PROTECTED_TEMPLATES):
        value = make_value(rng)
        template = PROTECTED_TEMPLATES[choice]
        head, tail = template.split('{value}')
        head = head.format(word=rng.choice(WORDS))
        return Segment(head + value + tail, ((len(head), len(head) + len(value)),))
    choice -= len(PROTECTED_TEMPLATES)
    if choice == 0:
        placed = synth.make_credential_url(rng, make_value(rng))
        return Segment(placed.text, ((placed.start, placed.end),))
    if choice == 1:
        placed = synth.make_query_url(rng, rng.choice(['token', 'api_key', 'sig', 'password']), make_value(rng))
        return Segment(placed.text, ((placed.start, placed.end),))
    if choice == 2:
        value = synth.make_token(TELEGRAM, rng)
        head = 'https://api.example.org/bot'
        return Segment(f'{head}{value}/getMe', ((len(head), len(head) + len(value)),))
    if choice == 3:
        value = synth.make_token(GLUED, rng)
        head = f'https://{rng.choice(WORDS)}.example.com/hooks/'
        return Segment(head + value, ((len(head), len(head) + len(value)),))
    value = synth.make_token(rng.choice(SHAPES), rng)
    return Segment(f'use {value} now', ((4, 4 + len(value)),))


def harmless_segment(seed: int) -> Segment:
    """Make a line holding a harmless shape the allowlist marks.

    Returns:
        The line, with the offsets of the shape.
    """
    rng = random.Random(seed)
    choice = rng.randrange(4)
    if choice == 0:
        value = synth.make_hex(rng, rng.choice([32, 40, 64]))
        return Segment(f'landed in {value}.', harmless=((10, 10 + len(value)),))
    if choice == 1:
        value = synth.make_hex(rng, 64)
        return Segment(f'pull app@sha256:{value}', harmless=((5, 16 + len(value)),))
    if choice == 2:
        url = synth.make_package_url(rng)
        host = url.index('files.example.org')
        return Segment(f'get {url}', harmless=((4 + host, 4 + host + len('files.example.org')),))
    parts = [synth.make_hex(rng, length) for length in (8, 4, 4, 4, 12)]
    value = '-'.join(parts)
    return Segment(f'request {value} failed', harmless=((8, 8 + len(value)),))


SEGMENTS = st.one_of(st.integers(0, 2**32).map(protected_segment), st.integers(0, 2**32).map(harmless_segment))


class Text(NamedTuple):
    text: str
    protected: list[tuple[int, int]]
    harmless: list[tuple[int, int]]


@st.composite
def texts(draw: st.DrawFn) -> Text:
    """Draw a text of generated lines.

    Returns:
        The text, with the offsets of its protected values and harmless shapes.
    """
    segments = draw(st.lists(SEGMENTS, min_size=1, max_size=8))
    lines: list[str] = []
    protected: list[tuple[int, int]] = []
    harmless: list[tuple[int, int]] = []
    offset = 0
    for segment in segments:
        protected += [(offset + start, offset + end) for start, end in segment.protected]
        harmless += [(offset + start, offset + end) for start, end in segment.harmless]
        lines.append(segment.text)
        offset += len(segment.text) + 1
    return Text('\n'.join(lines), protected, harmless)


def whole_text(text: str) -> list[Span]:
    return [Span(0, len(text), Kind.SECRET)]


def found_characters(redactor: Redactor, text: str) -> set[int]:
    redaction = redactor.redact_with_findings(text)
    check_redaction(text, redaction)
    return {offset for finding in redaction.findings for offset in range(finding.start, finding.end)}


def assert_veto_keeps_protected_and_removes_harmless(redactor: Redactor, drawn: Text) -> None:
    characters = found_characters(redactor, drawn.text)
    for start, end in drawn.protected:
        assert set(range(start, end)) <= characters, drawn.text[start:end]
    for start, end in drawn.harmless:
        assert characters.isdisjoint(range(start, end)), drawn.text[start:end]


ALLOWLIST = Allowlist()
REDACTORS: dict[str, Callable[[], Redactor]] = {
    'veto': lambda: Redactor([veto(FakeStage('model', find=whole_text), by=ALLOWLIST)]),
    'widened veto': lambda: Redactor([veto(widen(FakeStage('model', find=whole_text)), by=ALLOWLIST)]),
}


@settings(max_examples=200, deadline=None)
@given(drawn=texts())
def test_a_veto_by_the_allowlist_never_removes_a_protected_character(drawn: Text) -> None:
    for make in REDACTORS.values():
        assert_veto_keeps_protected_and_removes_harmless(make(), drawn)


@settings(max_examples=100, deadline=None)
@given(drawn=texts())
def test_two_vetoed_models_that_flag_the_same_values_do_not_protect_each_other(drawn: Text) -> None:
    def flagged(_text: str) -> list[Span]:
        return [Span(start, end, Kind.SECRET) for start, end in (*drawn.protected, *drawn.harmless)]

    first = FakeStage('first', find=flagged)
    second = FakeStage('second', find=flagged)
    redactor = Redactor([veto(first, by=ALLOWLIST), veto(widen(second), by=ALLOWLIST)])

    assert_veto_keeps_protected_and_removes_harmless(redactor, drawn)


RULES = default_rules()


@settings(max_examples=150, deadline=None)
@given(text=chat_texts())
def test_the_allowlist_marks_no_character_a_rule_reports(text: str) -> None:
    reported = {offset for stage in RULES for span in stage.detect(text) for offset in range(span.start, span.end)}
    marked = {offset for span in ALLOWLIST.detect(text) for offset in range(span.start, span.end)}

    assert marked.isdisjoint(reported)

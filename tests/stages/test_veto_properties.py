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
from secret_redactor.stages._text import TextView
from tests.helpers import FakeStage
from tests.helpers import check_redaction
from tests.stages import russian
from tests.stages.chat_texts import chat_texts

SHAPES = builtin_token_shapes()
PREFIXED = [shape for shape in SHAPES if shape.prefixes]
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
    'the password is {value}[redacted token 1]',
    'api key {value};Data [redacted token 1]=x',
    'password: {value};Initial Catalog [redacted token 1]',
    'creds admin:{value}[redacted password 2]',
)


def read_password(text: str) -> tuple[int, int] | None:
    """Return the password the shared URL reading gives the first URL of a line.

    Returns:
        The password's offsets, or `None` when the reading gives the URL no password.
    """
    urls = TextView(text).urls
    return urls[0].password if urls else None


def raw_credential_url(rng: random.Random) -> Segment:
    """Make a credential URL whose generated password is placed as typed, not percent-encoded.

    A password pasted as typed may hold `/`, `?`, `#` or `@`, and the shared URL reading reads most
    such passwords whole. Where it does not, as for a password whose part before its first mark is
    all digits and so reads as a port, the protected interval is the password the reading gives,
    which is what a rule reports and what the allowlist never marks, unless it holds no letter or
    digit, as a piece the veto drops by its own rule; `test_most_raw_passwords_are_read_whole`
    bounds how often the reading cuts a password.

    Returns:
        The line, with the offsets of the password the veto must keep.
    """
    placed = synth.make_credential_url(rng, synth.make_password(rng, rng.randint(8, 32)), percent_encode=False)
    read = read_password(placed.text)
    if read is None or not any(character.isalnum() for character in placed.text[read[0] : read[1]]):
        return Segment(placed.text)
    return Segment(placed.text, (read,))


def glued_token(rng: random.Random) -> Segment:
    """Make a URL path segment holding a provider token in a token that a placeholder closes.

    The token comes from a shape that declares its prefixes: a structural shape that needs its own
    delimiters on both sides, as `azure-ad-client-secret` does, matches nothing glued to a placeholder.

    Returns:
        The line, with the offsets of the token.
    """
    value = synth.make_token(rng.choice(PREFIXED), rng)
    head = f'https://{rng.choice(WORDS)}.example.com/a/'
    tail = rng.choice(['[redacted token 1]', ';Data [redacted token 1]', ';Initial Catalog [redacted secret 3]=x'])
    return Segment(head + value + tail, ((len(head), len(head) + len(value)),))


def protected_segment(seed: int) -> Segment:
    """Make a line holding a value in a position the allowlist must never mark.

    Returns:
        The line, with the offsets of its value.
    """
    rng = random.Random(seed)
    choice = rng.randrange(len(PROTECTED_TEMPLATES) + 7)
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
    if choice == 4:
        return raw_credential_url(rng)
    if choice == 5:
        return glued_token(rng)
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
    """Assert that every protected value is found and every harmless shape is left.

    A harmless shape whose text equals a protected value, as when two lines draw the same hex id, is
    a copy of a found value, and the redactor replaces such a copy by design.
    """
    characters = found_characters(redactor, drawn.text)
    for start, end in drawn.protected:
        assert set(range(start, end)) <= characters, drawn.text[start:end]
    copies = {drawn.text[start:end] for start, end in drawn.protected}
    for start, end in drawn.harmless:
        if drawn.text[start:end] not in copies:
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


def test_most_raw_passwords_are_read_whole() -> None:
    draws = 4000
    cut = 0
    for seed in range(draws):
        rng = random.Random(seed)
        placed = synth.make_credential_url(rng, synth.make_password(rng, rng.randint(8, 32)), percent_encode=False)
        cut += read_password(placed.text) != (placed.start, placed.end)

    assert 0 < cut <= draws * 25 // 1000


RULES = default_rules()


@settings(max_examples=150, deadline=None)
@given(text=chat_texts())
def test_the_allowlist_marks_no_character_a_rule_reports(text: str) -> None:
    reported = {offset for stage in RULES for span in stage.detect(text) for offset in range(span.start, span.end)}
    marked = {offset for span in ALLOWLIST.detect(text) for offset in range(span.start, span.end)}

    assert marked.isdisjoint(reported)


def plain_name_lines(seed: int) -> tuple[str, list[int]]:
    """Make lines that assign a URL or a prefixed digest to a name that names no secret.

    Returns:
        The text, with the offsets of the URL and of the digest, which the allowlist marks.
    """
    rng = random.Random(seed)
    name = rng.choice(['Docs', 'DOCS_URL', 'image', 'IMAGE_REF', 'mirror', 'Download'])
    segment = synth.random_string(rng, rng.choice([synth.ALNUM, synth.WORD_DASH, synth.BASE64]), rng.randint(32, 80))
    url = f'https://{rng.choice(["example.com", "files.example.net"])}/{rng.choice(["files", "d", "x"])}/{segment}'
    digest = f'{rng.choice(["", "app@", "registry.example.com/team/app@"])}sha256:{synth.make_hex(rng, 64)}'
    separator = rng.choice(['=', ': ', ' := '])
    first = f'{name}{separator}{url}'
    return f'{first}\n{name}{separator}{digest}', [len(name) + len(separator), len(first) + 1 + len(name) + len(separator)]


def assert_no_rule_reports_a_marked_character_under_a_plain_name(seed: int) -> None:
    text, starts = plain_name_lines(seed)
    reported = {offset for stage in RULES for span in stage.detect(text) for offset in range(span.start, span.end)}
    marked = {offset for span in ALLOWLIST.detect(text) for offset in range(span.start, span.end)}

    assert set(starts) <= marked, text
    assert marked.isdisjoint(reported), text


@settings(max_examples=200, deadline=None)
@given(seed=st.integers(0, 2**32))
def test_no_rule_reports_what_the_allowlist_marks_under_a_plain_name(seed: int) -> None:
    assert_no_rule_reports_a_marked_character_under_a_plain_name(seed)

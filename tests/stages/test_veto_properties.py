"""Property tests of the veto by the allowlist.

The veto keeps every character a rule could report, but a scheme word, and removes harmless shapes.
"""

import random
import re
import string
from collections.abc import Callable
from typing import NamedTuple

from hypothesis import given
from hypothesis import settings
from hypothesis import strategies as st

from benchmark import synth
from secret_redactor import DEFAULT_PLACEHOLDER
from secret_redactor import Kind
from secret_redactor import PlaceholderFormat
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import default_steps
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import builtin_token_shapes
from secret_redactor.stages import default_rules
from secret_redactor.stages._inert import is_filler
from secret_redactor.stages._text import TextView
from tests.helpers import FakeStage
from tests.helpers import check_redaction
from tests.helpers import tails_behind_placeholders
from tests.stages import russian
from tests.stages.address_values import address_lines
from tests.stages.chat_texts import chat_texts
from tests.stages.plain_names import plain_name_line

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
    'Build := {value}',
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
    """Make a line holding a value in a position the allowlist must never mark in these texts.

    A hex value assigned to a plain name, as after `export T=` or `"word":`, is such a position only
    while the text shows the value nowhere else, and a generated text never shows it: a harmless line
    draws the same hex id only from the same seed, which makes the protected line a credential position.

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
        line = rng.choice(['landed in {}.', '(see {}). next', 'landed in {}). next', '(It is in {}.) next']).format(value)
        return Segment(line, harmless=((line.index(value), line.index(value) + len(value)),))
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
    def flagged(text: str) -> list[Span]:
        """Flag the drawn values in the drawn text alone: a further run reads a text with other offsets.

        Returns:
            The spans of the drawn values, and none for any other text.
        """
        if text != drawn.text:
            return []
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

    assert cut <= draws * 25 // 1000


RULES = default_rules()


@settings(max_examples=150, deadline=None)
@given(text=chat_texts())
def test_the_allowlist_marks_no_character_a_rule_reports_but_a_scheme_word(text: str) -> None:
    """A `scheme word` mark is cut only by the credential positions and the token-shape matches, so it is left out."""
    reported = {offset for stage in RULES for span in stage.detect(text) for offset in range(span.start, span.end)}
    marked = {
        offset for span in ALLOWLIST.detect(text) if span.kind != 'scheme word' for offset in range(span.start, span.end)
    }

    assert marked.isdisjoint(reported)


def link_label(rng: random.Random) -> str:
    """Make the label of a link: a whole-value shape the allowlist marks, a phrase, or generated characters.

    Returns:
        The label, without its brackets.
    """
    uuid_digits = synth.make_hex(rng, 32)
    return rng.choice(
        [
            synth.make_hex(rng, 40),
            '-'.join([uuid_digits[:8], uuid_digits[8:12], uuid_digits[12:16], uuid_digits[16:20], uuid_digits[20:]]),
            f'sha256:{synth.make_hex(rng, 64)}',
            'fastgrid-1.2.0-py3-none-any.whl',
            '/stop@ExampleHelperBot',
            'release notes',
            synth.random_string(rng, rng.choice([synth.ALNUM, synth.WORD_DASH, synth.BASE64]), rng.randint(8, 48)),
        ]
    )


def plain_name_lines(seed: int) -> tuple[str, list[int]]:
    """Make lines that assign a URL, a prefixed digest or a Markdown link to a name that names no secret.

    A link's target is a URL, one with a password or a credential-named query value among them, or a
    relative path.

    Returns:
        The text, with the offsets of the URL, of the digest and of the link's target, which the allowlist marks.
    """
    rng = random.Random(seed)
    name = rng.choice(['Docs', 'DOCS_URL', 'image', 'IMAGE_REF', 'mirror', 'Download'])
    segment = synth.random_string(rng, rng.choice([synth.ALNUM, synth.WORD_DASH, synth.BASE64]), rng.randint(32, 80))
    url = f'https://{rng.choice(["example.com", "files.example.net"])}/{rng.choice(["files", "d", "x"])}/{segment}'
    digest = f'{rng.choice(["", "app@", "registry.example.com/team/app@"])}sha256:{synth.make_hex(rng, 64)}'
    credential = synth.random_string(rng, synth.ALNUM, rng.randint(12, 32))
    target = rng.choice(
        [
            url,
            f'https://deploy:{credential}@example.com/d/{segment}',
            f'https://example.com/d/report?token={credential}',
            'docs/setup.md',
            '#installation',
            '../notes/release.md#version-2',
        ]
    )
    separator = rng.choice(['=', ': ', ' := '])
    head = f'{name}{separator}'
    label = link_label(rng)
    lines = [f'{head}{url}', f'{head}{digest}', f'{head}[{label}]({target})']
    third = len(lines[0]) + 1 + len(lines[1]) + 1
    starts = [len(head), len(lines[0]) + 1 + len(head), third + len(head) + len(label) + 3]
    return '\n'.join(lines), starts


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


REFERENCE_LABELS = ('[note]', '[1]', '[docs]', '[setup guide]', '[redacted password 1]', '[redacted secret 12]')
RELATIVE_TARGETS = ('docs/setup.md', '#installation', '../notes/release.md#version-2', './img/logo.svg')
REFERENCE_TITLES = ('', '', ' "Setup guide"', " 'notes'", ' (the guide)')
TARGET_ALPHABETS = (synth.ALNUM + './#', synth.BASE64 + '.', synth.ALNUM + './#!$%*+-_~')
PATH_MARKS = './#'
"""The characters one of which makes the target of a reference definition a link target for the allowlist."""


def random_target(rng: random.Random) -> str:
    """Make a long random value that holds `.`, `/` or `#`, as the target of a reference definition must.

    Returns:
        The value, with one sentence mark after it in some draws.
    """
    value = synth.random_string(rng, rng.choice(TARGET_ALPHABETS), rng.randint(32, 64))
    if not any(mark in value for mark in PATH_MARKS):
        cut = rng.randrange(1, len(value))
        value = value[:cut] + rng.choice(PATH_MARKS) + value[cut + 1 :]
    return value + rng.choice(['', '', '.', ','])


def reference_definition(rng: random.Random, target: str) -> tuple[str, int]:
    """Make a line that reads as a Markdown reference definition, `[label]: target` with an optional title.

    Returns:
        The line, and the offset of the target in it.
    """
    head = ' ' * rng.randrange(4) + rng.choice(REFERENCE_LABELS) + ':' + rng.choice([' ', '  ', '\t'])
    return head + target + rng.choice(REFERENCE_TITLES) + rng.choice(['', ' ']), len(head)


def reference_definition_lines(seed: int) -> tuple[str, tuple[int, int], tuple[int, int]]:
    """Make a text with two reference definitions: one whose target is a long random value, one whose target is a path.

    Returns:
        The text, the offsets of the random value and the offsets of the path.
    """
    rng = random.Random(seed)
    value = random_target(rng)
    path = rng.choice(RELATIVE_TARGETS)
    first, value_at = reference_definition(rng, value)
    second, path_at = reference_definition(rng, path)
    newline = rng.choice(['\n', '\r\n'])
    lines = ['See the links below.', first, second]
    if rng.randrange(2):
        lines[1], lines[2] = lines[2], lines[1]
    text = newline.join(lines) + rng.choice(['', newline])
    value_start = text.index(first) + value_at
    path_start = text.index(second) + path_at
    return text, (value_start, value_start + len(value)), (path_start, path_start + len(path))


def assert_no_rule_reports_what_the_allowlist_marks_in_a_reference_definition(seed: int) -> None:
    text, value, path = reference_definition_lines(seed)
    reported = {offset for stage in RULES for span in stage.detect(text) for offset in range(span.start, span.end)}
    marked = {offset for span in ALLOWLIST.detect(text) for offset in range(span.start, span.end)}

    assert marked.isdisjoint(reported), text
    assert set(range(*path)) <= marked, text
    assert set(range(*value)) <= marked | reported, text


@settings(max_examples=200, deadline=None)
@given(seed=st.integers(0, 2**32))
def test_no_rule_reports_what_the_allowlist_marks_in_a_reference_definition(seed: int) -> None:
    assert_no_rule_reports_what_the_allowlist_marks_in_a_reference_definition(seed)


def test_most_random_targets_of_a_reference_definition_are_reported_by_a_rule() -> None:
    draws = 2000
    reported = 0
    for seed in range(draws):
        text, (start, end), _ = reference_definition_lines(seed)
        reported += any(span.start < end and start < span.end for stage in RULES for span in stage.detect(text))

    assert reported >= draws * 9 // 10


WORD_LIKE_PLACEHOLDER = PlaceholderFormat('Redacted{kind}No{n}x')
"""A placeholder form made only of letters and digits, which reads like a capitalized word."""
HARMLESS_PARAMETERS = ('page', 'sort', 'sslmode', 'replicaSet', 'tab')
CREDENTIAL_PARAMETERS = ('token', 'api_key', 'sig', 'password')


def credential_url_list(rng: random.Random) -> str:
    """Make a list of one to three URLs with generated userinfo passwords, some with a query or a fragment.

    Every query and fragment parameter is either harmless, with a word or a number as its value, or
    named for a credential, with a generated value that a rule reports, so after a first pass of the
    rules nothing but harmless parts stands between a password placeholder and the next placeholder.

    Returns:
        The list, after a prefix that makes it a value of a setting or a connection string, or none.
    """
    items: list[str] = []
    for _ in range(rng.randint(1, 3)):
        url = synth.make_credential_url(rng, synth.make_password(rng, rng.randint(8, 32))).text
        parameters = [
            f'{rng.choice(HARMLESS_PARAMETERS)}={rng.choice([*WORDS, "2", "require"])}' for _ in range(rng.randint(0, 2))
        ]
        if rng.random() < 0.4:
            parameters.append(f'{rng.choice(CREDENTIAL_PARAMETERS)}={synth.make_hex(rng, 32)}')
        if parameters:
            url += rng.choice('?#') + '&'.join(parameters)
        items.append(url)
    prefix = rng.choice(['', 'see ', 'DB_URL=', 'brokers: ', 'Server=db.example.com;Url='])
    return prefix + rng.choice(';,').join(items)


def password_tails(text: str, placeholder: PlaceholderFormat) -> list[tuple[int, int]]:
    """Return the runs behind every placeholder that stands between `:` and `@`, up to the next stop.

    Returns:
        Each run from the end of such a placeholder to the next whitespace or placeholder.
    """
    found = [(start, end) for start, end, _, _ in placeholder.finditer(text)]
    tails: list[tuple[int, int]] = []
    for start, end in found:
        if start > 0 and text[start - 1] == ':' and text.startswith('@', end):
            space = re.search(r'\s', text[end:])
            stops = [other for other, _ in found if other >= end]
            tails.append((end, min([*stops, len(text) if space is None else end + space.start()])))
    return tails


def redacted_urls_text(seed: int) -> tuple[str, PlaceholderFormat]:
    """Make a text of credential URL lists whose passwords a first pass of the rules replaced, beside raw secrets.

    Returns:
        The text and its placeholder form.
    """
    rng = random.Random(seed)
    form = rng.choice([DEFAULT_PLACEHOLDER, WORD_LIKE_PLACEHOLDER])
    rules = Redactor(default_rules(placeholder=form), placeholder=form)
    lines = [rules.redact(credential_url_list(rng)) for _ in range(rng.randint(1, 3))]
    lines += [protected_segment(rng.getrandbits(32)).text for _ in range(rng.randint(1, 3))]
    lines.append(f'api key {synth.make_hex(rng, 40)}')
    rng.shuffle(lines)
    return '\n'.join(lines), form


def assert_no_rule_reports_what_the_allowlist_marks_beside_redacted_urls(seed: int) -> None:
    text, form = redacted_urls_text(seed)
    rules = default_rules(placeholder=form)
    reported = {offset for stage in rules for span in stage.detect(text) for offset in range(span.start, span.end)}
    marked = {offset for span in Allowlist(placeholder=form).detect(text) for offset in range(span.start, span.end)}
    tails = password_tails(text, form)

    assert reported, text
    assert tails, text
    assert all(set(range(start, end)) & marked for start, end in tails), text
    assert marked.isdisjoint(reported), text


@settings(max_examples=200, deadline=None)
@given(seed=st.integers(0, 2**32))
def test_no_rule_reports_what_the_allowlist_marks_beside_redacted_url_passwords(seed: int) -> None:
    assert_no_rule_reports_what_the_allowlist_marks_beside_redacted_urls(seed)


def assert_a_second_pass_leaves_every_url_tail_behind_a_redacted_password(seed: int) -> None:
    rng = random.Random(seed)
    form = rng.choice([DEFAULT_PLACEHOLDER, WORD_LIKE_PLACEHOLDER])
    redactor = Redactor(default_steps(tails_behind_placeholders(form), placeholder=form), placeholder=form)
    lines = [f'{credential_url_list(rng)}{rng.choice(["", " now"])}' for _ in range(rng.randint(1, 3))]
    first = redactor.redact('\n'.join(lines))
    second = redactor.redact_with_findings(first)
    tails = password_tails(first, form)

    check_redaction(first, second, placeholder=form)
    assert tails, first
    for start, end in tails:
        assert all(finding.end <= start or finding.start >= end for finding in second.findings), first[start:end]


@settings(max_examples=200, deadline=None)
@given(seed=st.integers(0, 2**32))
def test_a_second_pass_with_a_model_flagging_every_url_tail_leaves_the_tails_behind_redacted_passwords(seed: int) -> None:
    assert_a_second_pass_leaves_every_url_tail_behind_a_redacted_password(seed)


FILLER_POSITIONS: dict[str, Callable[[str, str], str]] = {
    'plain-equals': lambda value, mark: f'ID={value}{mark}',
    'plain-colon': lambda value, mark: f'Build: {value}{mark}',
    'plain-spaced': lambda value, mark: f'build_id = {value}{mark}',
    'plain-walrus': lambda value, mark: f'build_id := {value}{mark}',
    'secret-equals': lambda value, mark: f'API_KEY={value}{mark}',
    'secret-colon': lambda value, mark: f'api_key: {value}{mark}',
    'secret-spaced': lambda value, mark: f'api_key = {value}{mark}',
    'secret-walrus': lambda value, mark: f'api_key := {value}{mark}',
    'json-field': lambda value, mark: f'{{"client_secret": "{value}"}}{mark}',
    'quoted': lambda value, mark: f'API_KEY="{value}"{mark}',
    'naming-word': lambda value, mark: f'the password is {value}{mark} then more',
    'running-text': lambda value, mark: f'see {value}{mark} here',
    'url-password': lambda value, mark: f'https://admin:{value}@example.com/x{mark}',
    'password-at-token-start': lambda value, mark: f'password={value}{mark}',
    'connection-string': lambda value, mark: f'Server=db.example.com;Password={value};{mark}',
    'curl': lambda value, mark: f'curl -u admin:{value}{mark} https://example.com',
    'header': lambda value, mark: f'X-Api-Key: {value}{mark}',
}
"""Where a drawn value stands: each makes a line from the value and what follows it."""
FILLER_CREDENTIAL_POSITIONS = frozenset({'url-password', 'password-at-token-start', 'connection-string', 'curl', 'header'})
FILLER_QUOTED_OR_RUNNING = frozenset({'json-field', 'quoted', 'running-text'})
"""The positions where a filler value is marked without a mark glued after it."""
FILLER_FOLLOWERS = ('', '.', ',', ';', '!', ')', ').')
FILLER_LABELS = ('test', 'key', 'dev', 'Te', 'sample', 'my')


def filler_run(rng: random.Random, length: int) -> str:
    return rng.choice(['0', '7', 'a', 'A', 'z', 'Z', 'f', 'F', 'x', 'q']) * length


def drawn_value(rng: random.Random) -> str:
    """Draw a filler value of either form, a short run, a random value, or a random label before a run.

    Returns:
        The value.
    """
    form = rng.randrange(7)
    if form == 0:
        return filler_run(rng, rng.choice([16, 17, 24, 32, 40, 64]))
    if form == 1:
        labels = ''.join(rng.choice(FILLER_LABELS) + rng.choice('_.-') for _ in range(rng.randint(1, 3)))
        return labels + filler_run(rng, rng.choice([16, 20, 32]))
    if form == 2:
        digit = rng.choice('0123456789abcdefABCDEF')
        return '-'.join(digit * length for length in (8, 4, 4, 4, 12))
    if form == 3:
        return rng.choice(['gh' + 'p_', 'sk' + '_test_', 'gl' + 'pat-']) + filler_run(rng, 36)
    if form == 4:
        return filler_run(rng, rng.randint(8, 15))
    if form == 5:
        return synth.random_string(rng, synth.ALNUM, rng.randint(8, 48))
    return synth.random_string(rng, synth.ALNUM, 16) + '_' + filler_run(rng, 16)


def assert_filler_is_marked_where_no_rule_reads_it(seed: int) -> None:
    rng = random.Random(seed)
    position = rng.choice(sorted(FILLER_POSITIONS))
    value = drawn_value(rng)
    follower = rng.choice(FILLER_FOLLOWERS)
    text = FILLER_POSITIONS[position](value, follower)
    start = text.index(value)
    characters = set(range(start, start + len(value)))
    reported = {offset for stage in RULES for span in stage.detect(text) for offset in range(span.start, span.end)}
    marked = {offset for span in ALLOWLIST.detect(text) for offset in range(span.start, span.end)}

    assert marked.isdisjoint(reported), text
    if not is_filler(value):
        return
    if position in FILLER_CREDENTIAL_POSITIONS:
        assert characters.isdisjoint(marked), text
    elif not follower or position in FILLER_QUOTED_OR_RUNNING:
        assert characters <= marked, text
    elif position == 'naming-word':
        if follower != ').':
            assert characters <= marked, text
    else:
        assert characters.isdisjoint(marked), text


@settings(max_examples=400, deadline=None)
@given(seed=st.integers(0, 2**32))
def test_filler_is_marked_where_no_rule_reads_it_and_never_where_one_does(seed: int) -> None:
    assert_filler_is_marked_where_no_rule_reads_it(seed)


CONNECTION_HOSTS = ('db.example.com', 'cache.example.net', 'h1', 'deploy.bot')
CONNECTION_LEADS = ('', 'connect with ', 'the string: ', '`', '"')
CONNECTION_TAILS = ('', '.', '`', '"', ' now')
CONNECTION_NAMES = ('CONNECTION', 'DATABASE_URL', 'DB_PASSWORD', 'REDIS_SECRET')
"""Two names that name no secret and two that name one, to assign a whole connection string to."""
CONNECTION_DRAWS = 600


def connection_value(rng: random.Random) -> str:
    """Make a password of one of four shapes: digits, letters and digits, with punctuation, or a placeholder.

    Returns:
        The value.
    """
    shape = rng.randrange(4)
    if shape == 0:
        return synth.random_string(rng, synth.DIGITS, rng.randint(1, 8))
    if shape == 1:
        return synth.random_string(rng, synth.ALNUM, rng.randint(8, 40))
    if shape == 2:
        return synth.random_string(rng, synth.ALNUM + '!#%*+-_.', rng.randint(8, 24))
    return '[redacted password 1]'


def connection_line(seed: int) -> str:
    """Make a connection string of a form whose port, endpoint list or `jdbc:` prefix the allowlist may mark.

    Returns:
        The line, under a plain or a secret name in some draws, with a lead and a tail.
    """
    rng = random.Random(seed)
    port = str(rng.randint(0, 99_999))
    password = connection_value(rng)
    word = synth.random_string(rng, string.ascii_lowercase, rng.randint(3, 10))
    host = rng.choice([*CONNECTION_HOSTS, rng.choice(string.ascii_lowercase) + connection_value(rng)[:6]])
    form = rng.choice(
        [
            f'host={host} port={port} dbname=app password={password}',
            f'Host={host};Port={port};Database=app;Username=app;Password={password}',
            f'Server={host};Port={port};Uid=app;Pwd={password};',
            f'{host}:{port},password={password},ssl=True',
            f'Redis={host}:{port},{host}:{port},password={password}',
            f'jdbc:mysql://{host}:{port}/app?user=app&password={password}',
            f'jdbc:sqlserver://{host}:{port};user=app;password={password}',
            f'token={host}:{port},password={password}',
            f'port={password} host={host}',
            f'jdbc:{word}:mysql://{host}/app',
        ]
    )
    if rng.random() < 0.3:
        form = f'{rng.choice(CONNECTION_NAMES)}="{form}"'
    return rng.choice(CONNECTION_LEADS) + form + rng.choice(CONNECTION_TAILS)


def test_no_rule_reports_a_port_an_endpoint_list_or_a_jdbc_prefix_the_allowlist_marks() -> None:
    kinds: set[str] = set()
    for seed in range(CONNECTION_DRAWS):
        text = connection_line(seed)
        reported = {offset for stage in RULES for span in stage.detect(text) for offset in range(span.start, span.end)}
        for span in ALLOWLIST.detect(text):
            assert reported.isdisjoint(range(span.start, span.end)), (text, span)
            if span.kind in {'port', 'endpoints'}:
                kinds.add(span.kind)
            elif span.kind == 'url part' and text[span.start : span.end].lower().startswith('jdbc:'):
                kinds.add('jdbc')

    assert kinds == {'port', 'endpoints', 'jdbc'}


SECRET_SETTING_NAMES = ('ClearText' + 'Password', 'Api' + 'Key', 'TokenLifetime', 'http_proxy.password', 'DbSecret')
PLAIN_SETTING_NAMES = ('Username', 'ApplicationName', 'BuildId', 'ApiKeyHeaderName')


def setting_pair(rng: random.Random) -> str:
    """Make an XML `key`/`value` attribute pair whose name may name a secret, with a value of a drawn kind.

    Returns:
        The pair as an `add` element.
    """
    name = rng.choice(SECRET_SETTING_NAMES + PLAIN_SETTING_NAMES)
    if rng.random() < 0.3:
        name = rng.choice(['token_', 'secret_', 'Password']) + synth.random_string(rng, synth.ALNUM, rng.randint(4, 12))
    value = rng.choice(
        [
            '',
            '[redacted password 1]',
            rng.choice(WORDS),
            '${' + rng.choice(['FEED', 'Feed']) + '_PASSWORD}',
            synth.random_string(rng, VALUE_ALPHABET, rng.randint(6, 40)),
            filler_run(rng, rng.randint(16, 24)),
        ]
    )
    quote = rng.choice(['"', "'"])
    gap = rng.choice([' ', '\n    '])
    return f'<add key={quote}{name}{quote}{gap}value={quote}{value}{quote} />'


def assert_no_rule_reports_what_the_allowlist_marks_in_a_setting_pair(seed: int) -> set[str]:
    """Check that no rule reports a character the allowlist marks in a drawn text of setting pairs.

    Returns:
        The kinds of the regions the allowlist marks in that text.
    """
    rng = random.Random(seed)
    text = '\n'.join(setting_pair(rng) for _ in range(rng.randint(1, 3)))
    reported = {offset for stage in RULES for span in stage.detect(text) for offset in range(span.start, span.end)}
    spans = ALLOWLIST.detect(text)
    marked = {offset for span in spans for offset in range(span.start, span.end)}

    assert marked.isdisjoint(reported), text
    return {span.kind for span in spans}


@settings(max_examples=300, deadline=None)
@given(seed=st.integers(0, 2**32))
def test_no_rule_reports_what_the_allowlist_marks_in_an_xml_setting_pair(seed: int) -> None:
    assert_no_rule_reports_what_the_allowlist_marks_in_a_setting_pair(seed)


def test_the_drawn_setting_pairs_hold_marked_setting_names() -> None:
    kinds = set().union(*(assert_no_rule_reports_what_the_allowlist_marks_in_a_setting_pair(seed) for seed in range(100)))

    assert 'setting name' in kinds


def address_kinds_marked_where_no_rule_reports(seed: int) -> set[str]:
    text = address_lines(seed)
    reported = {offset for stage in RULES for span in stage.detect(text) for offset in range(span.start, span.end)}
    spans = ALLOWLIST.detect(text)

    assert {offset for span in spans for offset in range(span.start, span.end)}.isdisjoint(reported), text
    return {span.kind for span in spans}


@settings(max_examples=200, deadline=None)
@given(seed=st.integers(0, 2**32))
def test_no_rule_reports_what_the_allowlist_marks_of_a_mail_address(seed: int) -> None:
    address_kinds_marked_where_no_rule_reports(seed)


def test_the_drawn_address_lines_hold_both_address_marks() -> None:
    kinds = set().union(*(address_kinds_marked_where_no_rule_reports(seed) for seed in range(100)))

    assert {'no reply address', 'mail address'} <= kinds


def plain_ending_kinds_marked_where_no_rule_reports(seed: int) -> set[str]:
    text = plain_name_line(seed)
    reported = {offset for stage in RULES for span in stage.detect(text) for offset in range(span.start, span.end)}
    spans = ALLOWLIST.detect(text)

    assert {offset for span in spans for offset in range(span.start, span.end)}.isdisjoint(reported), text
    return {span.kind for span in spans}


@settings(max_examples=300, deadline=None)
@given(seed=st.integers(0, 2**32))
def test_no_rule_reports_what_the_allowlist_marks_of_a_value_under_a_plain_ending(seed: int) -> None:
    plain_ending_kinds_marked_where_no_rule_reports(seed)


def test_the_drawn_plain_ending_lines_hold_the_three_plain_value_marks() -> None:
    kinds = set().union(*(plain_ending_kinds_marked_where_no_rule_reports(seed) for seed in range(100)))

    assert {'public key token', 'public key', 'page cursor'} <= kinds

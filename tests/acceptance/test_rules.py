"""Acceptance tests of the built-in rule stages, driven through the public API."""

import asyncio
import inspect
import math
import random
import re
import threading
from collections import Counter
from collections.abc import Callable

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor.stages import Keywords
from secret_redactor.stages import builtin_token_shapes
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.helpers import check_redaction
from tests.stages import russian

SEED = 20261208
"""The fixed seed of every generated secret in these tests."""

DRAWS = 1000
MARKS = ('.', ',', ';', '!', '?', ')')
MIN_BITS_PER_CHAR = 4.0
"""The default entropy threshold of the `Entropy` stage, which the documented definition uses."""

_NAME_LIKE_START = re.compile(r'[A-Za-z_][A-Za-z0-9_.-]*(?::=|[=:])')
_URL_SCHEME = re.compile(r'[A-Za-z][A-Za-z0-9+.-]*://')


def bits_per_char(value: str) -> float:
    counts = Counter(value)
    return -sum(count / len(value) * math.log2(count / len(value)) for count in counts.values())


def classify(secret: str) -> str:
    """Classify a generated secret by the documented definition of the entropy rule's candidates.

    Returns:
        `url` when it holds a URL scheme, so its token is a URL and is not scored; `link` when it
        holds Markdown link syntax `](`, so it is scored as two pieces; `opener` when it starts with
        `[` or `(`, which is not part of the candidate; `assignment` when it opens with a name-like
        start and `=` or `:` and its text after them is too short or too regular to be random; and
        `plain` otherwise.
    """
    if _URL_SCHEME.search(secret):
        return 'url'
    if '](' in secret:
        return 'link'
    if secret[0] in '[(':
        return 'opener'
    start = _NAME_LIKE_START.match(secret)
    if start is not None and bits_per_char(secret[start.end() :]) < MIN_BITS_PER_CHAR:
        return 'assignment'
    return 'plain'


def covered(redactor: Redactor, text: str) -> set[int]:
    return {offset for finding in redactor.find(text) for offset in range(finding.start, finding.end)}


def test_32_char_secret_followed_by_punctuation_is_caught() -> None:
    rng = random.Random(SEED)
    redactor = Redactor(default_rules())
    classes: Counter[str] = Counter()
    for index in range(DRAWS):
        secret = synth.make_password(rng, 32)
        text = f'the new value is {secret}{MARKS[index % len(MARKS)]} keep it safe'
        start = len('the new value is ')
        offsets = set(range(start, start + 32))
        kind = classify(secret)
        classes[kind] += 1
        found = covered(redactor, text)
        if kind == 'plain':
            assert offsets <= found, secret
        elif kind == 'opener':
            assert offsets - {start} <= found, secret
            assert start not in found, secret
        elif kind == 'assignment':
            assert not offsets & found, secret

    assert classes['assignment'] <= DRAWS // 100, classes


def unquoted_value(password: str) -> str:
    """Return what the documented definition takes of a password written unquoted before a space.

    One trailing sentence mark, or a closer without its opener, is not part of an unquoted value.

    Returns:
        The password, without such a final character.
    """
    last = password[-1]
    closers = {')': '(', ']': '[', '}': '{', '>': '<'}
    if last in '.,;:!?' or (last in closers and password.count(closers[last]) < password.count(last)):
        return password[:-1]
    return password


def test_named_password_caught_in_russian_and_english() -> None:
    rng = random.Random(SEED)
    redactor = Redactor([Keywords()])
    passwords = [synth.make_password(rng, rng.randint(10, 18)) for _ in range(20)]
    passwords += [synth.make_human_password(rng) for _ in range(10)]
    for password in passwords:
        forms = [
            (f'Password for the staging database: `{password}`', password),
            (f'set the admin password to {password}, then restart the service', password),
            (f'the password: {password}', password),
            (f'api key {password} and the rest stays', unquoted_value(password)),
            (f'{russian.NEW} {russian.PASSWORD} {russian.TO} {russian.SERVER} `{password}`', password),
            (f'{russian.SET} {russian.PASSWORD} {password}, ok', password),
            (f'{russian.PASSWORD}: {password}', password),
        ]
        for text, value in forms:
            redaction = redactor.redact_with_findings(text)

            assert [text[f.start : f.end] for f in redaction.findings] == [value], text
            assert value not in redaction.text, text


def generated_texts(rng: random.Random, count: int) -> list[str]:
    shapes = builtin_token_shapes()
    pieces: list[Callable[[], str]] = [
        lambda: f'the password is {synth.make_password(rng, 14)}',
        lambda: f'password: `{synth.make_human_password(rng)}`',
        lambda: f'export DB_PASSWORD={synth.make_password(rng, 12)}',
        lambda: f'curl -u admin:{synth.make_password(rng, 10)} https://api.example.com/v1/items',
        lambda: synth.make_credential_url(rng, synth.make_password(rng, 12)).text,
        lambda: f'token {synth.make_token(rng.choice(shapes), rng)} works',
        lambda: f'Authorization: Bearer {synth.random_string(rng, synth.ALNUM, 30)}',
        lambda: f'value {synth.make_password(rng, 36)}.',
        lambda: f'commit {synth.make_hex(rng, 40)} and {synth.make_package_url(rng)}',
        lambda: f'{russian.PASSWORD} {synth.make_password(rng, 12)}, ok',
        lambda: f'creds: admin / {synth.make_password(rng, 12)}',
        lambda: 'nothing secret here, just words and v1.2.3',
    ]
    texts = []
    for _ in range(count):
        chosen = [rng.choice(pieces)() for _ in range(rng.randint(1, 5))]
        texts.append(rng.choice(['\n', ' ', '; ']).join(chosen))
    return texts


def test_second_pass_changes_nothing() -> None:
    rng = random.Random(SEED)
    redactor = Redactor(default_rules())
    shape = next(shape for shape in builtin_token_shapes() if shape.id == 'github-fine-grained-pat')
    long_token = synth.make_token(shape, rng)
    texts = [
        f'the password is {synth.make_password(rng, 14)} {synth.random_string(rng, synth.ALNUM, 12)} done',
        f'password {long_token} `{synth.make_password(rng, 12)}`',
        f'password for {long_token}: `{synth.make_password(rng, 12)}`',
        *generated_texts(rng, 300),
    ]
    for text in texts:
        once = redactor.redact(text)

        assert redactor.redact(once) == once, text
    assert redactor.redact(texts[1]).startswith('password [redacted token 1] `')


def test_no_built_in_time_bound() -> None:
    rng = random.Random(SEED)
    paragraphs = generated_texts(rng, 60)
    text = '\n'.join(paragraphs)
    while len(text) < 1_000_000:
        text = f'{text}\n{text}'
    redactor = Redactor(default_rules())

    redaction = redactor.redact_with_findings(text)

    assert len(text) >= 1_000_000
    check_redaction(text, redaction)
    assert redaction.findings[-1].end > len(text) - 10_000
    callables: list[Callable[..., object]] = [Redactor.__init__, Redactor.redact, Redactor.aredact, Redactor.find]
    callables += [type(stage) for stage in default_rules()]
    for callable_ in callables:
        names = inspect.signature(callable_).parameters
        assert not [name for name in names if re.search('limit|timeout|max_len|max_size|max_chars|trunc', name)]


class _Blocking:
    """A stage that waits until the test releases it, so a caller's timeout fires while it runs."""

    name = 'blocking'

    def __init__(self) -> None:
        self.started = threading.Event()
        self.release = threading.Event()

    def detect(self, _text: str, /) -> list[Span]:
        self.started.set()
        self.release.wait(30)
        return []


async def test_a_callers_timeout_cancels_aredact() -> None:
    blocking = _Blocking()
    redactor = Redactor([*default_rules(), blocking, FakeStage('idle')])
    try:
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.2):
                await redactor.aredact('export DB_PASSWORD=Xy7-pw-1234')
        assert blocking.started.is_set()
    finally:
        blocking.release.set()

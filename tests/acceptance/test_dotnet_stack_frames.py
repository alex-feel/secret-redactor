"""A .NET stack trace whose frames hold names the C# compiler generates stays as written.

A lambda, an iterator, an async method or a local function appears in a trace under a generated name such as
`<PushShelf>b__12_0`, whose ordinals bring digits. Such a member path, as a whole value, is no random value. A path
written with `+` between nested types, a random value inside the angle brackets and a path under a secret name are
replaced. Every namespace, type and method here is made up.
"""

import random
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import default_rules

NS = 'Library.Catalog.ShelfSync'
"""A made-up namespace and class."""
RNG = random.Random(20261222)
X = synth.random_string(RNG, synth.UPPER, 1) + synth.random_string(RNG, synth.UPPER + synth.DIGITS, 31)
"""A random value of capitals and digits, which reads as no name of the source code."""


def findings(text: str) -> list[tuple[str, str, tuple[str, ...]]]:
    return [(text[found.start : found.end], found.kind, found.stages) for found in Redactor(default_rules()).find(text)]


def redacted(text: str) -> str:
    return Redactor(default_rules()).redact(text)


def test_a_fenced_trace_comes_back_as_written() -> None:
    text = '\n'.join(
        [
            'The import stopped:',
            '```',
            'System.InvalidOperationException: queue closed',
            f'   at {NS}.<>c__DisplayClass9_0.<StartAsync>b__2(Object state) in /src/Shelf.cs:line 41',
            f'   at {NS}.<DrainAsync>d__7.MoveNext() in /src/Shelf.cs:line 88',
            f'   at {NS}.<Main>g__Configure|0_1(String path) in /src/Shelf.cs:line 12',
            f'   at {NS}.<.ctor>b__7_1(Object sender) in /src/Shelf.cs:line 23',
            '```',
        ]
    )

    assert findings(text) == []
    assert redacted(text) == text
    assert redacted(redacted(text)) == text


def test_a_frame_outside_the_shape_glued_from_plain_parts_comes_back_as_written() -> None:
    text = f'   at {NS}+<>c__DisplayClass9_0.<StartAsync>b__2(Object state) in /src/Shelf.cs:line 143'

    assert findings(text) == []
    assert redacted(text) == text


@pytest.mark.parametrize('value', [f'Contoso.Keys.Vault.<{X}>b__1_0(Object'])
def test_a_frame_outside_the_shape_stays_replaced(value: str) -> None:
    text = f'   at {value} state) in /src/Shelf.cs:line 143'

    assert findings(text) == [(value, Kind.SECRET, ('entropy',))]
    assert redacted(text) == '   at [redacted secret 1] state) in /src/Shelf.cs:line 143'


def test_a_member_path_under_a_secret_name_stays_replaced() -> None:
    assert redacted(f'SESSION_SECRET={NS}.<PushShelf>b__12_0') == 'SESSION_SECRET=[redacted secret 1]'


@pytest.mark.model
@pytest.mark.parametrize(
    'text',
    [
        f'   at {NS}.<PushShelf>b__12_0(Exception ex) in /src/Shelf.cs:line 143',
        f'   at {NS}.<>c__DisplayClass9_0.<StartAsync>b__2(Object state)',
        f'   at {NS}.<DrainAsync>d__7.MoveNext()',
        f'   at {NS}.<Main>g__Configure|0_1(String path)',
    ],
)
def test_the_default_pipeline_leaves_a_frame_with_a_generated_name_as_written(text: str, model_dir: Path) -> None:
    with Redactor.default(model_dir) as redactor:
        first = redactor.redact(text)
        second = redactor.redact(first)

    assert first == text
    assert second == first

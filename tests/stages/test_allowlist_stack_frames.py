"""Tests of the allowlist mark on a stack frame as the JVM prints it with a source line."""

import random

import pytest

from benchmark import synth
from tests.stages.allowlist_marks import marked
from tests.stages.uuid_draws import pair

KIND = 'stack frame'
SEED = 20261227
"""The fixed seed of every generated value in these tests."""

F = 'org.northwind.queue.Sender.runOnce(Sender.java:243)'
"""A made-up frame with a source line, written `<F>` in the lines below."""
F2 = 'a.B.c(B.java:2)'
"""A second made-up frame, written `<F2>`."""
U, _ = pair('stack frame marks')
"""A drawn uuid, written `<U>`."""
_RNG = random.Random(SEED)
R = f'org.northwind.queue.Sender.r{synth.random_string(_RNG, synth.ALNUM, 31)}(Sender.java:1)'
"""A frame-shaped random value, a random method name before a source line, written `<R>`."""
R2 = f'io.fabrikam.sync.Agent.k{synth.random_string(_RNG, synth.ALNUM, 35)}(Agent.kt:7)'
"""A second frame-shaped random value, written `<R2>`."""
G = f'q{synth.random_string(_RNG, synth.ALNUM, 23)}{F}'
"""A random value glued in front of a frame, which reads as the first part of its class name, written `<G>`."""
MAPPING = synth.make_hex(_RNG, 64)
DOLLAR = 'app//io.fabrikam.sync.Agent$Poller.run(Agent.java:1204)'
ESCAPED = 'x\\n\\tat <F>\\n\\tat <F2>'
"""A trace with JSON-escaped line breaks between its frames."""


def fill(template: str) -> str:
    for name, value in (('<F2>', F2), ('<F>', F), ('<U>', U), ('<R2>', R2), ('<R>', R), ('<G>', G), ('<M>', MAPPING)):
        template = template.replace(name, value)
    return template


def frames(text: str) -> list[str]:
    return [value for value, kind in marked(text) if kind == KIND]


TRACE = (
    'The worker stopped:\n```\njava.lang.IllegalStateException: queue closed\n'
    '\tat io.fabrikam.scope.Scopes.launch(Scopes.common.kt:28)\n'
    '\tat io.fabrikam.scope.Scopes.send-Q7xK2mP(Scopes.kt:88)\n'
    '\tat io.fabrikam.scope.Scopes.launch2(SourceFile:12)\n'
    '\tat io.fabrikam.scope.Scopes.launch2(r8-map-id-<M>:3)\n'
    '\tat java.lang.Thread.run(java.base@17.0.2/Thread.java:833)\n'
    '\tat app//io.fabrikam.scope.Scopes.send-Q7xK2mP(Scopes.common.kt:28)\n'
    '```'
)

MARKS = [
    ('at <F>', ['<F>']),
    (
        'java.lang.IllegalStateException: closed\n\tat <F>\n\tat java.base/java.lang.Thread.run(Thread.java:833)',
        ['<F>', 'java.base/java.lang.Thread.run(Thread.java:833)'],
    ),
    (f'at {DOLLAR}', [DOLLAR]),
    ('at java.lang.Thread.run(java.base@17.0.2/Thread.java:833)', ['java.lang.Thread.run(java.base@17.0.2/Thread.java:833)']),
    ('at a.b.c.d(SourceFile:12)', ['a.b.c.d(SourceFile:12)']),
    ('at io.fabrikam.app.Main.start(r8-map-id-3fa9:3)', ['io.fabrikam.app.Main.start(r8-map-id-3fa9:3)']),
    ('at io.fabrikam.flow.Channel.send-Q7xK2mP(Channel.kt:41)', ['io.fabrikam.flow.Channel.send-Q7xK2mP(Channel.kt:41)']),
    ('at io.fabrikam.scope.Scopes.launch(Scopes.common.kt:28)', ['io.fabrikam.scope.Scopes.launch(Scopes.common.kt:28)']),
    ('at org.northwind.Cart.<init>(Cart.java:9)', ['org.northwind.Cart.<init>(Cart.java:9)']),
    ('at org.контора.Склад.запуск(Склад.java:12)', ['org.контора.Склад.запуск(Склад.java:12)']),
    ('It failed in <F>.', ['<F>']),
    ('see <F>, then retry', ['<F>']),
    ('(at <F>)', ['<F>']),
    ('[<F>]', ['<F>']),
    ('<<F>>', ['<F>']),
    ('{<F>}', ['<F>']),
    ('the frame `<F>` failed', ['<F>']),
    ('at <R>', ['<R>']),
    ('\tat <R2>', ['<R2>']),
    ('token <F>', ['<F>']),
    ('at org.northwind.queue.Sender.runOnce(Sender.java)', []),
    ('at org.northwind.queue.Sender.flush(Native Method)', []),
    ('at org.northwind.queue.Sender.flush(Unknown Source)', []),
    ('at org.northwind.Gen.call(<generated>)', []),
    (f'"trace": "{ESCAPED}"', []),
    ('at App.Auth.Login(String password) in C:\\src\\App\\Auth.cs:line 57', []),
    ('at Library.Catalog.ShelfSync.<PushShelf>b__12_0(Exception ex)', []),
    ('import io.northwind.codec.http2.Http2FrameCodecBuilder;', []),
    ('trace:<F>', []),
    ('password=<F>', []),
    ('Authorization: Bearer <F>', []),
    ('secret = <F>', []),
    ('frame: <F>', []),
    ('{"frame": "<F>"}', []),
    ('SESSION_SECRET: <R>', []),
    ('at <U>/<F>', ['<U>/<F>']),
    ('at plugins/<U>@1.2/io.fabrikam.app.Main.run(Main.java:4)', ['plugins/<U>@1.2/io.fabrikam.app.Main.run(Main.java:4)']),
    ('at app//io.fabrikam.flow.Channel.send-<U>(Channel.kt:41)', ['app//io.fabrikam.flow.Channel.send-<U>(Channel.kt:41)']),
    ('at io.fabrikam.app.Main.run(mod-<U>@1.0/Main.java:5)', ['io.fabrikam.app.Main.run(mod-<U>@1.0/Main.java:5)']),
    ('at io.fabrikam.app.Main.run(<U>.kt:41)', ['io.fabrikam.app.Main.run(<U>.kt:41)']),
    ('frame: app//io.fabrikam.flow.Channel.send-<U>(Channel.kt:41)', []),
    ('secret = app//io.fabrikam.flow.Channel.send-<U>(Channel.kt:41)', []),
    ('saved uploads/<U>.png', []),
    ('at <F> wrote cache/<U>.bin', ['<F>']),
    ('[trace](<F>)', ['<F>']),
    ('[<F>](docs/trace.md)', ['<F>']),
    ('see https://ci.example.net/log (<F>)', ['<F>']),
    ('https://ci.example.net/log?frame=<F>', []),
    ('https://ci.example.net/log/<F>', []),
    ('password <F>', ['<F>']),
    ('the token is <F>', ['<F>']),
    ('the key <F> failed', ['<F>']),
    ('Bearer <F>', ['<F>']),
    ('token <R>', ['<R>']),
    (f'token {DOLLAR}', []),
    ('token: <F>', []),
    ('frame = <F>', []),
    ('frame=<F>', []),
    ('at <F>.close()', []),
    ('log(<F>)', []),
    ('<F>(x)', []),
    ('<F>!done', []),
    ('<F>:closed', []),
    ('at <F>...', []),
    ('failed in <F>))', []),
    ('"<F>."', []),
    ('**<F>**', []),
    ('<code><F></code>', []),
    ('(see <F>).', ['<F>']),
    ('failed in <F>)', ['<F>']),
    ('at <F>: closed', ['<F>']),
    ('at <F>; closed', ['<F>']),
    ('boom at <F>!', ['<F>']),
    ('"<F>"', ['<F>']),
    ("'<F>'", ['<F>']),
    ('- <F>', ['<F>']),
    ('thrown => <F>', ['<F>']),
    ('\tat <F> ~[app.jar:1.2.3]', ['<F>']),
    ('Caused by: java.io.IOException: at <F>', ['<F>']),
    ('| <F> | 3 |', ['<F>']),
    ('\tat <F>\n\t... 12 more', ['<F>']),
    ('[<F>, <F2>]', ['<F>', '<F2>']),
    ('frames:\n  - <F>\n  - <F2>', ['<F>', '<F2>']),
    ('"stack": ["<F>", "<F2>"]', ['<F>', '<F2>']),
    ('at <G>', ['<G>']),
    (ESCAPED, ['<F2>']),
    ('{"stack": "' + ESCAPED + '\\n"}', []),
    (
        TRACE,
        [
            'io.fabrikam.scope.Scopes.launch(Scopes.common.kt:28)',
            'io.fabrikam.scope.Scopes.send-Q7xK2mP(Scopes.kt:88)',
            'io.fabrikam.scope.Scopes.launch2(SourceFile:12)',
            'io.fabrikam.scope.Scopes.launch2(r8-map-id-<M>:3)',
            'java.lang.Thread.run(java.base@17.0.2/Thread.java:833)',
            'app//io.fabrikam.scope.Scopes.send-Q7xK2mP(Scopes.common.kt:28)',
        ],
    ),
]


@pytest.mark.parametrize(('template', 'expected'), MARKS)
def test_the_stack_frame_marks_are_the_whole_frames_with_a_source_line_outside_every_exclusion(
    template: str, expected: list[str]
) -> None:
    assert frames(fill(template)) == [fill(value) for value in expected]


def test_a_frame_that_holds_a_uuid_is_a_stack_frame_and_a_path_beside_it_keeps_its_joined_uuid_mark() -> None:
    held = fill('at app//io.fabrikam.flow.Channel.send-<U>(Channel.kt:41)')
    beside = fill('at <F> wrote cache/<U>.bin')

    assert marked(held) == [(held.removeprefix('at '), KIND)]
    assert marked(beside) == [(F, KIND), (fill('cache/<U>.bin'), 'joined uuid')]


def test_a_frame_shaped_random_value_is_marked_alone_and_unmarked_in_a_credential_position_or_assigned() -> None:
    assert frames(R) == [R]
    assert [frames(f'{head}{R}') for head in ('PASSWORD=', 'secret = ', 'Authorization: Bearer ')] == [[], [], []]

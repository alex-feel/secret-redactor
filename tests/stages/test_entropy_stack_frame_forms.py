"""Tests of the stack-frame forms the entropy rule leaves beside the plain frame.

The forms with a source line are a second dot in the file name, a dash inside the method name, the file names a code
shrinker writes, a JSON-escaped line break glued after the frame, and a module with its version inside the
parentheses. The forms without one are a file name with one dot, a word in angle brackets for generated code, and
the part before the blank of a `(Native Method)` or `(Unknown Source)` frame, which is left when the rest of that
tail follows it in the text.
"""

import random

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor.stages import Entropy
from secret_redactor.stages._harmless import is_harmless
from tests.stages.allowlist_marks import marked

RNG = random.Random(20261222)
HEAD = 'org.example.flowcontrol.internal.Scopes'
"""A made-up class name with its package parts."""


def rand(length: int) -> str:
    return synth.random_string(RNG, synth.ALNUM, length)


HEX64 = synth.make_hex(RNG, 64)
"""Sixty-four lowercase hexadecimal digits, as a code shrinker writes the id of its mapping."""


def found(text: str) -> list[str]:
    spans = Entropy().detect(text)
    assert all(span.kind == Kind.SECRET for span in spans)
    return [text[span.start : span.end] for span in spans]


def harmless(value: str) -> bool:
    return is_harmless(value, 0, len(value))


@pytest.mark.parametrize(
    ('frame', 'after'),
    [
        (f'{HEAD}.launch(Scopes.common.kt:28)', ''),
        (f'{HEAD}.launch(Scopes.concurrent.kt:5)', ''),
        (f'{HEAD}.launch(Scopes.jvm-main.kt:5)', ''),
        (f'{HEAD}.send-Q7xK2mP(Scopes.kt:88)', ''),
        (f'{HEAD}.-$$Nest$mrun(Scopes.java:12)', ''),
        (f'{HEAD}.send-Q7x-K2mP(Scopes.kt:88)', ''),
        (f'{HEAD}.launch2(SourceFile:12)', ''),
        (f'{HEAD}.launch2(r8-map-id-{HEX64}:3)', ''),
        (f'{HEAD}.launch2(Scopes.java:28)' + r'\n\tat', ' next'),
        (f'{HEAD}.launch2(Scopes.java:28)' + r'\r\n\tat', ' next'),
        (f'{HEAD}.launch2(Scopes.java:28)' + r'\n', ''),
        (f'{HEAD}.launch2(Scopes.java:28)' + r'\r\n', ''),
        ('java.base@17.0.2/java.lang.Thread.run(java.base@17.0.2/Thread.java:833)', ''),
        (f'{HEAD}.launch2(java.base@17.0.2/Scopes.java:833)', ''),
        (f'{HEAD}.launch2(app.core@1.4.0-rc1/Scopes.kt:9)', ''),
    ],
)
def test_a_frame_in_each_further_form_is_left(frame: str, after: str) -> None:
    assert found(f'at {frame}{after}') == []
    assert harmless(frame)


@pytest.mark.parametrize(
    'text',
    [
        '"' + f'{HEAD}.launch2(Scopes.java:28)' + r'\n\tat org.example.Next.run(Next.java:3)\n' + '"',
        r'"trace": "x\n\tat ' + f'{HEAD}.launch2(Scopes.java:28)' + r'\n",',
    ],
)
def test_frames_of_a_trace_in_a_json_string_are_left(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('frame', 'after'),
    [
        (f'{HEAD}.send-Q7xK2mP(Scopes.common.kt:28)', ''),
        (f'{HEAD}.send-Q7xK2mP(SourceFile:3)', ''),
        (f'{HEAD}.send-Q7xK2mP(java.base@17.0.2/Scopes.java:833)', ''),
        (f'{HEAD}.launch2(Scopes.common.kt:28)' + r'\n\tat', ' x'),
        (f'{HEAD}.launch2(r8-map-id-{HEX64}:3)' + r'\n', ''),
        (f'{HEAD}.launch2(java.base@17.0.2/Scopes.java:833)' + r'\n', ''),
        (f'{HEAD}.send-Q7xK2mP(Scopes.kt:88)' + r'\n', ''),
        (f'app//{HEAD}.send-Q7xK2mP(Scopes.common.kt:28)', ''),
    ],
)
def test_a_frame_that_joins_several_forms_is_left(frame: str, after: str) -> None:
    assert found(f'at {frame}{after}') == []
    assert harmless(frame)


@pytest.mark.parametrize(
    'text',
    [
        f'see ({HEAD}.send-Q7xK2mP(Scopes.common.kt:28)). next',
        f'`{HEAD}.launch2(SourceFile:12)`',
    ],
)
def test_a_frame_of_the_further_forms_in_brackets_or_backticks_is_left(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('value', 'after'),
    [
        (f'{HEAD}.launch2(r8-map-id-{HEX64})', ''),
        (f'{HEAD}.launch2(r8-map-id-{HEX64.upper()}:3)', ''),
        (f'{HEAD}.launch2(r8-map-id-{HEX64[:20]}xyz:3)', ''),
        (f'{HEAD}.launch2(Scopes.java:28)' + r'\n' + rand(12), ''),
    ],
)
def test_a_value_just_outside_the_further_forms_is_reported_whole(value: str, after: str) -> None:
    assert found(f'at {value}{after}') == [value]
    assert not harmless(value)


@pytest.mark.parametrize(
    ('value', 'after'),
    [
        (f'{HEAD}.launch(Scopes.a.b.kt:3)', ''),
        (f'{HEAD}.launch(Scopes.common.k2:28)', ''),
        (f'{HEAD}.launch(Scopes.common.:28)', ''),
        (f'{HEAD}.launch(Scopes..kt:28)', ''),
        (f'{HEAD}.launch2(Scopes.common.kt)', ''),
        (f'{HEAD}.send-(Scopes.kt:88)', ''),
        ('org.example-flow.Scopes.send2(Scopes.kt:88)', ''),
        (f'{HEAD}.launch2(SourceFile)', ''),
        (f'{HEAD}.launch2(Sourcefile:12)', ''),
        (f'{HEAD}.launch2(SOURCEFILE:12)', ''),
        (f'{HEAD}.launch2(r8-map-id-:3)', ''),
        (f'{HEAD}.launch2(SourceFile:12:4)', ''),
        (f'{HEAD}.launch2(Scopes.java:28)' + r'\n\t', ''),
        (f'{HEAD}.launch2(Scopes.java:28)' + r'\t', ''),
        (f'{HEAD}.launch2(Scopes.java:28)' + r'\n\n', ''),
        (f'{HEAD}.launch2(Scopes.java:28)' + r'\nat', ''),
        (f'{HEAD}.launch2(Scopes.java:28)' + r'\n\tat\n', ''),
        (f'{HEAD}.launch2(Scopes.java)' + r'\n', ''),
        (f'{HEAD}.launch2(java.base@17.0.2/Native', ' Method)'),
        (f'{HEAD}.launch2(java.base@17.0.2/Scopes.java)', ''),
        (f'{HEAD}.launch2(java.base@17.0.2/Scopes.java:-2)', ''),
        (f'{HEAD}.launch2(java.base/Scopes.java:833)', ''),
        (f'{HEAD}.launch2(java.base@17.0.2/Scopes.common.kt:833)', ''),
        (f'{HEAD}.launch2(java.base@17.0.2/SourceFile:3)', ''),
    ],
)
def test_a_value_just_outside_the_further_forms_glued_from_plain_parts_is_left(value: str, after: str) -> None:
    assert found(f'at {value}{after}') == []
    assert not harmless(value)


@pytest.mark.parametrize(
    'text',
    [
        f'at a.{rand(32)}.b(c.d.kt:1)',
        f'at a.{rand(12)}.{rand(12)}-{rand(12)}(a.kt:1)',
        f'at a.b.c-{rand(32)}(a.kt:1)',
        f'at a.b.{rand(32)}(SourceFile:1)',
        f'at a.b.c(r8-map-id-{HEX64}:1)',
        f'at a.{rand(32)}.b(c.java:1)' + r'\n',
        f'at a.{rand(32)}.b(m@1/c.java:1)',
        f'{rand(24)}{HEAD}.send-Q7xK2mP(Scopes.common.kt:28)',
    ],
)
def test_a_generated_value_written_in_a_further_form_is_left_by_the_rules(text: str) -> None:
    assert found(text) == []


def test_a_value_after_a_secret_word_is_still_found() -> None:
    value = rand(32)

    assert found(f'token {value}') == [value]


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (line, line)
        for line in (
            f'x.login({rand(32)})',
            f'x.call({rand(32)}:12)',
        )
    ]
    + [(f'at {frame}', frame) for frame in (f'{HEAD}.launch2(Scopes.java:28){rand(24)}',)],
)
def test_a_value_that_is_no_frame_or_has_characters_after_one_is_still_reported(text: str, value: str) -> None:
    assert found(text) == [value]


def test_the_allowlist_marks_nothing_of_a_frame_in_a_further_form() -> None:
    url = 'https://example.com/docs/a.html'
    text = f'at {HEAD}.send-Q7xK2mP(Scopes.common.kt:28) see {url}'

    assert [value for value, _ in marked(text)] == [url]


@pytest.mark.parametrize(
    'frame',
    [
        'org.example.queue.Sender2.runOnce(Sender2.java)',
        f'{HEAD}.launch2(Scopes.kt)',
        f'{HEAD}.send-Q7xK2mP(Scopes.kt)',
        f'app//{HEAD}.launch2(Scopes.kt)',
        f'{HEAD}.launch2(Scopes-jvm.kt)',
        f'{HEAD}.launch2(<generated>)',
        f'{HEAD}.launch2(<notebook>:4)',
        f'{HEAD}.launch2(<unknown>)',
        f'{HEAD}.launch2(<console>:12)',
        f'{HEAD}.launch2(<gen-code>)',
    ],
)
def test_a_frame_without_a_line_whose_file_has_one_dot_or_is_a_generated_word_is_left(frame: str) -> None:
    assert found(f'at {frame}') == []
    assert harmless(frame)


@pytest.mark.parametrize(
    ('head', 'tail'),
    [
        (f'{HEAD}.invoke0(Native', ' Method)'),
        (f'{HEAD}.invoke0(Native', ' method)'),
        ('java.base/jdk.internal.reflect.NativeMethodAccessorImpl.invoke0(Native', ' Method)'),
        (f'app//{HEAD}.send-Q7xK2mP(Native', ' Method)'),
        (f'loader/mod@1.2/{HEAD}.invoke0(Native', ' Method)'),
        (f'{HEAD}.launch2(Unknown', ' Source)'),
        (f'{HEAD}.launch2(Unknown', ' Source:8)'),
    ],
)
def test_the_part_before_the_blank_of_a_native_or_unknown_source_frame_is_left(head: str, tail: str) -> None:
    line = f'at {head}{tail}'
    start = len('at ')
    before = head.rindex('(')

    assert found(line) == []
    assert is_harmless(line, start, start + len(head))
    assert not harmless(head)
    assert not is_harmless(line, start, start + before)
    assert not is_harmless(line, start, start + len(head + tail))


@pytest.mark.parametrize(
    'text',
    [
        f'see ({HEAD}.invoke0(Native Method)). next',
        f'at {HEAD}.invoke0(Native Method)' + r'\n\tat next',
        r'"x\n\tat ' + f'{HEAD}.invoke0(Native Method)' + r'\n\tat ' + f'{HEAD}.launch2(Unknown Source)' + r'\n"',
    ],
)
def test_a_native_or_unknown_source_frame_is_left_whatever_follows_its_tail(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('value', 'after'),
    [
        (f'{HEAD}.invoke0(Native', ' METHOD)'),
        (f'{HEAD}.invoke0(Native', ' Methods)'),
        (f'{HEAD}.invoke0(Native', '  Method)'),
        (f'{HEAD}.invoke0(Native', ' Code)'),
        (f'{HEAD}.invoke0(Native', ' Method'),
        (f'{HEAD}.invoke0(native', ' Method)'),
        (f'{HEAD}.invoke0(Native)', ''),
        (f'{HEAD}.launch2(Unknown', ' Source:)'),
        (f'{HEAD}.launch2(Unknown', ' source)'),
        (f'{HEAD}.launch2(Unknown', ' Sources)'),
        (f'{HEAD}.launch2(Unknown', ' Source:8x)'),
        (f'{HEAD}.launch2(unknown', ' Source)'),
        (f'{HEAD}.launch2(Scopes.k2)', ''),
        (f'{HEAD}.launch2(Scopes.)', ''),
        (f'{HEAD}.launch2(<>)', ''),
        (f'{HEAD}.launch2(<a.b>)', ''),
        (f'{HEAD}.launch2(<generated>:)', ''),
        (f'{HEAD}.launch2(<generated>)' + r'\n', ''),
        (f'{HEAD}.launch2(<a', ' b>)'),
    ],
)
def test_a_value_just_outside_the_forms_without_a_line_glued_from_plain_parts_is_left(value: str, after: str) -> None:
    assert found(f'at {value}{after}') == []


@pytest.mark.parametrize(
    'text',
    [
        f'at a.b2.{rand(32)}(Native Method)',
        f'at a.{rand(32)}.b2(Unknown Source)',
        f'at a.{rand(32)}.b2(c.java)',
        f'at a.{rand(32)}.b2(<generated>)',
        f'client.loadKey2({rand(32)}.pem)',
        f'client.setToken2(<{rand(32)}>)',
        f'API_KEY=a.b2.{rand(32)}(Sender.java)',
        f'token a.b2.{rand(32)}(Native Method)',
    ],
)
def test_a_generated_value_written_in_a_form_without_a_line_is_left_by_the_rules(text: str) -> None:
    assert found(text) == []


def test_a_copy_of_a_native_frame_head_elsewhere_is_reported_alone() -> None:
    value = rand(32)
    head = f'a.{value}.invoke0(Native'
    text = f'at {head} Method)\nalso {head} code) here'

    spans = Entropy().detect(text)

    assert [(span.start, span.end) for span in spans] == [(text.rindex(head), text.rindex(head) + len(head))]

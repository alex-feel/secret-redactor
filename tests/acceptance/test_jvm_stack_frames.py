"""Acceptance tests of how the default rules read a stack frame as the JVM prints it, driven through the public API."""

import random
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import Entropy
from secret_redactor.stages import default_rules

SEED = 20261216
"""The fixed seed of every generated value in these tests."""

FRAME_LINE = '        at org.example.queue.Sender.runOnce(Sender.java:243)'
"""A frame line with a source line, indented as a stack trace prints it."""


def findings(text: str) -> list[tuple[str, str, tuple[str, ...]]]:
    redaction = Redactor(default_rules()).redact_with_findings(text)
    return [(text[f.start : f.end], f.kind, f.stages) for f in redaction.findings]


def test_a_frame_with_a_source_line_stays_as_written() -> None:
    redaction = Redactor(default_rules()).redact_with_findings(FRAME_LINE)

    assert redaction.findings == ()
    assert redaction.text == FRAME_LINE
    assert Entropy().detect(FRAME_LINE) == []


@pytest.mark.parametrize(
    'line',
    [
        'at com.example.Service.handle(Service.java:42)',
        'at java.base/java.lang.Thread.run(Thread.java:840)',
        'at app//org.example.web.Handler.handle(Handler.java:57)',
        'at org.example.JobRunner.lambda$run$0(JobRunner.java:77)',
        'at org.example.plugins.loader/reports@3.1/org.example.reports.Exporter.write(Exporter.java:118)',
        'at reports@3.1/org.example.reports.Exporter.write(Exporter.java:118)',
        'at InvoiceExportWorker.processBatch(InvoiceExportWorker.java:214)',
    ],
)
def test_each_printed_form_of_a_frame_with_a_source_line_stays_as_written(line: str) -> None:
    assert findings(line) == []


def test_a_fenced_trace_of_frames_in_every_printed_form_stays_as_written() -> None:
    text = (
        'The worker stopped:\n'
        '```\n'
        'java.lang.IllegalStateException: queue closed\n'
        '\tat com.example.Service.handle(Service.java:42)\n'
        '\tat java.base/java.lang.Thread.run(Thread.java:840)\n'
        '\tat app//org.example.web.Handler.handle(Handler.java:57)\n'
        '\tat org.example.JobRunner.lambda$run$0(JobRunner.java:77)\n'
        '```'
    )

    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert redaction.findings == ()
    assert redaction.text == text


@pytest.mark.model
def test_the_default_pipeline_leaves_a_frame_with_a_source_line_as_written(model_dir: Path) -> None:
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(FRAME_LINE)

    assert redaction.findings == ()
    assert redaction.text == FRAME_LINE


def test_a_generated_value_that_only_holds_a_frame_is_still_replaced_whole() -> None:
    rng = random.Random(SEED)
    head = synth.random_string(rng, synth.ALNUM, 16)
    tail = synth.random_string(rng, synth.ALNUM, 16)
    value = f'{head}org.example.queue.Sender.runOnce(Sender.java:243){tail}'
    text = f'value {value} end'

    assert findings(text) == [(value, Kind.SECRET, ('entropy',))]


HEAD = 'org.example.flowcontrol.internal.Scopes'
"""A made-up class name with its package parts."""


def line_less_trace() -> str:
    """Build a fenced trace that writes one frame of each form printed without a source line.

    Returns:
        The text of the trace, its fence closed with no line break after it.
    """
    frames = [
        'java.base/jdk.internal.reflect.NativeMethodAccessorImpl.invoke0(Native Method)',
        'org.example.queue.Sender2.runOnce(Unknown Source)',
        'org.example.queue.Sender2.runOnce(Sender2.java)',
        f'{HEAD}.launch2(<generated>)',
    ]
    return (
        'The worker stopped:\n'
        '```\n'
        'java.lang.IllegalStateException: queue closed\n' + ''.join(f'\tat {frame}\n' for frame in frames) + '```'
    )


def test_a_frame_without_a_line_number_stays_as_written() -> None:
    text = line_less_trace()
    redactor = Redactor(default_rules())

    redaction = redactor.redact_with_findings(text)

    assert redaction.findings == ()
    assert redaction.text == text
    assert redactor.redact(redaction.text) == text


def test_a_native_frame_with_another_word_after_its_blank_is_still_replaced() -> None:
    assert findings(f'at {HEAD}.invoke0(Native Code)') == [(f'{HEAD}.invoke0(Native', Kind.SECRET, ('entropy',))]


def test_a_generated_value_written_as_a_frame_without_a_line_stays_with_the_rules_alone() -> None:
    rng = random.Random(SEED + 3)
    texts = [
        f'at a.{synth.random_string(rng, synth.ALNUM, 32)}.b2(c.java)',
        f'client.setToken2(<{synth.random_string(rng, synth.ALNUM, 32)}>)',
        f'API_KEY=a.b2.{synth.random_string(rng, synth.ALNUM, 32)}(Sender.java)',
    ]
    redactor = Redactor(default_rules())

    assert [redactor.redact(text) for text in texts] == texts


def test_a_frame_shaped_value_without_a_line_in_a_credential_position_or_read_as_a_value_is_still_replaced() -> None:
    rng = random.Random(SEED + 4)
    redactor = Redactor(default_rules())
    password = f'PASSWORD=a.b.{synth.random_string(rng, synth.ALNUM, 32)}(Sender.java)'
    api_key = f'api_key: a.b2.{synth.random_string(rng, synth.ALNUM, 32)}(<generated>)'

    assert redactor.redact(password) == 'PASSWORD=[redacted password 1]'
    assert redactor.redact(api_key) == 'api_key: [redacted api key 1]'


def test_a_second_pass_replaces_the_head_of_a_native_frame_once_its_glued_tail_was_replaced() -> None:
    frames = [
        f'{HEAD}.invoke0(Native Method)',
        'org.example.queue.Sender2.runOnce(Sender2.java:62)',
        'org.example.queue.Main.main(Main.java:12)',
    ]
    glued = ','.join(frames)
    spaced = '[' + ', '.join(frames) + ']'
    redactor = Redactor(default_rules())

    first = redactor.redact(glued)

    assert first == f'{HEAD}.invoke0(Native [redacted secret 1])'
    assert redactor.redact(first) == '[redacted secret 2] [redacted secret 1])'
    assert redactor.redact(spaced) == spaced
    assert redactor.redact(redactor.redact(spaced)) == spaced


@pytest.mark.model
def test_the_default_pipeline_leaves_a_trace_of_frames_without_a_line_number_as_written(model_dir: Path) -> None:
    """The model reads a frame by what stands around it, so the frames are given inside a trace."""
    text = line_less_trace()

    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)

    assert redaction.findings == ()
    assert redaction.text == text


def further_forms_trace(*, with_shrinker_id: bool) -> str:
    """Build a fenced trace that writes one frame of each further form.

    Args:
        with_shrinker_id: Whether the trace holds the frame whose file is a code shrinker's mapping id.

    Returns:
        The text of the trace, its fence closed with no line break after it.
    """
    mapping_id = synth.make_hex(random.Random(SEED), 64)
    frames = [
        f'{HEAD}.launch(Scopes.common.kt:28)',
        f'{HEAD}.send-Q7xK2mP(Scopes.kt:88)',
        f'{HEAD}.launch2(SourceFile:12)',
        *([f'{HEAD}.launch2(r8-map-id-{mapping_id}:3)'] if with_shrinker_id else []),
        'java.lang.Thread.run(java.base@17.0.2/Thread.java:833)',
        f'app//{HEAD}.send-Q7xK2mP(Scopes.common.kt:28)',
    ]
    return (
        'The worker stopped:\n'
        '```\n'
        'java.lang.IllegalStateException: queue closed\n' + ''.join(f'\tat {frame}\n' for frame in frames) + '```'
    )


def test_a_fenced_trace_of_frames_in_the_further_forms_stays_as_written() -> None:
    text = further_forms_trace(with_shrinker_id=True)
    redactor = Redactor(default_rules())

    redaction = redactor.redact_with_findings(text)

    assert redaction.findings == ()
    assert redaction.text == text
    assert redactor.redact(redaction.text) == text


def test_a_trace_in_a_json_string_stays_as_written() -> None:
    text = (
        r'{"stack": "java.lang.IllegalStateException: queue closed\n'
        r'\tat org.example.queue.Sender.runOnce(Sender.java:243)\n'
        r'\tat org.example.queue.Main.main(Main.java:12)\n"}'
    )

    assert Redactor(default_rules()).redact(text) == text


@pytest.mark.parametrize(
    'value',
    [
        f'{HEAD}.launch2(SourceFile)',
        f'{HEAD}.send-(Scopes.kt:88)',
        f'{HEAD}.launch(Scopes.a.b.kt:3)',
        f'{HEAD}.launch2(Scopes.java:28)' + r'\n\t',
        f'{HEAD}.launch2(<a.b>)',
        f'{HEAD}.launch2(Scopes.k2)',
    ],
)
def test_a_value_just_outside_the_further_frame_forms_is_still_replaced(value: str) -> None:
    assert findings(f'at {value}') == [(value, Kind.SECRET, ('entropy',))]


def test_a_frame_shaped_value_under_a_secret_name_is_still_replaced() -> None:
    value = synth.random_string(random.Random(SEED + 1), synth.ALNUM, 32)

    assert Redactor(default_rules()).redact(f'PASSWORD=a.b.{value}(SourceFile:1)') == 'PASSWORD=[redacted password 1]'


def test_a_generated_value_written_as_a_frame_of_a_further_form_stays_with_the_rules_alone() -> None:
    rng = random.Random(SEED + 2)
    texts = [
        f'at a.b.{synth.random_string(rng, synth.ALNUM, 32)}(SourceFile:1)',
        f'at a.b.c-{synth.random_string(rng, synth.ALNUM, 32)}(a.kt:1)',
    ]

    assert [findings(text) for text in texts] == [[], []]


@pytest.mark.model
def test_the_default_pipeline_leaves_a_trace_of_frames_in_the_further_forms_as_written(model_dir: Path) -> None:
    """The model reads a frame by what stands around it, so the frames are given inside a trace."""
    text = further_forms_trace(with_shrinker_id=False)

    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)

    assert redaction.findings == ()
    assert redaction.text == text

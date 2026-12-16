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


def test_a_frame_without_a_line_number_is_still_replaced() -> None:
    frame = 'org.example.queue.Sender2.runOnce(Sender2.java)'
    text = f'at {frame}'

    assert findings(text) == [(frame, Kind.SECRET, ('entropy',))]

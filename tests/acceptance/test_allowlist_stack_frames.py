"""Acceptance tests of a model's finding on a stack frame vetoed by the built-in allowlist, through the public API."""

import random

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

F = 'org.northwind.queue.Sender.runOnce(Sender.java:243)'
"""A made-up frame with a source line."""
MAPPING = synth.make_hex(random.Random(20261227), 64)
TRACE_FRAMES = [
    'org.northwind.queue.Sender.runOnce(Sender.java:243)',
    'java.base/java.lang.Thread.run(Thread.java:833)',
    'app//io.fabrikam.sync.Agent$Poller.run(Agent.java:1204)',
    'io.fabrikam.scope.Scopes.launch(Scopes.common.kt:28)',
    'io.fabrikam.scope.Scopes.send-Q7xK2mP(Scopes.kt:88)',
    'io.fabrikam.scope.Scopes.launch2(SourceFile:12)',
    f'io.fabrikam.scope.Scopes.launch2(r8-map-id-{MAPPING}:3)',
    'java.lang.Thread.run(java.base@17.0.2/Thread.java:833)',
    'org.northwind.Cart.<init>(Cart.java:9)',
]
"""One frame of every printed form with a source line, the shrinker's mapping id included."""
TRACE = (
    'The worker stopped:\n```\njava.lang.IllegalStateException: queue closed\n'
    + ''.join(f'\tat {frame}\n' for frame in TRACE_FRAMES)
    + '```'
)


def vetoed(text: str, value: str) -> tuple[str, list[str]]:
    """Redact a text with a stand-in model finding on every occurrence of a value, vetoed by the allowlist.

    Returns:
        The redacted text and the text of each finding left.
    """
    model = FakeStage('model', values={value: Kind.SECRET})
    redaction = Redactor([veto(widen(model), by=Allowlist())]).redact_with_findings(text)
    return redaction.text, [text[finding.start : finding.end] for finding in redaction.findings]


@pytest.mark.parametrize(('text', 'value'), [(f'at {F}', F), *((TRACE, frame) for frame in TRACE_FRAMES), (f'<{F}>', F)])
def test_a_model_finding_on_a_frame_with_a_source_line_is_cut_and_the_text_comes_back_as_written(
    text: str, value: str
) -> None:
    assert vetoed(text, value) == (text, [])


ESCAPED = 'x\\n\\tat ' + F + '\\n\\tat a.B.c(B.java:2)'
LINE_LESS = 'org.northwind.queue.Sender.runOnce(Sender.java)'


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'at {LINE_LESS}', LINE_LESS),
        (ESCAPED, F),
        ('{"stack": "' + ESCAPED + '\\n"}', F),
        (f'secret = {F}', F),
        (f'password={F}', F),
    ],
)
def test_a_model_finding_stands_on_a_frame_without_a_line_glued_to_an_escape_assigned_or_in_a_credential_position(
    text: str, value: str
) -> None:
    redacted, left = vetoed(text, value)

    assert left
    assert value not in redacted


def test_a_trace_and_a_model_finding_on_its_frame_come_back_as_written_with_the_rules_on_both_passes() -> None:
    text = f'java.lang.IllegalStateException: closed\n\tat {F}'
    model = FakeStage('model', values={F: Kind.SECRET})
    redactor = Redactor([veto(widen(model), by=Allowlist()), *default_rules()])

    first = redactor.redact(text)

    assert first == text
    assert redactor.redact(first) == text

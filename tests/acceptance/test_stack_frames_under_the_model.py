"""Acceptance test of the default pipeline with its model on a trace of stack frames with a source line."""

import random
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Redactor

HEAD = 'io.fabrikam.scope.Scopes'
"""A made-up class name with its package parts."""


@pytest.mark.model
def test_the_default_pipeline_leaves_a_trace_of_frames_in_the_further_forms_with_the_shrinker_id_as_written(
    model_dir: Path,
) -> None:
    """The model reads a frame by what stands around it, so the frames are given inside a trace."""
    mapping_id = synth.make_hex(random.Random(20261227), 64)
    frames = [
        f'{HEAD}.launch(Scopes.common.kt:28)',
        f'{HEAD}.send-Q7xK2mP(Scopes.kt:88)',
        f'{HEAD}.launch2(SourceFile:12)',
        f'{HEAD}.launch2(r8-map-id-{mapping_id}:3)',
        'java.lang.Thread.run(java.base@17.0.2/Thread.java:833)',
        f'app//{HEAD}.send-Q7xK2mP(Scopes.common.kt:28)',
    ]
    text = (
        'The worker stopped:\n```\njava.lang.IllegalStateException: queue closed\n'
        + ''.join(f'\tat {frame}\n' for frame in frames)
        + '```'
    )

    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)

    assert redaction.findings == ()
    assert redaction.text == text

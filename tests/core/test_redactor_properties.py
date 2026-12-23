"""Property tests of the redactor over random texts and stages that return random spans."""

import random
import re

import pytest
from hypothesis import example
from hypothesis import given
from hypothesis import strategies as st

from secret_redactor._combine import veto
from secret_redactor._combine import widen
from secret_redactor._redactor import Redactor
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.errors import StageError
from tests.helpers import FakeStage
from tests.helpers import check_redaction

CARRIER = 'abcxyz 019-=:/.@,'
"""Characters of the text around placeholders and planted values: lowercase, digits and punctuation."""

KINDS = st.sampled_from([*Kind, 'acme key'])
EXISTING = st.builds(
    lambda kind, n: f'[redacted {kind} {n}]', st.sampled_from(['password', 'token', 'secret', 'foo']), st.integers(1, 12)
)
TEXTS = st.lists(st.one_of(st.text(CARRIER, min_size=1, max_size=12), EXISTING), max_size=8).map(''.join)
PLANTED = st.text('QWERTYUIOPLKJHGFDSAZXCVBNM', min_size=6, max_size=10)
"""Planted secrets: uppercase only, so no carrier text, placeholder, stage name or type name holds one."""


@st.composite
def texts_with_spans(draw: st.DrawFn) -> tuple[str, list[Span]]:
    text = draw(TEXTS.filter(bool))
    bounds = st.tuples(st.integers(0, len(text) - 1), st.integers(1, len(text)))
    pairs = draw(st.lists(bounds.filter(lambda pair: pair[0] < pair[1]), max_size=6))
    return text, [Span(start, end, draw(KINDS)) for start, end in pairs]


@given(texts_with_spans(), st.integers(1, 6))
@example(('-a-', [Span(0, 1, Kind.PASSWORD)]), 1)
@example(('0:0', [Span(0, 1, Kind.PASSWORD), Span(0, 2, Kind.PASSWORD)]), 1)
def test_a_hostile_stage_never_breaks_the_invariants(case: tuple[str, list[Span]], min_repeat_length: int) -> None:
    text, spans = case
    redactor = Redactor([FakeStage('hostile', spans=spans)], min_repeat_length=min_repeat_length)

    check_redaction(text, redactor.redact_with_findings(text), min_repeat_length=min_repeat_length)


@given(texts_with_spans(), st.randoms(use_true_random=False))
def test_the_order_of_a_stages_spans_never_changes_the_output(case: tuple[str, list[Span]], rng: random.Random) -> None:
    text, spans = case
    shuffled = list(spans)
    rng.shuffle(shuffled)

    first = Redactor([FakeStage('s', spans=spans)]).redact_with_findings(text)
    second = Redactor([FakeStage('s', spans=shuffled)]).redact_with_findings(text)

    assert first == second


@given(texts_with_spans(), texts_with_spans())
def test_widened_and_vetoed_steps_keep_the_invariants(model: tuple[str, list[Span]], other: tuple[str, list[Span]]) -> None:
    text, spans = model
    allow_spans = [span for span in other[1] if span.end <= len(text)]
    redactor = Redactor([veto(widen(FakeStage('model', spans=spans)), by=FakeStage('allow', spans=allow_spans))])

    redaction = redactor.redact_with_findings(text)

    check_redaction(text, redaction)
    vetoed = {offset for span in allow_spans for offset in range(span.start, span.end)}
    for finding in redaction.findings:
        if finding.stages:
            assert vetoed.isdisjoint(range(finding.start, finding.end))


@given(st.lists(PLANTED, min_size=1, max_size=4, unique=True), st.lists(st.text(CARRIER, max_size=10), min_size=5, max_size=5))
def test_no_result_or_error_shows_a_planted_secret(planted: list[str], fillers: list[str]) -> None:
    text = ''.join(filler + ' ' + value + ' ' for filler, value in zip(fillers, planted, strict=False))
    finds_all = FakeStage('rules', values=dict.fromkeys(planted, Kind.PASSWORD))
    redaction = Redactor([finds_all]).redact_with_findings(text)
    shown = [repr(redaction), str(redaction), repr(redaction.findings)]
    for value in planted:
        with pytest.raises(StageError) as raised:
            Redactor([FakeStage('broken', error=RuntimeError(f'failed on {value}'))]).redact(text)
        shown += [repr(raised.value), str(raised.value)]

    for value in planted:
        assert all(re.search(re.escape(value), item) is None for item in shown)

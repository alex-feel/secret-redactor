"""A state machine that builds random step trees from a pool of fake stages and checks every redaction."""

import re

from hypothesis import settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine
from hypothesis.stateful import invariant
from hypothesis.stateful import rule

from secret_redactor._combine import Step
from secret_redactor._combine import confirm
from secret_redactor._combine import veto
from secret_redactor._combine import widen
from secret_redactor._redactor import Redactor
from secret_redactor._types import Kind
from secret_redactor._types import Span
from tests.helpers import FakeStage
from tests.helpers import check_redaction


def pattern_stage(name: str, pattern: str, kind: str, *, veto_only: bool = False, first_only: bool = False) -> FakeStage:
    compiled = re.compile(pattern)

    def find(text: str) -> list[Span]:
        spans = [Span(m.start(), m.end(), kind) for m in compiled.finditer(text) if m.start() < m.end()]
        return spans[:1] if first_only else spans

    return FakeStage(name, find=find, veto_only=veto_only)


FINDERS = (
    pattern_stage('words', r'[a-z]{3,}', Kind.SECRET),
    pattern_stage('digits', r'[0-9]+', Kind.TOKEN),
    pattern_stage('pairs', r'[a-z]+=[^ ]+', Kind.PASSWORD),
    pattern_stage('everything', r'(?s).+', Kind.SECRET),
    pattern_stage('custom', r'x[a-z0-9]+', 'acme key'),
    pattern_stage('first-word', r'[a-z]{4,}', Kind.PASSWORD, first_only=True),
)
VETOERS = (
    pattern_stage('allow-hex', r'[0-9a-f]{4,}', Kind.SECRET, veto_only=True),
    pattern_stage('allow-dots', r'[^ ]*\.[^ ]*', Kind.SECRET, veto_only=True),
)
EXISTING = st.builds(
    lambda kind, n: f'[redacted {kind} {n}]', st.sampled_from(['password', 'token', 'acme key']), st.integers(1, 9)
)
WORDS = st.sampled_from(['abcd', 'xabcd', 'abcd7', 'cafe', 'f00d'])
"""Short words that recur, so the texts hold copies of found values, glued and free."""

TEXTS = st.lists(st.one_of(st.text('abcfxyz 0179=:/.@-', min_size=1, max_size=10), EXISTING, WORDS), max_size=8).map(' '.join)


class PipelineMachine(RuleBasedStateMachine):
    """Grows a pipeline one step at a time and redacts a changing text with it."""

    def __init__(self) -> None:
        super().__init__()
        self.steps: list[Step] = []
        self.text = 'abcd xy=f0a1 at [redacted token 2] xabcd abcd7 key x9z.17 abcd'
        self.min_repeat_length = 4

    @rule(stage=st.sampled_from(FINDERS))
    def add_stage(self, stage: FakeStage) -> None:
        self.steps.append(stage)

    @rule(stage=st.sampled_from(FINDERS))
    def add_widened_stage(self, stage: FakeStage) -> None:
        self.steps.append(widen(stage))

    @rule(by=st.sampled_from(VETOERS))
    def veto_the_last_step(self, by: FakeStage) -> None:
        if self.steps:
            self.steps[-1] = veto(self.steps[-1], by=by)

    @rule(by=st.sampled_from(FINDERS + VETOERS))
    def confirm_the_last_step(self, by: FakeStage) -> None:
        if self.steps:
            self.steps[-1] = confirm(self.steps[-1], by=by)

    @rule()
    def widen_the_last_step(self) -> None:
        if self.steps:
            self.steps[-1] = widen(self.steps[-1])

    @rule(text=TEXTS)
    def set_text(self, text: str) -> None:
        self.text = text

    @rule(value=st.integers(1, 6))
    def set_min_repeat_length(self, value: int) -> None:
        self.min_repeat_length = value

    @invariant()
    def every_redaction_keeps_the_invariants(self) -> None:
        if not self.steps:
            return
        redactor = Redactor(self.steps, min_repeat_length=self.min_repeat_length)
        redaction = redactor.redact_with_findings(self.text)
        check_redaction(self.text, redaction, min_repeat_length=self.min_repeat_length)
        assert redactor.find(self.text) == redaction.findings
        assert redactor.redact(self.text) == redaction.text


PipelineMachine.TestCase.settings = settings(max_examples=150, stateful_step_count=20, deadline=None)
TestPipelineMachine = PipelineMachine.TestCase

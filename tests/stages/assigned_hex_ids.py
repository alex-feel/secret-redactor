"""How the assigned-hex-id tests build their ids and read the allowlist's marks."""

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from tests.helpers import FakeStage
from tests.stages.allowlist_marks import hex_value
from tests.stages.allowlist_marks import marked_characters

ID32 = hex_value(51, 32)
ID40 = hex_value(52, 40)
ID64 = hex_value(53, 64)
VALUES = pytest.mark.parametrize(
    'value',
    [ID32, ID40, ID64, ID32.upper(), ID40.upper(), ID64.upper()],
    ids=['32', '40', '64', 'uppercase 32', 'uppercase 40', 'uppercase 64'],
)


def challenge_url(value: str) -> str:
    return f'https://app.example.com/.well-known/site-challenge/{value}'


def assigned_at(text: str, head: str, value: str) -> int:
    """Return where the value written right after a head, such as `site-challenge=`, starts in a text."""
    return text.index(head + value) + len(head)


def marks_at(text: str, start: int, length: int, stage: Allowlist | None = None) -> list[tuple[str, str]]:
    """Return what the allowlist marks over the characters from a start, as text and kind."""
    end = start + length
    return [
        (text[span.start : span.end], span.kind)
        for span in (stage or Allowlist()).detect(text)
        if span.start < end and start < span.end
    ]


def unmarked_at(text: str, start: int, length: int, stage: Allowlist | None = None) -> bool:
    return marked_characters(text, stage or Allowlist()).isdisjoint(range(start, start + length))


def all_marked_at(text: str, start: int, length: int, stage: Allowlist | None = None) -> bool:
    return set(range(start, start + length)) <= marked_characters(text, stage or Allowlist())


def vetoed(text: str, start: int, end: int) -> tuple[str, list[tuple[int, str]]]:
    model = FakeStage('model', spans=[Span(start, end, Kind.SECRET)])
    redaction = Redactor([veto(widen(model), by=Allowlist())]).redact_with_findings(text)
    return redaction.text, [(finding.start, text[finding.start : finding.end]) for finding in redaction.findings]

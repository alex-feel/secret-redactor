"""The ONNX Runtime route to the default model finds the same generated secrets as the default route.

The two routes run the same weights. The default route's package adjusts span edges in its native
code (it widens spans to whole words and grapheme clusters and leaves emoji out), while the ONNX route
decodes the model's tags as they are, so the comparison helper lists every span whose edges differ.
A secret counts as found by a route when one of the route's spans shares at least one character with
it.
"""

import random
from collections.abc import Iterable
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Finding
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import Stage
from secret_redactor import widen
from secret_redactor.stages import NewmeanStage
from secret_redactor.stages import builtin_token_shapes

SEED = 20261208


@dataclass(frozen=True)
class EdgeDifference:
    """The spans of one text that only one of two routes reported, as `(start, end)` pairs.

    Attributes:
        text: The index of the text among those compared.
        only_first: The spans only the first route reported.
        only_second: The spans only the second route reported.
    """

    text: int
    only_first: tuple[tuple[int, int], ...]
    only_second: tuple[tuple[int, int], ...]


def edge_differences(first: Stage, second: Stage, texts: Sequence[str]) -> list[EdgeDifference]:
    """List, text by text, every span one route reports and the other does not report with the same edges.

    Returns:
        One entry per text whose spans differ, in text order.
    """
    differences = []
    for index, text in enumerate(texts):
        first_spans = {(span.start, span.end) for span in first.detect(text)}
        second_spans = {(span.start, span.end) for span in second.detect(text)}
        if first_spans != second_spans:
            differences.append(
                EdgeDifference(index, tuple(sorted(first_spans - second_spans)), tuple(sorted(second_spans - first_spans)))
            )
    return differences


def generated_cases(rng: random.Random) -> list[synth.Placed]:
    """Make short texts that each hold one generated secret: passwords, human passwords, tokens, URL credentials.

    Returns:
        The texts with the place of the secret in each.
    """
    shapes = builtin_token_shapes()
    cases = [placed('the staging password is ', synth.make_password(rng), ', rotate it') for _ in range(8)]
    cases.extend(placed('my password is ', synth.make_human_password(rng), ' now') for _ in range(4))
    cases.extend(placed('use the token ', synth.make_token(rng.choice(shapes), rng), ' for the job') for _ in range(8))
    for _ in range(4):
        url = synth.make_credential_url(rng, synth.make_password(rng))
        head = 'connect to '
        cases.append(synth.Placed(head + url.text, len(head) + url.start, len(head) + url.end))
    return cases


def edge_cases(rng: random.Random) -> list[synth.Placed]:
    """Make short texts where the span edges of the two routes can part.

    Each holds one generated password glued to the word before or after it, followed by an emoji with a
    skin-tone modifier, or followed by a letter with a combining mark.

    Returns:
        The texts with the place of the password in each.
    """
    cases = []
    for _ in range(3):
        cases.append(placed('the staging password is', synth.make_password(rng), ' rotate it'))
        cases.append(placed('the staging password is ', synth.make_password(rng), 'rotate it now'))
        cases.append(placed('the staging password is ', synth.make_password(rng), '\U0001f44d\U0001f3fd thanks'))
        cases.append(placed('the staging password is ', synth.make_password(rng), 'e\u0301 thanks'))
    return cases


def placed(head: str, secret: str, tail: str) -> synth.Placed:
    return synth.Placed(head + secret + tail, len(head), len(head) + len(secret))


def found(spans: Iterable[Span], case: synth.Placed) -> bool:
    return any(span.start < case.end and case.start < span.end for span in spans)


def overlaps_any(span: tuple[int, int], others: Iterable[tuple[int, int]]) -> bool:
    return any(span[0] < end and start < span[1] for start, end in others)


def extents(findings: Iterable[Finding]) -> list[tuple[int, int, str]]:
    return [(finding.start, finding.end, finding.kind) for finding in findings]


class FixedSpans:
    """A stage that reports a fixed list of spans for each text."""

    def __init__(self, name: str, spans: dict[str, list[Span]]) -> None:
        self.name = name
        self._spans = spans

    def detect(self, text: str, /) -> list[Span]:
        return self._spans[text]


def test_edge_differences_lists_each_span_only_one_route_reports() -> None:
    texts = ['same edges', 'other edges', 'one route only']
    first_spans: dict[str, list[Span]] = {
        texts[0]: [Span(0, 4, Kind.SECRET)],
        texts[1]: [Span(0, 5, Kind.SECRET)],
        texts[2]: [],
    }
    first = FixedSpans('first', first_spans)
    second_spans = {
        texts[0]: [Span(0, 4, Kind.TOKEN)],
        texts[1]: [Span(1, 5, Kind.SECRET), Span(6, 9, Kind.SECRET)],
        texts[2]: [Span(4, 9, Kind.SECRET)],
    }
    second = FixedSpans('second', second_spans)

    assert edge_differences(first, second, texts) == [
        EdgeDifference(1, ((0, 5),), ((1, 5), (6, 9))),
        EdgeDifference(2, (), ((4, 9),)),
    ]
    assert edge_differences(first, first, texts) == []


@pytest.mark.model
@pytest.mark.onnx
def test_onnx_route_finds_the_default_models_secrets(model_dir: Path) -> None:
    from secret_redactor.stages.onnx import OnnxTokenClassifier

    rng = random.Random(SEED)
    cases = generated_cases(rng) + edge_cases(rng)
    texts = [case.text for case in cases]
    with NewmeanStage(model_dir) as default_route, OnnxTokenClassifier.newmean(model_dir) as onnx_route:
        default_spans = [default_route.detect(text) for text in texts]
        onnx_spans = [onnx_route.detect(text) for text in texts]
        differences = edge_differences(default_route, onnx_route, texts)

    found_by_default = [found(spans, case) for spans, case in zip(default_spans, cases, strict=True)]
    found_by_onnx = [found(spans, case) for spans, case in zip(onnx_spans, cases, strict=True)]
    assert found_by_onnx == found_by_default
    assert sum(found_by_default) > len(cases) // 2
    for difference in differences:
        default_edges = [(span.start, span.end) for span in default_spans[difference.text]]
        onnx_edges = [(span.start, span.end) for span in onnx_spans[difference.text]]
        assert all(overlaps_any(span, onnx_edges) for span in difference.only_first)
        assert all(overlaps_any(span, default_edges) for span in difference.only_second)


@pytest.mark.model
@pytest.mark.onnx
def test_both_routes_report_the_same_findings_once_widened(model_dir: Path) -> None:
    from secret_redactor.stages.onnx import OnnxTokenClassifier

    rng = random.Random(SEED)
    texts = [case.text for case in generated_cases(rng) + edge_cases(rng)]
    with NewmeanStage(model_dir) as default_route, OnnxTokenClassifier.newmean(model_dir) as onnx_route:
        widened_default = Redactor([widen(default_route)])
        widened_onnx = Redactor([widen(onnx_route)])
        default_findings = [extents(widened_default.find(text)) for text in texts]
        onnx_findings = [extents(widened_onnx.find(text)) for text in texts]
        bare_differences = edge_differences(default_route, onnx_route, texts)

    assert bare_differences
    assert onnx_findings == default_findings
    assert sum(1 for findings in default_findings if findings) > len(texts) // 2

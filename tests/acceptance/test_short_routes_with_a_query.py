"""Acceptance tests of a short route with a query: read piece by piece, its code value replaced alone."""

from pathlib import Path

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import default_rules
from tests.stages.route_values import PART_A
from tests.stages.route_values import RANDOM_24
from tests.stages.route_values import RANDOM_28
from tests.stages.route_values import UUID_VALUE

HARMLESS_LINE = 'Open `/api/items?filter=active&page=2&sort=name12` once.'
"""A documented short route with a harmless query."""


def findings(text: str) -> list[tuple[str, str, tuple[str, ...]]]:
    redaction = Redactor(default_rules()).redact_with_findings(text)
    return [(text[finding.start : finding.end], finding.kind, finding.stages) for finding in redaction.findings]


def redact(text: str) -> str:
    return Redactor(default_rules()).redact(text)


def test_a_harmless_short_route_with_a_query_comes_back_as_written() -> None:
    text = 'Call `GET /api/items?filter=active&page=2&sort=name12` to list them.'

    assert findings(text) == []
    assert redact(text) == text
    assert redact(redact(text)) == text


def test_a_code_value_is_replaced_alone() -> None:
    once = redact(f'Open /api/callback?code={PART_A}&state=xyz once.')

    assert once == 'Open /api/callback?code=[redacted secret 1]&state=xyz once.'
    assert redact(once) == once


def test_each_reported_value_gets_a_placeholder_of_its_own() -> None:
    once = redact(f'Open `/api/callback?code={PART_A}&sig={RANDOM_24}` once.')

    assert once == 'Open `/api/callback?code=[redacted secret 1]&sig=[redacted secret 2]` once.'
    assert redact(once) == once


def test_a_value_under_a_secret_name_keeps_its_route_visible() -> None:
    text = f'Open `/api/session?api_key={RANDOM_28}` once.'

    assert findings(text) == [(RANDOM_28, Kind.API_KEY, ('key-values', 'keywords', 'entropy'))]
    assert '/api/session?api_key=' in redact(text)


@pytest.mark.parametrize(
    'text',
    [f'Open /api/callback?code={UUID_VALUE} once.', f'Open `/api/callback?state={PART_A}` once.'],
    ids=['uuid under code', 'state'],
)
def test_a_value_the_rules_leave_comes_back_as_written(text: str) -> None:
    assert findings(text) == []
    assert redact(text) == text


def test_a_first_segment_alone_before_a_query_is_scored_whole() -> None:
    route = f'/callback?code={PART_A}'

    assert findings(f'Open `{route}` once.') == [(route, Kind.SECRET, ('entropy',))]


@pytest.mark.model
def test_the_default_pipeline_leaves_a_harmless_short_route_as_written(model_dir: Path) -> None:
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(HARMLESS_LINE)
        again = redactor.redact(redaction.text)

    assert redaction.findings == ()
    assert redaction.text == HARMLESS_LINE
    assert again == HARMLESS_LINE

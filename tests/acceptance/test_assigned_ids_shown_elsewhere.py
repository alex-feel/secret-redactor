"""Acceptance tests of a hex id assigned to a plain name that the same text shows in a URL, through the public API."""

import random
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import default_rules

SEED = 31


def challenge_page(
    name: str = 'site-challenge',
    *,
    other_id_in_the_url: bool = False,
    line: str = '{assignment}',
    fence: str = 'text',
) -> tuple[str, str]:
    """Return a page that serves a verification file at a URL ending in a 64-digit id and gives its body, and the id.

    The body is the assignment `name=id` written into `line` in place of `{assignment}`, in a fence of the given language.
    """
    rng = random.Random(SEED)
    value = synth.make_hex(rng, 64)
    shown = synth.make_hex(rng, 64) if other_id_in_the_url else value
    body = line.replace('{assignment}', f'{name}={value}')
    text = (
        'To verify the site, serve a file at\n'
        f'https://app.example.com/.well-known/site-challenge/{shown}\n'
        'with this body:\n\n'
        f'```{fence}\n{body}\n```\n'
    )
    return text, value


INSIDE_ANOTHER_VALUE = pytest.mark.parametrize(
    ('line', 'fence'),
    [('Response body: {assignment}', 'text'), ('{"status": 200, "body": "{assignment}"}', 'json')],
    ids=['after a label', 'in a json field'],
)


def covers_the_assigned_value(text: str, name: str, value: str, redactor: Redactor) -> bool:
    start = text.index(f'{name}={value}') + len(name) + 1
    findings = redactor.redact_with_findings(text).findings
    return any(finding.start <= start and start + len(value) <= finding.end for finding in findings)


def test_the_rules_alone_report_nothing_on_the_page() -> None:
    text, _ = challenge_page()

    assert Redactor(default_rules()).redact_with_findings(text).findings == ()


@pytest.mark.model
def test_the_default_pipeline_leaves_the_page_as_written(model_dir: Path) -> None:
    text, _ = challenge_page()
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)

    assert redaction.findings == ()
    assert redaction.text == text


@INSIDE_ANOTHER_VALUE
def test_the_rules_alone_report_nothing_on_a_page_with_the_assignment_inside_another_value(line: str, fence: str) -> None:
    text, _ = challenge_page(line=line, fence=fence)

    assert Redactor(default_rules()).redact_with_findings(text).findings == ()


@pytest.mark.model
@INSIDE_ANOTHER_VALUE
def test_the_default_pipeline_leaves_a_page_with_the_assignment_inside_another_value_as_written(
    model_dir: Path, line: str, fence: str
) -> None:
    text, _ = challenge_page(line=line, fence=fence)
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)
        second = redactor.redact(redaction.text)

    assert redaction.findings == ()
    assert redaction.text == text
    assert second == redaction.text


@pytest.mark.model
def test_the_default_pipeline_replaces_the_assigned_id_when_the_url_shows_another(model_dir: Path) -> None:
    text, value = challenge_page(other_id_in_the_url=True)
    with Redactor.default(model_dir) as redactor:
        assert covers_the_assigned_value(text, 'site-challenge', value, redactor)


@pytest.mark.model
def test_the_default_pipeline_replaces_the_id_under_a_name_that_names_a_password(model_dir: Path) -> None:
    text, value = challenge_page('db-password')
    with Redactor.default(model_dir) as redactor:
        assert covers_the_assigned_value(text, 'db-password', value, redactor)

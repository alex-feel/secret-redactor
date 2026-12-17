"""Acceptance tests of a marker a tool leaves in an HTML comment, `<!-- label:id -->`, through the public API."""

import random
import string
from collections.abc import Callable
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import KeyValues
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage


def commit_comment(label: str, seed: int) -> tuple[str, str]:
    """Return a commit link line, a blank line and a marker comment with a 32-digit id, and the id."""
    rng = random.Random(seed)
    commit = synth.make_hex(rng, 40)
    value = synth.make_hex(rng, 32)
    return f'Built from: [{commit}](https://git.example.com/team/app/commit/{commit})\n\n<!-- {label}:{value} -->', value


def details_comment(label: str, seed: int) -> tuple[str, str]:
    """Return a `<details>` block, a blank line and a marker comment with a 64-digit id, and the id."""
    value = synth.make_hex(random.Random(seed), 64)
    block = '<details>\n<summary>Build notes</summary>\n\nThe cache was warm.\n\n</details>'
    return f'{block}\n\n<!-- {label}:{value} -->', value


@pytest.mark.parametrize('length', [32, 64])
def test_the_rules_alone_report_nothing_in_a_marker_comment(length: int) -> None:
    value = synth.make_hex(random.Random(length), length)
    text = f'<!-- review-state:{value} -->'

    assert Redactor(default_rules()).redact_with_findings(text).findings == ()


def test_the_rules_alone_report_the_value_under_a_label_that_names_a_password() -> None:
    value = synth.make_hex(random.Random(3), 32)
    text = f'<!-- db-password:{value} -->'

    findings = Redactor(default_rules()).redact_with_findings(text).findings

    assert [text[finding.start : finding.end] for finding in findings] == [value]


def random_label(seed: int) -> str:
    rng = random.Random(seed)
    return '-'.join(''.join(rng.choice(string.ascii_lowercase) for _ in range(rng.randint(9, 20))) for _ in range(2))


SEED = 1
FORMS = pytest.mark.parametrize(
    'form', [commit_comment, details_comment], ids=['after a commit link', 'after a details block']
)


def vetoed_label(text: str, label: str) -> tuple[str, list[str]]:
    """Return the text and the findings left when a model finding on a label goes through a veto by the allowlist."""
    start = text.index(f'{label}:')
    model = FakeStage('model', spans=[Span(start, start + len(label), Kind.SECRET)])
    redaction = Redactor([veto(widen(model), by=Allowlist())]).redact_with_findings(text)
    return redaction.text, [text[finding.start : finding.end] for finding in redaction.findings]


@FORMS
def test_a_model_finding_on_the_label_is_cut(form: Callable[[str, int], tuple[str, str]]) -> None:
    text, _ = form('review-state', 21)

    assert Redactor(default_rules()).redact_with_findings(text).findings == ()
    assert vetoed_label(text, 'review-state') == (text, [])


@FORMS
def test_a_model_finding_on_a_label_that_names_a_secret_stands(form: Callable[[str, int], tuple[str, str]]) -> None:
    text, _ = form('vault-pass', 21)

    assert Redactor(default_rules()).redact_with_findings(text).findings == ()
    assert vetoed_label(text, 'vault-pass') == (text.replace('vault-pass:', '[redacted secret 1]:'), ['vault-pass'])


@pytest.mark.model
@FORMS
def test_the_default_pipeline_leaves_a_marker_comment_as_written(
    model_dir: Path, form: Callable[[str, int], tuple[str, str]]
) -> None:
    text, _ = form('review-state', 21)
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)

    assert redaction.findings == ()
    assert redaction.text == text


@pytest.mark.model
def test_the_default_pipeline_leaves_a_marker_comment_with_a_random_label_as_written(model_dir: Path) -> None:
    label = random_label(SEED)
    text, _ = details_comment(label, SEED)
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)
        second = redactor.redact_with_findings(redaction.text)

    assert KeyValues().name_kind(label) is None
    assert Redactor(default_rules()).redact_with_findings(text).findings == ()
    assert redaction.findings == ()
    assert redaction.text == text
    assert second.text == redaction.text


@pytest.mark.model
@pytest.mark.parametrize('label', ['vault-pass', 'db-password'])
def test_the_default_pipeline_still_redacts_the_value_under_a_label_that_names_a_secret(model_dir: Path, label: str) -> None:
    text, value = commit_comment(label, 21)
    start = text.index(value)
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)

    assert any(finding.start <= start and start + len(value) <= finding.end for finding in redaction.findings)
    assert value not in redaction.text

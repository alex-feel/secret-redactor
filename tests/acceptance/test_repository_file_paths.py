"""Acceptance tests of repository file paths with one short lowercase part, left as written through the public API."""

import random
import re
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

MIRROR = 'alpha/delta/q7z-overrides/settings.json'
ARTICLE = (
    'The defaults live in `alpha/delta/q7z-overrides/settings.json`. The second cluster reads'
    ' `charlie/delta/q7z-overrides/settings.json`, and the staging overlay is `alpha/delta/overlays-stg/xy58b-3.json`;'
    ' the preview job reads all three (`qa/rh8ubx31/worker-builds-to-preview.json`).'
    ' Edit [`alpha/delta/q7z-overrides/settings.json`](alpha/delta/q7z-overrides/settings.json) first, then'
    ' [`charlie/delta/q7z-overrides/settings.json`]'
    '(https://git.example.com/ops/infra/-/blob/main/charlie/delta/q7z-overrides/settings.json), and rerun the job.'
)
"""A made-up article paragraph that writes each path in inline code, in parentheses and as a link label and target."""

STILL_SCORED = [
    'alpha/delta/q7z9q7z9q-overrides/settings.json',
    'qa/Rh8ubx31/worker-builds-to-preview.json',
    'qa/rh8ubx31/q7z-builds-to-preview.json',
    'qa/rh8ubx31/worker-builds-to-preview.mp4',
    'qa/rh8ubx31/worker-builds-to-preview.js2',
    'qa/rh8ubx31/worker-builds-to-preview.json:12:5',
]
"""Made-up paths outside the bounds: a long or capitalized part, two odd parts, a digit in the extension, a line and column."""

PLAIN_PART = re.compile(r'[^\W\d_]+\d*|\d+')


def rules() -> Redactor:
    return Redactor(default_rules())


def odd_value() -> str:
    rng = random.Random(20261218)
    while PLAIN_PART.fullmatch(value := synth.random_string(rng, synth.LOWER_ALNUM, 8)):
        pass
    return value


def test_the_rules_leave_an_article_with_repository_paths_as_written() -> None:
    redacted = rules().redact(ARTICLE)

    assert redacted == ARTICLE
    assert rules().redact(redacted) == redacted


def test_the_rules_still_replace_paths_outside_the_bounds() -> None:
    text = ' '.join(f'See `{path}` now.' for path in STILL_SCORED)
    expected = ' '.join(f'See `[redacted secret {number}]` now.' for number in range(1, len(STILL_SCORED) + 1))

    redacted = rules().redact(text)

    assert redacted == expected
    assert rules().redact(redacted) == redacted


def test_the_rules_leave_a_random_short_part_of_such_a_path_and_replace_one_with_a_capital() -> None:
    value = odd_value()
    capital = next(index for index, character in enumerate(value) if character.isalpha())
    capitalized = value[:capital] + value[capital].upper() + value[capital + 1 :]
    text = f'see `vault/backups/{value}/payments-db.sql.gz` now'

    assert rules().redact(text) == text
    assert rules().redact(text.replace(value, capitalized)) == 'see `[redacted secret 1]` now'


def model_with_veto() -> Redactor:
    model = FakeStage('model', values={MIRROR: Kind.SECRET})
    return Redactor([veto(widen(model), by=Allowlist()), *default_rules()])


def test_a_model_finding_on_such_a_path_in_inline_code_stands() -> None:
    assert model_with_veto().redact(f'see `{MIRROR}` here') == 'see `[redacted secret 1]` here'


def test_a_model_finding_on_such_a_path_as_a_reference_definition_target_is_cut() -> None:
    text = f'[notes]: {MIRROR}'

    assert model_with_veto().redact(text) == text


@pytest.mark.model
def test_the_default_pipeline_leaves_an_article_with_repository_paths_as_written(model_dir: Path) -> None:
    with Redactor.default(model_dir) as redactor:
        redacted = redactor.redact(ARTICLE)
        second = redactor.redact(redacted)

    assert redacted == ARTICLE
    assert second == redacted

"""Acceptance tests of a usage count under a token-count name and a commit id in a link label, through the public API."""

import random
import re
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import default_steps
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

RNG = random.Random(20261224)
ID = synth.make_hex(RNG, 40)
SECRET = synth.make_hex(RNG, 32)
OTHER = synth.make_hex(RNG, 40)
PASSWORD = synth.random_string(RNG, synth.ALNUM, 12)
REPO = 'https://git.example.com/team/app'


def digits(length: int) -> str:
    return str(RNG.randint(1, 9)) + ''.join(RNG.choice('0123456789') for _ in range(length - 1))


SIX = digits(6)
FOUR = digits(4)
JSON_USAGE = f'{{"usage": {{"prompt_tokens": {digits(4)}, "completion_tokens": {digits(3)}, "total_tokens": {digits(4)}}}}}'
YAML_USAGE = f'usage:\n  input_tokens: {digits(4)}\n  output_tokens: {digits(3)}'
COMMITS = f'- [{ID[:7]}]({REPO}/commit/{ID}) fix totals\n- [{OTHER[:7]}]({REPO}/commit/{OTHER}) bump version'
RUN = re.compile(r'(?<![0-9A-Za-z])(?:[0-9]+|[0-9a-fA-F]{7,})(?![0-9A-Za-z])')
"""What the stand-in model reports: every run of digits and every run of 7 or more hex digits no letter or digit touches."""


def runs(text: str) -> list[Span]:
    return [Span(match.start(), match.end(), Kind.SECRET) for match in RUN.finditer(text)]


def two_passes(redactor: Redactor, text: str) -> tuple[str, str]:
    first = redactor.redact(text)
    return first, redactor.redact(first)


def stand_in() -> Redactor:
    return Redactor(default_steps(FakeStage('model', find=runs)))


@pytest.mark.parametrize('text', [JSON_USAGE, YAML_USAGE, COMMITS])
def test_the_rules_leave_usage_blocks_and_a_commit_list_as_written(text: str) -> None:
    assert two_passes(Redactor(default_rules()), text) == (text, text)


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'{{"token": "{SIX}"}}', '{"token": "[redacted token 1]"}'),
        (f'{{"otpToken": {SIX}}}', '{"otpToken": [redacted token 1]'),
        (f'"totalTokenCount": {FOUR}}}}}', '"totalTokenCount": [redacted token 1]'),
        (f'tokenLimit: {SIX}', 'tokenLimit: [redacted token 1]'),
    ],
)
def test_the_rules_keep_replacing_a_number_under_a_name_that_names_a_secret(text: str, expected: str) -> None:
    assert two_passes(Redactor(default_rules()), text) == (expected, expected)


@pytest.mark.parametrize('text', [JSON_USAGE, YAML_USAGE, f'MAX_TOKENS={digits(4)}', COMMITS])
def test_a_model_finding_on_a_usage_count_or_a_commit_label_is_cut(text: str) -> None:
    assert two_passes(stand_in(), text) == (text, text)


def test_a_count_glued_into_one_piece_with_its_name_inside_a_call_keeps_todays_output() -> None:
    text = f'client.create(max_tokens={FOUR}, model=m)'

    assert two_passes(stand_in(), text) == ('[redacted secret 1] model=m)', '[redacted secret 1] model=m)')


@pytest.mark.parametrize(
    'text',
    [f'accessTokens: {FOUR}', f'Reset with [{SECRET[:12]}](https://app.example.com/reset-password/{SECRET}).'],
)
def test_the_stated_cost_a_numeric_credential_or_a_label_copying_a_secret_head_comes_back_as_written(text: str) -> None:
    assert two_passes(stand_in(), text) == (text, text)


def test_a_bare_copy_of_the_label_digits_in_prose_replaces_the_label_too() -> None:
    text = f'Commit {ID[:7]} fixed it, see [{ID[:7]}]({REPO}/commit/{ID}).'
    expected = f'Commit [redacted secret 1] fixed it, see [[redacted secret 1]]({REPO}/commit/{ID}).'

    assert two_passes(stand_in(), text) == (expected, expected)


def test_a_label_before_a_target_with_a_password_ahead_of_the_id_is_replaced_on_the_second_pass() -> None:
    text = f'[{ID[:12]}](https://deploy:{PASSWORD}@git.example.com/c/{ID})'

    first, second = two_passes(stand_in(), text)

    assert first == f'[{ID[:12]}](https://deploy:[redacted password 1]@git.example.com/c/{ID})'
    assert second == f'[[redacted secret 1]](https://deploy:[redacted password 1]@git.example.com/c/{ID})'


def test_a_label_whose_id_a_rule_replaces_as_a_copy_is_replaced_on_the_second_pass() -> None:
    text = f'token: {ID}\nSee [{ID[:12]}]({REPO}/commit/{ID}).'

    first, second = two_passes(stand_in(), text)

    assert first == f'token: [redacted token 1]\nSee [{ID[:12]}]({REPO}/commit/[redacted token 1]).'
    assert second == f'token: [redacted token 1]\nSee [[redacted secret 1]]({REPO}/commit/[redacted token 1]).'


MODEL_ID = ''.join(random.Random(20261222).choice('0123456789abcdef') for _ in range(40))
"""A commit id drawn as the first 40 hex digits of a generator seeded with 20261222."""


@pytest.mark.model
@pytest.mark.parametrize(
    ('text', 'kept'),
    [
        (
            '"usage": {"inputTokens": 245113, "outputTokens": 1210, "totalTokens": 246323}',
            ['245113', '1210', '246323'],
        ),
        (f'([{MODEL_ID}]({REPO}/-/tree/{MODEL_ID}))', [f'[{MODEL_ID}]']),
    ],
)
def test_the_default_pipeline_leaves_usage_counts_and_a_commit_label_as_written(
    model_dir: Path, text: str, kept: list[str]
) -> None:
    with Redactor.default(model_dir) as redactor:
        first, second = two_passes(redactor, text)

    assert all(part in first for part in kept), first
    assert second == first

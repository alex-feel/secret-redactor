"""Acceptance tests of a usage count under a token-count name and a commit id in a link label, through the public API."""

import inspect
import random
import re
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import default_steps
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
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


BOUNDS_RNG = random.Random(20261227)
"""The generator of the values the tests of the two bounds draw, apart from the one the tests above draw from."""


def bound_digits(length: int) -> str:
    return str(BOUNDS_RNG.randint(1, 9)) + ''.join(BOUNDS_RNG.choice('0123456789') for _ in range(length - 1))


FIVE = bound_digits(5)
THIRTEEN = bound_digits(13)
DECIMAL_ID = bound_digits(6) + synth.make_hex(BOUNDS_RNG, 34)
"""A commit id whose first six hex digits are decimal, so the stand-in model reports a label of those six."""


def commit_link(label: str, identifier: str = ID) -> str:
    return f'Fixed in [{label}]({REPO}/commit/{identifier}).'


def with_set_bounds() -> Redactor:
    stage = Allowlist(max_token_count_length=4, min_hex_label_length=8)
    return Redactor([veto(widen(FakeStage('model', find=runs)), by=stage), *default_rules()])


@pytest.mark.parametrize('text', [f'max_tokens: {digits(4)}', commit_link(ID[:8])])
def test_an_allowlist_with_set_bounds_leaves_a_count_and_a_label_within_them_as_written(text: str) -> None:
    assert with_set_bounds().redact(text) == text


@pytest.mark.parametrize(('text', 'value'), [(f'max_tokens: {FIVE}', FIVE), (commit_link(ID[:7]), f'[{ID[:7]}]')])
def test_an_allowlist_with_set_bounds_lets_a_model_finding_beyond_them_stand(text: str, value: str) -> None:
    assert value not in with_set_bounds().redact(text)


@pytest.mark.parametrize(
    'text',
    [f'max_tokens: {digits(4)}', commit_link(ID[:8]), f'max_tokens: {FIVE}', commit_link(ID[:7]), f'max_tokens: {digits(12)}'],
)
def test_the_default_steps_keep_todays_bounds_for_what_they_mark(text: str) -> None:
    assert stand_in().redact(text) == text


@pytest.mark.parametrize(
    ('text', 'value'),
    [(f'max_tokens: {THIRTEEN}', THIRTEEN), (commit_link(DECIMAL_ID[:6], DECIMAL_ID), f'[{DECIMAL_ID[:6]}]')],
)
def test_the_default_steps_keep_todays_bounds_for_what_they_leave_unmarked(text: str, value: str) -> None:
    assert value not in stand_in().redact(text)


def allowlist_settings() -> list[str]:
    """Return the names of the bullets under **Settings.** of the section "Allowlist" of the rules page."""
    page = (Path(__file__).parents[2] / 'docs' / 'rules.md').read_text(encoding='utf-8')
    section = page.split('\n## Allowlist\n', 1)[1].split('\n## ', 1)[0]
    settings_list = section.split('**Settings.**', 1)[1]
    return re.findall(r'^- `([a-z_]+)`', settings_list, re.MULTILINE)


def test_the_documented_settings_of_the_allowlist_are_its_keyword_parameters_with_their_defaults() -> None:
    parameters = {
        name: parameter
        for name, parameter in inspect.signature(Allowlist.__init__).parameters.items()
        if parameter.kind is inspect.Parameter.KEYWORD_ONLY
    }
    page = (Path(__file__).parents[2] / 'docs' / 'rules.md').read_text(encoding='utf-8')

    assert {'max_token_count_length', 'min_hex_label_length'} <= set(parameters)
    assert sorted(allowlist_settings()) == sorted(parameters)
    for name, parameter in parameters.items():
        if isinstance(parameter.default, int) and not isinstance(parameter.default, bool):
            assert f'- `{name}`, default {parameter.default}:' in page, name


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

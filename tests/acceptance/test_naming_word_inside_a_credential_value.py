"""Acceptance tests of a naming word inside a credential value, which names nothing after it, through the public API."""

import random
from collections.abc import Callable
from collections.abc import Sequence
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import ConfigurationError
from secret_redactor import Redactor
from secret_redactor import Step
from secret_redactor import confirm
from secret_redactor import default_steps
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import default_rules
from tests.helpers import CountingFakeStage
from tests.helpers import FakeStage

SECRET = 'sec' + 'ret'
TOKEN = 'tok' + 'en'
MY_SECRET = 'my-' + SECRET
MY_TOKEN = 'my-' + TOKEN
OPS_TOKEN = 'ops-' + TOKEN
TEAM_TOKEN = 'team-' + TOKEN
OLD_TOKEN = 'old-' + TOKEN
OLD_SECRET = 'old-' + SECRET
LETTERED = 'ab12-' + SECRET + '-9x'
OTHER_LETTERED = 'zz41-' + SECRET + '-k7'
LONG_TOKEN = 'my-' + TOKEN + '-12'
HEX = synth.make_hex(random.Random(1), 32)

API_KEY_1 = '[redacted api key 1]'
TOKEN_1 = '[redacted token 1]'
TOKEN_2 = '[redacted token 2]'
SECRET_1 = '[redacted secret 1]'


def drawn(seed: int) -> str:
    """Draw a 16-character random value of letters and digits from a fixed seed.

    Returns:
        The first drawn value that holds at least one letter and one digit.
    """
    rng = random.Random(seed)
    while True:
        value = synth.make_password(rng, 16, alphabet=synth.ALNUM)
        if any(character.isdigit() for character in value) and any(character.isalpha() for character in value):
            return value


RANDOM = {number: drawn(100 + number) for number in range(1, 7)}

HEADER = f'Send a `POST` with `X-API-Key: {MY_SECRET}`, `Content-Type: application/json`, `Accept: application/json`.'
BEARER_THEN_FLAG = (
    f'Call with `Authorization: Bearer {OPS_TOKEN}`.\nThen pass `--auth {OPS_TOKEN}` and `read/write` to the tool.'
)
BEARER_THEN_OPTION = (
    f'Use `Authorization: Bearer {TEAM_TOKEN}` here.\nThe flag `-t {TEAM_TOKEN}` sets `repo/admin` for the job.'
)
JSON_VALUE = f'Send `X-API-Key: {LETTERED}` first.\nThen `{{"value": "{LETTERED}"}}`, `Content-Type: application/json` follow.'
JSON_PAIR = (
    f'Header `X-API-Key: {OTHER_LETTERED}` is set.\n'
    f'Payload `{{"k": "{OTHER_LETTERED}"}}`, `{{"Accept": "application/json"}}` sent.'
)
TEXTS = {
    'header value': HEADER,
    'flag after a bearer value': BEARER_THEN_FLAG,
    'option after a bearer value': BEARER_THEN_OPTION,
    'json value after a header value': JSON_VALUE,
    'json pair after a header value': JSON_PAIR,
}
REPLACED_VALUES = {
    'header value': (MY_SECRET, API_KEY_1),
    'flag after a bearer value': (OPS_TOKEN, TOKEN_1),
    'option after a bearer value': (TEAM_TOKEN, TOKEN_1),
    'json value after a header value': (LETTERED, API_KEY_1),
    'json pair after a header value': (OTHER_LETTERED, API_KEY_1),
}
HARMLESS = {
    'header value': None,
    'flag after a bearer value': ('`read/write`', f'`{TOKEN_2}`'),
    'option after a bearer value': ('`repo/admin`', f'`{TOKEN_2}`'),
    'json value after a header value': ('`Content-Type: application/json`', f'`Content-Type: {SECRET_1}`'),
    'json pair after a header value': ('"application/json"', f'"{SECRET_1}"'),
}


def written(name: str, *, copies: bool, harmless: bool) -> str:
    """Build the expected first output of a text from its input.

    Args:
        name: The text's key in `TEXTS`.
        copies: Whether the later occurrence of the credential value is replaced too.
        harmless: Whether the value after the naming word inside the credential value is replaced.

    Returns:
        The text with the credential value, and as asked its copy and the harmless value, replaced.
    """
    value, placeholder = REPLACED_VALUES[name]
    text = TEXTS[name].replace(value, placeholder, -1 if copies else 1)
    pair = HARMLESS[name]
    if harmless and pair is not None:
        text = text.replace(*pair)
    return text


@pytest.mark.parametrize(
    'name', ['header value', 'flag after a bearer value', 'json value after a header value', 'json pair after a header value']
)
def test_the_default_rules_keep_the_value_after_a_naming_word_inside_a_credential_value(name: str) -> None:
    assert Redactor(default_rules()).redact(TEXTS[name]) == written(name, copies=True, harmless=False)


COST = {
    'assigned password': (f'password={OLD_TOKEN} {RANDOM[1]}', RANDOM[1]),
    'bearer value': (f'Authorization: Bearer {OPS_TOKEN} {RANDOM[2]}', RANDOM[2]),
    'other assigned password': (f'password={MY_TOKEN} {RANDOM[4]}', RANDOM[4]),
    'later occurrence': (
        f'Use `Authorization: Bearer {OPS_TOKEN}` today.\nThe old `{OPS_TOKEN}` `{RANDOM[5]}` pair is gone.',
        RANDOM[5],
    ),
}


@pytest.mark.parametrize(('text', 'value'), COST.values(), ids=COST.keys())
def test_a_secret_right_after_such_a_credential_value_is_no_longer_found_by_the_rules(text: str, value: str) -> None:
    assert value in Redactor(default_rules()).redact(text)


def test_a_password_alone_in_a_code_span_after_such_an_option_is_found_by_the_lone_password_rule() -> None:
    """The option names a password before the second span, whose whole content has the password shape."""
    text = f'`--password={OLD_SECRET}` `{RANDOM[3]}`'

    findings = Redactor(default_rules()).redact_with_findings(text).findings

    assert [finding.stages for finding in findings if text[finding.start : finding.end] == RANDOM[3]] == [('lone-passwords',)]


def test_a_secret_after_a_value_that_holds_its_naming_word_alone_stays_found_by_another_rule() -> None:
    text = f'password={OLD_TOKEN} is set.\nRotate {OLD_TOKEN}: {RANDOM[6]} now.'
    findings = Redactor(default_rules()).redact_with_findings(text).findings
    assert [finding.stages for finding in findings if text[finding.start : finding.end] == RANDOM[6]] == [('key-values',)]


def test_a_model_finding_after_a_credential_value_stands_through_the_allowlist() -> None:
    text = f'Authorization: Bearer {OPS_TOKEN} {HEX}'
    model = FakeStage('model', values={HEX: 'secret'})
    findings = Redactor([veto(widen(model), by=Allowlist()), *default_rules()]).redact_with_findings(text).findings
    assert [finding.stages for finding in findings if text[finding.start : finding.end] == HEX] == [('model',)]


# a second pass


@pytest.mark.parametrize('setting', [4, 12, 16])
@pytest.mark.parametrize('name', TEXTS)
def test_a_second_pass_changes_nothing_when_the_rules_share_the_redactors_repeat_length(name: str, setting: int) -> None:
    redactor = Redactor(default_rules(min_repeat_length=setting), min_repeat_length=setting)
    short = len(REPLACED_VALUES[name][0]) < setting
    first = redactor.redact(TEXTS[name])

    assert first == written(name, copies=not short, harmless=short)
    assert redactor.redact(first) == first


@pytest.mark.parametrize('stage_setting', [12, 16])
@pytest.mark.parametrize('name', TEXTS)
def test_a_second_pass_changes_nothing_when_the_rules_count_longer_copies_than_the_redactor(
    name: str, stage_setting: int
) -> None:
    redactor = Redactor(default_rules(min_repeat_length=stage_setting), min_repeat_length=4)
    short = len(REPLACED_VALUES[name][0]) < stage_setting
    first = redactor.redact(TEXTS[name])

    assert first == written(name, copies=True, harmless=short)
    assert redactor.redact(first) == first


def test_the_lengths_of_the_credential_values_place_them_where_the_settings_differ() -> None:
    lengths = {name: len(value) for name, (value, _) in REPLACED_VALUES.items()}
    assert lengths == {
        'header value': 9,
        'flag after a bearer value': 9,
        'option after a bearer value': 10,
        'json value after a header value': 14,
        'json pair after a header value': 14,
    }


@pytest.mark.parametrize('setting', [12, 16])
def test_the_rules_with_the_default_repeat_length_are_refused_by_a_redactor_set_higher(setting: int) -> None:
    with pytest.raises(ConfigurationError, match=r"stage 'keywords'.*min_repeat_length"):
        Redactor(default_rules(), min_repeat_length=setting)


def test_the_rules_with_the_default_repeat_length_are_stable_at_the_default() -> None:
    redactor = Redactor(default_rules(), min_repeat_length=4)
    for text in TEXTS.values():
        first = redactor.redact(text)
        assert redactor.redact(first) == first


def test_a_value_replaced_only_inside_a_longer_finding_is_replaced_at_its_copy_and_a_second_pass_changes_nothing() -> None:
    text = f'AUTH_TOKEN="Authorization: Bearer {LONG_TOKEN}"\nthen {LONG_TOKEN} `repo/admin` ok'
    redactor = Redactor(default_rules())
    first = redactor.redact(text)

    assert first == f'AUTH_TOKEN="{TOKEN_1}"\nthen {TOKEN_2} `repo/admin` ok'
    assert redactor.redact(first) == first


def test_a_value_with_an_edge_mark_inside_a_longer_finding_lets_a_second_pass_replace_the_value_after_its_copy() -> None:
    value = LONG_TOKEN + '_'
    text = f'AUTH_TOKEN="Authorization: Bearer {value}"\nthen {value} `repo/admin` ok'
    redactor = Redactor(default_rules())
    first = redactor.redact(text)

    assert '`repo/admin`' in first
    assert f'`{TOKEN_2}`' in redactor.redact(first)


def test_a_value_no_stage_reports_alone_in_a_longer_finding_lets_a_second_pass_replace_the_value_after_its_copy() -> None:
    text = f'AUTH_TOKEN="Authorization: Bearer {LONG_TOKEN}"\nthen {LONG_TOKEN} `repo/admin` ok'
    redactor = Redactor([KeyValues(), Keywords()])
    first = redactor.redact(text)

    assert first == f'AUTH_TOKEN="{TOKEN_1}"\nthen {LONG_TOKEN} `repo/admin` ok'
    assert redactor.redact(first) == f'AUTH_TOKEN="{TOKEN_1}"\nthen {LONG_TOKEN} `{TOKEN_2}` ok'


# the refusal


@pytest.mark.parametrize(
    'build',
    [
        lambda: [Keywords()],
        lambda: [widen(Keywords())],
        lambda: [veto(FakeStage('model'), by=Keywords())],
        lambda: [confirm(FakeStage('model'), by=Keywords())],
    ],
    ids=['alone', 'inside widen', 'by of a veto', 'by of a confirm'],
)
def test_a_redactor_refuses_a_keyword_stage_set_lower_than_itself(build: Callable[[], Sequence[Step]]) -> None:
    with pytest.raises(ConfigurationError, match=r"stage 'keywords'.*min_repeat_length"):
        Redactor(build(), min_repeat_length=5)


@pytest.mark.parametrize(('stage_setting', 'setting'), [(5, 5), (6, 5), (4, 2)])
def test_a_redactor_accepts_a_keyword_stage_set_equal_or_higher(stage_setting: int, setting: int) -> None:
    Redactor([Keywords(min_repeat_length=stage_setting)], min_repeat_length=setting)


@pytest.mark.parametrize('setting', [1, 4, 12])
def test_a_redactor_accepts_a_stage_without_a_repeat_length_at_every_setting(setting: int) -> None:
    Redactor([FakeStage('rule')], min_repeat_length=setting)


def test_a_redactor_reads_the_repeat_length_of_a_stage_of_its_callers_own() -> None:
    with pytest.raises(ConfigurationError, match=r"stage 'own'.*min_repeat_length"):
        Redactor([CountingFakeStage('own', 3)], min_repeat_length=4)
    Redactor([CountingFakeStage('own', 4)], min_repeat_length=4)


def test_the_default_rules_and_steps_given_the_redactors_repeat_length_are_built() -> None:
    Redactor(default_rules(min_repeat_length=12), min_repeat_length=12)
    Redactor(default_steps(FakeStage('model'), min_repeat_length=12), min_repeat_length=12)


# the default pipeline


@pytest.mark.model
@pytest.mark.parametrize(
    ('name', 'harmless'),
    [('header value', '`Content-Type: application/json`'), ('flag after a bearer value', '`read/write`')],
)
def test_the_default_pipeline_keeps_the_value_after_a_naming_word_inside_a_credential_value(
    model_dir: Path, name: str, harmless: str
) -> None:
    with Redactor.default(model_dir) as redactor:
        redacted = redactor.redact(TEXTS[name])

    assert harmless in redacted
    assert REPLACED_VALUES[name][0] not in redacted


@pytest.mark.model
def test_the_default_pipeline_replaces_a_hex_secret_after_a_bearer_value_through_the_model(model_dir: Path) -> None:
    text = f'Authorization: Bearer {OPS_TOKEN} {HEX}'
    with Redactor.default(model_dir) as redactor:
        findings = redactor.redact_with_findings(text).findings

    [finding] = [finding for finding in findings if finding.start <= text.index(HEX) and text.index(HEX) + 32 <= finding.end]
    assert 'newmean' in finding.stages

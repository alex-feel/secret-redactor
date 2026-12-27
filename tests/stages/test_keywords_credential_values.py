"""Tests of the stop of a naming word's search at the end of a credential value that holds the word."""

import os
import random
import subprocess
import sys
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import ConfigurationError
from secret_redactor import default_steps
from secret_redactor.stages import Keywords
from secret_redactor.stages import default_rules
from secret_redactor.stages._credential_values import CredentialValues
from secret_redactor.stages._naming_values import NamingValues
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._own_names import under_own_name
from secret_redactor.stages._password_option_clients import DEFAULT_PASSWORD_OPTION_CLIENTS
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView
from secret_redactor.stages._written_forms import builtin_written_forms
from tests.helpers import FakeStage
from tests.stages.allowlist_marks import marked

ROOT = Path(__file__).resolve().parents[2]

SECRET = 'sec' + 'ret'
TOKEN = 'tok' + 'en'
MY_SECRET = 'my-' + SECRET
MY_TOKEN = 'my-' + TOKEN
ABC_TOKEN = 'abc-' + TOKEN
OPS_TOKEN = 'ops-' + TOKEN
TEAM_TOKEN = 'team-' + TOKEN
AB_TOKEN = 'ab-' + TOKEN
BLUE_SECRET = 'blue-' + SECRET
LETTERED = 'ab12-' + SECRET + '-9x'
OTHER_LETTERED = 'zz41-' + SECRET + '-k7'
CLIENT_VALUE = 'x-' + SECRET + '-a1'


def drawn(seed: int, length: int) -> str:
    """Draw a random value of letters and digits from a fixed seed.

    Returns:
        The first drawn value that holds at least one letter and one digit.
    """
    rng = random.Random(seed)
    while True:
        value = synth.make_password(rng, length, alphabet=synth.ALNUM)
        if any(character.isdigit() for character in value) and any(character.isalpha() for character in value):
            return value


RANDOM = drawn(31, 16)
SHORT_RANDOM = drawn(37, 12)
HEX = synth.make_hex(random.Random(1), 32)


def found(text: str, stage: Keywords | None = None) -> list[str]:
    return [text[span.start : span.end] for span in (stage or Keywords()).detect(text)]


def test_the_drawn_values_hold_a_letter_a_digit_and_no_naming_word() -> None:
    naming = NamingValues(NamingWords.builtin(), max_gap=40, min_length=8, forms=builtin_written_forms())._naming
    assert naming is not None
    assert naming.search(LETTERED) is not None
    for value in (RANDOM, SHORT_RANDOM):
        assert any(character.isdigit() for character in value)
        assert any(character.isalpha() for character in value)
        assert naming.search(value) is None


HEADER_LINE = f'Send a `POST` with `X-API-Key: {MY_SECRET}`, `Content-Type: image/svg+xml`, `Accept: image/svg+xml`.'

BOUNDED_INSIDE_A_POSITION = {
    'header value': HEADER_LINE,
    'auth token header': f'Header `X-Auth-Token: {ABC_TOKEN}`, then `Content-Type: image/svg+xml`.',
    'bearer value': f'Send `Authorization: Bearer {MY_TOKEN}`, then `Content-Type: image/svg+xml`.',
    'json header': f'Send `{{"X-API-Key": "{MY_SECRET}"}}`, `{{"Accept": "image/svg+xml"}}` with it.',
    'table cell': f'| Header | `X-API-Key: {MY_SECRET}` | `image/svg+xml` |',
    'whole word value': 'Send `X-API-Key: passphrase`, `Content-Type: image/svg+xml` with it.',
    'url password': f'Clone https://admin:{MY_SECRET}@example.com/repo.git and use `Content-Type: image/svg+xml`.',
    'url query value': f'Open https://example.com/cb?access_token={MY_TOKEN} and `Content-Type: image/svg+xml`.',
    'curl user password': (f'Run `curl -u admin:{MY_SECRET} https://example.com/v1`, `Content-Type: image/svg+xml`.'),
    'braced stand-in': HEADER_LINE.replace(MY_SECRET, '{{' + TOKEN + '}}'),
    'angled stand-in': HEADER_LINE.replace(MY_SECRET, '<api_key>'),
    'bearer stand-in': 'Send `Authorization: Bearer {{' + TOKEN + '}}` and `Accept: image/svg+xml`.',
}


@pytest.mark.parametrize('text', BOUNDED_INSIDE_A_POSITION.values(), ids=BOUNDED_INSIDE_A_POSITION.keys())
def test_a_naming_word_inside_a_credential_position_names_nothing_after_it(text: str) -> None:
    assert found(text) == []


def test_a_naming_word_glued_to_a_clients_p_follows_the_client_ports_of_the_rule() -> None:
    words = NamingWords(kinds={'password': ['3306']}, connectors=['is'])
    text = f"mysql -u app -p'3306': {RANDOM}"

    assert found(text, Keywords(naming_words=words)) == [RANDOM]
    assert found(text, Keywords(naming_words=words, client_ports=[])) == []


def test_a_naming_word_after_a_clients_password_option_follows_the_password_option_clients_of_the_rule() -> None:
    text = "sqlcmd -U sa -P 'token': " + RANDOM

    assert found(text) == []
    assert found(text, Keywords(password_option_clients=[])) == [RANDOM]


def test_a_header_value_with_a_comma_is_reported_alone() -> None:
    value = MY_SECRET + '-7'
    assert found(f'- X-API-Key: {value}, Content-Type: image/svg+xml') == [f'{value},']


def test_a_hyphenated_name_in_a_header_before_a_comma_is_no_value() -> None:
    """`Keywords` reads a hyphenated name before a code mark as a name; `AuthHeaders` still reports such a header value."""
    assert found(f'- X-API-Key: {MY_SECRET}, Content-Type: image/svg+xml') == []


def test_a_longer_header_value_is_reported_alone() -> None:
    value = f'{MY_SECRET}-value-1'
    assert found(f'Send `X-API-Key: {value}`, `Content-Type: image/svg+xml` with it.') == [value]


BEARER_THEN_FLAG = (
    f'Call with `Authorization: Bearer {OPS_TOKEN}`.\nThen pass `--auth {OPS_TOKEN}` and `read/write2` to the tool.'
)
TEAM_FLAG = f'The flag `-t {TEAM_TOKEN}` sets `repo/admin2` for the job.'
JSON_VALUE = f'Send `X-API-Key: {LETTERED}` first.\nThen `{{"value": "{LETTERED}"}}`, `Content-Type: image/svg+xml` follow.'

BOUNDED_INSIDE_AN_OCCURRENCE = {
    'flag after a bearer value': (BEARER_THEN_FLAG, []),
    'option after a bearer value': (f'Use `Authorization: Bearer {TEAM_TOKEN}` here.\n{TEAM_FLAG}', []),
    'option after a header value': (f'Use `X-Auth-Token: {TEAM_TOKEN}` here.\n{TEAM_FLAG}', []),
    'json value after a header value': (JSON_VALUE, [LETTERED]),
    'json pair after a header value': (
        f'Header `X-API-Key: {OTHER_LETTERED}` is set.\n'
        f'Payload `{{"k": "{OTHER_LETTERED}"}}`, `{{"Accept": "image/svg+xml"}}` sent.',
        [OTHER_LETTERED],
    ),
}


@pytest.mark.parametrize(('text', 'expected'), BOUNDED_INSIDE_AN_OCCURRENCE.values(), ids=BOUNDED_INSIDE_AN_OCCURRENCE.keys())
def test_a_naming_word_inside_another_occurrence_of_a_credential_value_names_nothing_after_it(
    text: str, expected: list[str]
) -> None:
    assert found(text) == expected


SEC_TOKEN = 'sec-' + TOKEN + '-77'
AFTER_THE_COPY = 'Zx9Qw' + '3Lm7'


def test_a_naming_word_inside_an_occurrence_after_a_one_letter_option_names_nothing_after_it() -> None:
    text = f'password={SEC_TOKEN}\nmysql -p{SEC_TOKEN} next: {AFTER_THE_COPY}'
    assert found(text) == [SEC_TOKEN]


def test_a_naming_word_inside_an_occurrence_after_a_blank_names_nothing_after_it() -> None:
    text = f'password={SEC_TOKEN}\nmysql {SEC_TOKEN} next: {AFTER_THE_COPY}'
    assert found(text) == [SEC_TOKEN]


def test_an_occurrence_that_starts_with_its_naming_word_names_nothing_after_it() -> None:
    value = f'{TOKEN}-ab12'
    assert found(f'Authorization: Bearer {value}\nthen {value} `repo/admin2` ok') == []


def test_a_whole_word_value_leaves_the_word_elsewhere_free() -> None:
    text = f'`X-API-Key: passphrase` is a stand-in.\nThe passphrase is {RANDOM} today.'
    assert found(text) == [RANDOM]


def test_a_word_outside_every_occurrence_reads_its_value() -> None:
    text = f'`X-API-Key: {LETTERED}` was revoked.\nThe new {SECRET} is {RANDOM}.'
    assert found(text) == [LETTERED, RANDOM]


def test_a_naming_word_only_partly_inside_a_credential_value_reads_its_value() -> None:
    text = f'Authorization: Bearer ab12-api key: {RANDOM}'
    assert found(text) == [RANDOM]


@pytest.mark.parametrize('copy', [f'x{OPS_TOKEN}', OPS_TOKEN.upper()], ids=['a letter before it', 'another letter case'])
def test_an_occurrence_touched_or_in_another_case_bounds_nothing(copy: str) -> None:
    text = BEARER_THEN_FLAG.replace(f'--auth {OPS_TOKEN}', f'--auth {copy}')
    assert found(text) == ['read/write2']


@pytest.mark.parametrize('copy', [f'x{LETTERED}', f'{LETTERED}z'], ids=['a letter before it', 'a letter after it'])
def test_an_occurrence_a_letter_touches_bounds_nothing(copy: str) -> None:
    text = JSON_VALUE.replace(f'"{LETTERED}"', f'"{copy}"')
    assert found(text) == [LETTERED, 'image/svg+xml']


def test_a_value_only_another_rule_reports_bounds_nothing() -> None:
    text = f'client_{SECRET} = "{CLIENT_VALUE}"\nthen {CLIENT_VALUE} `image/svg+xml` here'
    assert found(text) == ['image/svg+xml']


def test_a_pair_word_inside_a_credential_value_reads_its_pair() -> None:
    assert found(f'Send `X-Auth-Token: my-creds admin:{RANDOM}` now.') == [RANDOM]


@pytest.mark.parametrize(
    'text',
    [f'Set `X-Client-Secret` to `{RANDOM}` in the request.', f'Pass `--api-{TOKEN}` `{RANDOM}` to the tool.'],
    ids=['header name', 'option name'],
)
def test_a_naming_word_in_a_name_outside_every_value_reads_its_value(text: str) -> None:
    assert found(text) == [RANDOM]


def test_an_occurrence_of_a_stand_in_bounds_nothing() -> None:
    stand_in = f'%({TOKEN})s'
    assert found(f'X-Auth-Token: {stand_in}\nthen {stand_in} `repo/admin2` ok') == ['repo/admin2']


def test_a_value_that_is_a_naming_form_as_a_whole_has_no_counted_occurrence() -> None:
    assert found('X-Auth-Token: api-key\nthen x_api-key `repo/admin2` ok') == ['repo/admin2']


def test_an_occurrence_that_overlaps_a_placeholder_bounds_nothing() -> None:
    text = f'curl -u "admin:1] {MY_TOKEN}" https://example.com/v1\nsee [redacted token 1] {MY_TOKEN} `repo/admin2` ok'
    assert found(text) == ['repo/admin2']


@pytest.mark.parametrize(('setting', 'expected'), [(4, []), (9, []), (10, ['read/write2']), (12, ['read/write2'])])
def test_an_occurrence_shorter_than_the_repeat_length_bounds_nothing(setting: int, expected: list[str]) -> None:
    assert found(BEARER_THEN_FLAG, Keywords(min_repeat_length=setting)) == expected


def test_a_position_shorter_than_the_repeat_length_still_bounds_its_word() -> None:
    assert found(HEADER_LINE, Keywords(min_repeat_length=16)) == []


NESTED = f'X-API-Key: {AB_TOKEN}\nX-Auth-Token: x9-{AB_TOKEN}={SHORT_RANDOM}\nsee x9-{AB_TOKEN}={SHORT_RANDOM} ok'
NESTED_EXPECTED = [f'x9-{AB_TOKEN}={SHORT_RANDOM}', SHORT_RANDOM, SHORT_RANDOM]


def test_the_largest_end_of_the_values_holding_a_word_bounds_it() -> None:
    assert found(NESTED) == NESTED_EXPECTED


def test_the_largest_end_holds_under_every_hash_seed() -> None:
    program = (
        'from secret_redactor.stages import Keywords\n'
        f'text = {NESTED!r}\n'
        'print(repr([text[s.start : s.end] for s in Keywords().detect(text)]))\n'
    )
    for seed in ('0', '1', '2', '3', '7', '11', '31', '101', '4242'):
        environment = dict(os.environ)
        environment['PYTHONHASHSEED'] = seed
        result = subprocess.run(
            [sys.executable, '-c', program],
            capture_output=True,
            text=True,
            encoding='utf-8',
            cwd=ROOT,
            env=environment,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == repr(NESTED_EXPECTED), seed


# the setting


@pytest.mark.parametrize('setting', [0, -1])
def test_a_repeat_length_below_one_is_refused(setting: int) -> None:
    with pytest.raises(ConfigurationError, match='min_repeat_length'):
        Keywords(min_repeat_length=setting)


def test_the_repeat_length_defaults_to_four() -> None:
    assert Keywords().min_repeat_length == 4


def keywords_stage(steps: list[object]) -> Keywords:
    [stage] = [step for step in steps if getattr(step, 'name', None) == 'keywords']
    assert isinstance(stage, Keywords)
    return stage


def test_default_rules_hand_the_repeat_length_to_keywords() -> None:
    assert keywords_stage(list(default_rules(min_repeat_length=7))).min_repeat_length == 7
    assert keywords_stage(list(default_rules())).min_repeat_length == 4


def test_default_steps_hand_the_repeat_length_to_keywords() -> None:
    assert keywords_stage(list(default_steps(FakeStage('model'), min_repeat_length=7))).min_repeat_length == 7
    assert keywords_stage(list(default_steps(FakeStage('model')))).min_repeat_length == 4


# the allowlist


ALLOWLIST_TEXTS = {
    'after a bearer value': f'Authorization: Bearer {OPS_TOKEN} {HEX}',
    'after another occurrence': f'`X-Auth-Token: {BLUE_SECRET}`\nRotate {BLUE_SECRET} `{HEX}` now.',
}


@pytest.mark.parametrize('text', ALLOWLIST_TEXTS.values(), ids=ALLOWLIST_TEXTS.keys())
def test_the_allowlist_reads_without_the_stop(text: str) -> None:
    assert not any(HEX in value for value, _ in marked(text))


def shown_id_page(header: str) -> str:
    return f'See https://app.example.com/.well-known/site-challenge/{HEX}\nSend `{header}`, `site-challenge={HEX}` with it.'


def test_an_assigned_id_shown_elsewhere_after_a_credential_value_stays_unmarked() -> None:
    text = shown_id_page(f'X-API-Key: {MY_SECRET}')
    assert (HEX, 'hex id') not in marked(text)
    assert (HEX, 'hex id') in marked(shown_id_page('X-Request-Id: abc'))
    assert found(text) == []


API_KEY = 'X-Api-' + 'Key'


def credential_values(text: str) -> CredentialValues:
    naming = NamingValues(NamingWords.builtin(), max_gap=40, min_length=8, forms=builtin_written_forms())._naming
    assert naming is not None
    return CredentialValues(TextView(text), naming, min_repeat_length=4)


def word_inside(text: str, at: int) -> tuple[int, int]:
    """Find the naming word inside the occurrence of the header name that starts at an offset.

    Returns:
        The start and end of the word.
    """
    naming = NamingValues(NamingWords.builtin(), max_gap=40, min_length=8, forms=builtin_written_forms())._naming
    assert naming is not None
    match = naming.search(text, at, at + len(API_KEY))
    assert match is not None
    assert match.span() != (at, at + len(API_KEY))
    return match.span()


def test_an_occurrence_of_a_value_under_its_own_name_at_its_position_bounds_nothing() -> None:
    text = f'{API_KEY}: {API_KEY}\nthe {API_KEY} value is read'
    position = (len(API_KEY) + 2, 2 * len(API_KEY) + 2)
    assert position in {(found.start, found.end) for found in credential_positions(TextView(text))}
    assert under_own_name(text, *position)
    values = credential_values(text)
    assert values.bound(*word_inside(text, text.rindex(API_KEY))) is None
    assert values.bound(*word_inside(text, position[0])) == position[1]


def option_credential_values(text: str, clients: frozenset[str]) -> CredentialValues:
    naming = NamingValues(NamingWords.builtin(), max_gap=40, min_length=8, forms=builtin_written_forms())._naming
    assert naming is not None
    return CredentialValues(TextView(text, password_option_clients=clients), naming, min_repeat_length=4)


def test_the_word_password_after_a_clients_password_option_bounds_nothing_at_its_later_occurrence() -> None:
    text = 'sqlcmd -U sa -P password.\nthe password. value is read'
    position = (text.index('password.'), text.index('password.') + len('password.'))
    later = text.rindex('password.')
    word = (later, later + len('password'))

    assert position in {(found.start, found.end) for found in credential_positions(TextView(text))}
    assert option_credential_values(text, DEFAULT_PASSWORD_OPTION_CLIENTS).bound(*word) is None


def test_another_word_after_a_clients_password_option_bounds_its_later_occurrence() -> None:
    """A control on the built tree: only the word `password` stands under the option's name."""
    text = 'sqlcmd -U sa -P secret.\nthe secret. value is read'
    later = text.rindex('secret.')
    assert option_credential_values(text, DEFAULT_PASSWORD_OPTION_CLIENTS).bound(later, later + len('secret')) == later + 7


def test_an_occurrence_of_a_value_under_its_own_name_after_a_one_letter_option_bounds_its_word() -> None:
    text = f'{API_KEY}: {API_KEY}\nrun -p{API_KEY} now'
    at = text.rindex(API_KEY)
    assert credential_values(text).bound(*word_inside(text, at)) == at + len(API_KEY)


def test_an_occurrence_of_a_value_under_another_name_bounds_its_word() -> None:
    """A control: such an occurrence counts as on every tree."""
    value = 'abc-' + 'key-123'
    text = f'{API_KEY}: {value}\nthe {value} value is read'
    at = text.rindex(value)
    word = (at + 4, at + 7)
    assert credential_values(text).bound(*word) == at + len(value)

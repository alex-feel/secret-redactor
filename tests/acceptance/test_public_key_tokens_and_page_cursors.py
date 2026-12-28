"""Acceptance tests of a public key token and a page cursor under a name with a plain ending, through the public API."""

import random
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
from tests.stages.allowlist_marks import token
from tests.stages.plain_names import WITHOUT_PLAIN_ENDINGS
from tests.stages.plain_names import base64_cursor
from tests.stages.plain_names import cursor
from tests.stages.plain_names import hex_digits

RULES = Redactor(default_rules())
WITHOUT_ENDINGS = Redactor(default_rules(naming_words=WITHOUT_PLAIN_ENDINGS))
"""The rules with naming words that hold no plain ending, which read a name that ends in one by its identifier words alone."""

HEX = [hex_digits(seed) for seed in range(40, 44)]
PAGE, LISTED, SENTENCE, FIELD = (cursor(seed) for seed in range(44, 48))
ENTRY_ID = cursor(48, 26)
LISTING = base64_cursor(49)

GLUED_FRAME = (
    f'   at Lib.Queue`1[[Lib.Core.Order, Lib.Core, Version=1.0.0.0, Culture=neutral, PublicKeyToken={HEX[0]}]].Invoke()'
)
PAIR_FRAME = (
    '   at Lib.Map`2[[Lib.Core.Key, Lib.Core, Version=1.0.0.0, Culture=neutral, '
    f'PublicKeyToken={HEX[1]}],[Lib.Core.Invoice, Lib, Version=1.0.0.0, Culture=neutral, PublicKeyToken={HEX[2]}]].Run()'
)
NULL_FRAME = (
    '   at Lib.Box`1[[Lib.Core.Item, Lib.Core, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null]], Lib.Core.Run()'
)
LOAD_ERROR = f"Could not load file or assembly 'Lib.Core, Version=1.0.0.0, Culture=neutral, PublicKeyToken={HEX[3]}'"
JSON_PAGE = f'{{"items": [], "nextPageToken": "{PAGE}"}}'
CLI_LINE = f'NextToken={LISTING}'
SENTENCE_LINE = f'Send it back as continuationToken={SENTENCE}.'
YAML_FIELD = f'pagination_token: {FIELD}'
HARMLESS = [GLUED_FRAME, PAIR_FRAME, LOAD_ERROR, JSON_PAGE, CLI_LINE, SENTENCE_LINE, YAML_FIELD]
HARMLESS_IDS = ['glued frame', 'pair frame', 'load error', 'json page', 'cli line', 'sentence', 'yaml field']


def stand_in(*values: str) -> Redactor:
    """Return the rules behind a stand-in model that reports exactly the values given, vetoed by the allowlist."""
    model = FakeStage('model', values=dict.fromkeys(values, Kind.SECRET))
    return Redactor([veto(widen(model), by=Allowlist()), *default_rules()])


def assert_second_pass_changes_nothing(redactor: Redactor, text: str) -> str:
    first = redactor.redact(text)
    assert redactor.redact(first) == first
    return first


@pytest.mark.parametrize('text', HARMLESS, ids=HARMLESS_IDS)
def test_the_rules_leave_a_public_key_token_and_a_page_cursor_as_written(text: str) -> None:
    assert WITHOUT_ENDINGS.redact(text) != text

    redaction = RULES.redact_with_findings(text)

    assert redaction.text == text
    assert redaction.findings == ()


def test_the_rules_leave_a_null_public_key_token_with_or_without_the_plain_endings() -> None:
    """The closers after `null` belong to the brackets around the assembly reference, so `null` is a stand-in."""
    assert WITHOUT_ENDINGS.redact(NULL_FRAME) == NULL_FRAME

    redaction = RULES.redact_with_findings(NULL_FRAME)

    assert redaction.text == NULL_FRAME
    assert redaction.findings == ()


def test_a_copy_of_a_cursor_elsewhere_is_left_too() -> None:
    text = f'nextPageToken: {ENTRY_ID}\nentryId: {ENTRY_ID}'

    assert RULES.redact(text) == text


def test_a_value_in_public_key_token_position_that_is_no_token_is_replaced_from_after_the_equals_sign() -> None:
    text = f'PublicKeyToken={cursor(1, 16)}]].Run()'

    assert WITHOUT_ENDINGS.redact(text) == 'PublicKeyToken=[redacted token 1]'
    assert assert_second_pass_changes_nothing(RULES, text) == 'PublicKeyToken=[redacted secret 1]'


def test_a_random_value_under_a_cursor_name_is_left_as_the_stated_cost() -> None:
    text = f'next_token = "{cursor(50, 40)}"'

    assert WITHOUT_ENDINGS.redact(text) != text
    assert RULES.redact(text) == text


@pytest.mark.parametrize(
    'text',
    [
        f'page_token={cursor(51)}',
        f'--starting-token {cursor(51)}',
        f'X-Next-Token: {cursor(51)}',
        f'next-token={cursor(51)}',
        f'continuation-token: {cursor(51)}',
        f'the next page token is {cursor(52, 40)}',
    ],
)
def test_a_cursor_another_rule_reads_stays_replaced(text: str) -> None:
    assert assert_second_pass_changes_nothing(RULES, text) == WITHOUT_ENDINGS.redact(text) != text


@pytest.mark.parametrize(
    'text',
    [
        f'Authorization: Bearer nextPageToken = {cursor(53, 38)}',
        f'curl -u admin:NextToken := {base64_cursor(54)}',
        f'sid={cursor(55, 40)};nextToken = {cursor(53, 38)}',
        f'{token("aws-access-token", 56)}.NextToken := {cursor(53, 38)}',
    ],
    ids=['credential position', 'userinfo', 'random lead', 'key id lead'],
)
def test_a_plain_name_whose_reading_another_finding_rests_on_is_replaced_over_the_same_characters(text: str) -> None:
    built = RULES.redact_with_findings(text)

    assert [(finding.start, finding.end) for finding in built.findings] == [
        (finding.start, finding.end) for finding in WITHOUT_ENDINGS.redact_with_findings(text).findings
    ]
    assert RULES.redact(built.text) == built.text


def test_a_secret_call_argument_beside_a_cursor_assignment_is_still_replaced_whole() -> None:
    page = cursor(57)
    text = f'nextToken={page}; password = decode("{cursor(58)}")'

    assert assert_second_pass_changes_nothing(RULES, text) == f'nextToken={page}; password = decode("[redacted password 1]")'


@pytest.mark.parametrize(
    ('text', 'value'),
    [(JSON_PAGE, PAGE), (CLI_LINE, LISTING), (SENTENCE_LINE, SENTENCE), (YAML_FIELD, FIELD)],
    ids=['json page', 'cli line', 'sentence', 'yaml field'],
)
def test_a_model_finding_on_a_cursor_is_cut(text: str, value: str) -> None:
    assert assert_second_pass_changes_nothing(stand_in(value), text) == text


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (LOAD_ERROR, HEX[3]),
        (f'PublicKeyToken={HEX[0]}]] at', HEX[0]),
        (f'Lib, PublicKeyToken={HEX[1]}, Culture=neutral', HEX[1]),
        (NULL_FRAME, 'null'),
        (f'"PublicKeyToken": "{HEX[2]}"', HEX[2]),
    ],
    ids=['load error', 'closers', 'next part', 'null', 'json'],
)
def test_a_model_finding_on_a_public_key_token_is_cut_where_nothing_with_a_letter_follows(text: str, value: str) -> None:
    assert assert_second_pass_changes_nothing(stand_in(value), text) == text


@pytest.mark.parametrize(('frame', 'digits'), [(GLUED_FRAME, HEX[0]), (PAIR_FRAME, HEX[1])], ids=['glued', 'pair'])
def test_a_model_finding_keeps_what_is_glued_after_a_public_key_token_as_the_stated_cost(frame: str, digits: str) -> None:
    text = f'PublicKeyToken={frame.split("PublicKeyToken=")[1]}'

    output = assert_second_pass_changes_nothing(stand_in(digits), text)

    assert output.startswith(f'PublicKeyToken={digits}[redacted secret 1]')


def test_a_model_finding_that_takes_the_name_keeps_the_name_replaced() -> None:
    text = f'continuationToken={SENTENCE}'

    assert stand_in(text).redact(text) == f'[redacted secret 1]{SENTENCE}'


def test_a_model_finding_on_an_unmarked_copy_is_copied_onto_the_cursor() -> None:
    text = f'nextPageToken: {ENTRY_ID}\nentryId: {ENTRY_ID}'

    assert stand_in(ENTRY_ID).redact(text) == 'nextPageToken: [redacted secret 1]\nentryId: [redacted secret 1]'


def test_a_model_finding_on_a_random_value_under_a_cursor_name_is_cut_as_the_stated_cost() -> None:
    value = cursor(59, 40)
    text = f'continuationToken={value}'

    assert stand_in(value).redact(text) == text


def test_a_model_finding_on_a_cursor_in_a_url_query_stands() -> None:
    value = cursor(60, 40)
    text = f'https://storage.example.com/?list-type=2&continuation-token={value}'

    output = assert_second_pass_changes_nothing(stand_in(value), text)

    assert value not in output


ROUTE = f'GET /api/items?nextToken={cursor(61)}'
LATER_QUERY = f'/api/items?limit=20&next_token={cursor(61)}'
POST_ROUTE = f'POST /api/items?continuationToken={cursor(62, 20)} HTTP/1.1'
OPTION = f'tool --from-literal=nextToken={cursor(61)}'
CONFIGMAP = f'kubectl create configmap paging --from-literal=nextToken={cursor(61)}'
KEY_OPTION = f'tool --from-literal=PublicKeyToken={hex_digits(63)}'
HELM = f'helm upgrade api ./chart --set=continuationToken={cursor(61)}'


@pytest.mark.parametrize(
    'text',
    [ROUTE, LATER_QUERY, POST_ROUTE, OPTION, CONFIGMAP, KEY_OPTION, HELM],
    ids=['route', 'later', 'post', 'option', 'configmap', 'key', 'helm'],
)
def test_a_cursor_in_a_route_or_under_an_option_inner_name_comes_back_as_written(text: str) -> None:
    assert WITHOUT_ENDINGS.redact(text) != text
    assert assert_second_pass_changes_nothing(RULES, text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (
            f'/api/items?limit=20&continuationToken={cursor(64, 44)}',
            '/api/items?limit=20&continuationToken=[redacted secret 1]',
        ),
        (
            f'kubectl create secret generic paging --from-literal=nextToken={cursor(61)}',
            'kubectl create secret generic paging --from-literal=nextToken=[redacted secret 1]',
        ),
        (
            f'tool --from-literal=nextToken={cursor(65, 14)}!#{cursor(66, 6)}',
            'tool --from-literal=nextToken=[redacted secret 1]',
        ),
        (f'the token --page=nextToken={cursor(61)}', 'the token --page=nextToken=[redacted token 1]'),
    ],
    ids=['shape bound', 'after secret', 'marks', 'after token'],
)
def test_a_cursor_a_rule_still_reports_keeps_its_name_outside_the_placeholder(text: str, expected: str) -> None:
    assert assert_second_pass_changes_nothing(RULES, text) == expected


@pytest.mark.parametrize(
    'text',
    [
        f'GET /v1/items?nextToken={cursor(61)}',
        f'GET /api/items?nextToken={cursor(61)}&limit=20',
        f'client.list(nextToken={cursor(61)})',
    ],
    ids=['digit path', 'followed', 'glued call'],
)
def test_a_cursor_a_shape_bound_or_a_following_parameter_leaves_comes_back_as_written(text: str) -> None:
    assert assert_second_pass_changes_nothing(RULES, text) == text


@pytest.mark.parametrize(
    'text',
    [
        f'GET /api/items?api_token={cursor(61)}',
        f'GET /api/items?code={cursor(61)}',
        f'tool --from-literal=password={cursor(67, 20)}',
        f'tool --from-literal=apiToken={cursor(61)}',
    ],
    ids=['api token', 'code', 'password', 'api token option'],
)
def test_a_query_value_or_an_option_value_under_another_name_is_read_as_without_the_plain_endings(text: str) -> None:
    assert RULES.redact(text) == WITHOUT_ENDINGS.redact(text)


def test_a_model_finding_on_a_first_query_cursor_of_a_route_is_cut() -> None:
    assert assert_second_pass_changes_nothing(stand_in(cursor(61)), ROUTE) == ROUTE


@pytest.mark.parametrize('text', [OPTION, HELM, LATER_QUERY, f'client.list(limit=20, nextToken={cursor(61)})'])
def test_a_model_finding_on_a_marked_cursor_is_cut(text: str) -> None:
    assert assert_second_pass_changes_nothing(stand_in(cursor(61)), text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'GET /api/items?nextToken={cursor(61)}&limit=20', 'GET /api/items?nextToken=[redacted secret 1]&limit=20'),
        (f'/api/items?limit=20&nextToken={cursor(61)}&sort=asc', '/api/items?limit=20&nextToken=[redacted secret 1]&sort=asc'),
        (f'client.list(nextToken={cursor(61)})', '[redacted secret 1]'),
        (f'GET items?nextToken={cursor(61)}', 'GET [redacted secret 1]'),
    ],
    ids=['first followed', 'later followed', 'glued call', 'route without a slash'],
)
def test_a_model_finding_on_an_unmarked_cursor_stands(text: str, expected: str) -> None:
    assert assert_second_pass_changes_nothing(stand_in(cursor(61)), text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'GET /api/items?nextToken={token("github-pat", 68)}', 'GET /api/items?nextToken=[redacted token 1]'),
        (f'GET /api/items?next_token={cursor(65, 14)}!#{cursor(66, 6)}', 'GET [redacted secret 1]'),
        (f'tool --from-literal=nextToken={token("github-pat", 68)}', 'tool --from-literal=nextToken=[redacted token 1]'),
    ],
    ids=['provider in route', 'marks in route', 'provider option'],
)
def test_a_secret_in_a_cursor_position_stays_replaced(text: str, expected: str) -> None:
    assert assert_second_pass_changes_nothing(RULES, text) == expected
    assert assert_second_pass_changes_nothing(stand_in(), text) == expected


def test_a_secret_beside_a_cursor_stays_replaced_and_the_cursor_is_left() -> None:
    page = cursor(61)
    route = f'GET /api/items?next_token={page}&client_secret={cursor(69, 40)}'
    option = f'tool --from-literal=password={cursor(67, 20)} --from-literal=nextToken={page}'

    assert (
        assert_second_pass_changes_nothing(RULES, route)
        == f'GET /api/items?next_token={page}&client_secret=[redacted secret 1]'
    )
    assert assert_second_pass_changes_nothing(RULES, option) == (
        f'tool --from-literal=password=[redacted password 1] --from-literal=nextToken={page}'
    )


@pytest.mark.parametrize('text', ['nextToken=[REDACTED]', 'nextToken=%NEXT_TOKEN%', 'nextToken=xxxx-xxxx'])
def test_a_stand_in_under_a_cursor_name_is_left(text: str) -> None:
    assert RULES.redact(text) == text


@pytest.mark.model
def test_the_default_pipeline_leaves_public_key_tokens_and_a_page_cursor(model_dir: Path) -> None:
    text = '\n'.join([GLUED_FRAME, PAIR_FRAME, NULL_FRAME, LOAD_ERROR, JSON_PAGE])

    with Redactor.default(model_dir) as redactor:
        output = redactor.redact(text)
        assert redactor.redact(output) == output

    for value in [*HEX, PAGE]:
        assert value in output
    assert output.count('PublicKeyToken=null') == 1


def test_every_generated_value_is_drawn_from_a_fixed_seed() -> None:
    assert cursor(61) == synth.random_string(random.Random(61), synth.ALNUM, 24)

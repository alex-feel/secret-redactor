"""Acceptance tests of a route whose last segment names a secret: its query comes back unless a rule reports a value."""

from pathlib import Path

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.stages.route_segment_values import HEX32
from tests.stages.route_segment_values import QUERY
from tests.stages.route_segment_values import R14
from tests.stages.route_segment_values import R20
from tests.stages.route_segment_values import R24
from tests.stages.route_segment_values import R40

SHOWN_ID = f'See https://app.example.com/.well-known/site-challenge/{HEX32}'
"""A line that shows the hex id elsewhere in the text."""
ROUTE_WITH_THE_ID = f'/api/v1/secrets?ref={HEX32}'
"""A route whose last segment names a secret, with the shown hex id in its query."""
ID_IN_A_ROUTE = f'{SHOWN_ID}\nGET {ROUTE_WITH_THE_ID}'


def findings(text: str) -> list[tuple[str, str, tuple[str, ...]]]:
    redaction = Redactor(default_rules()).redact_with_findings(text)
    return [(text[finding.start : finding.end], finding.kind, finding.stages) for finding in redaction.findings]


def redact(text: str) -> str:
    return Redactor(default_rules()).redact(text)


@pytest.mark.parametrize('route', ['/api/v1/tokens', '/api/tokens', '/tokens'], ids=['three', 'two', 'one'])
def test_a_paging_query_after_a_naming_segment_comes_back_in_a_route_of_any_length(route: str) -> None:
    text = f'GET {route}?{QUERY} returns the list'

    assert findings(text) == []
    assert redact(text) == text


def test_a_value_under_a_query_name_that_names_a_secret_stays_replaced() -> None:
    text = f'GET /api/v1/tokens?token={R24}&limit=5'
    [(_, _, stages)] = findings(text)

    assert redact(text) == 'GET /api/v1/tokens?token=[redacted token 1]'
    assert 'key-values' in stages


def test_plain_form_fields_beside_a_password_come_back() -> None:
    text = f'username=bob&password={R14}&scope=read'

    assert redact(text) == 'username=bob&password=[redacted password 1]&scope=read'
    assert [value for value, _, _ in findings(text)] == [R14]


def test_a_long_random_value_is_replaced_alone() -> None:
    assert redact(f'GET /api/v1/tokens?limit={R40}&offset=40') == 'GET /api/v1/tokens?limit=[redacted secret 1]&offset=40'


@pytest.mark.parametrize(
    'text',
    [f'GET /api/v1/tokens?t={R24}', f'GET /api/v1/secrets?value={R14}', f'GET /api/tokens?t={R24}'],
    ids=['random under t', 'random under value', 'two segments'],
)
def test_the_stated_cost_a_value_under_a_plain_query_name_comes_back_with_the_rules_alone(text: str) -> None:
    assert findings(text) == []
    assert redact(text) == text


def test_a_code_value_is_replaced_alone_by_the_entropy_rule() -> None:
    text = f'GET /api/v1/tokens?code={R20}&state=ab'

    assert findings(text) == [(R20, Kind.SECRET, ('entropy',))]
    assert redact(text) == 'GET /api/v1/tokens?code=[redacted secret 1]&state=ab'


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (
            f'Forgot the user/password? It is "{R14}" for now.',
            'Forgot the user/password? It is "[redacted password 1]" for now.',
        ),
        (f'What is the login/password? admin: {R14}', 'What is the login/password? admin: [redacted password 1]'),
    ],
    ids=['quoted value', 'pair'],
)
def test_a_sentence_with_a_question_mark_after_the_naming_word_keeps_its_finding(text: str, expected: str) -> None:
    assert redact(text) == expected
    assert [stages for _, _, stages in findings(text)] == [('keywords',)]


def test_a_host_path_without_a_scheme_glued_from_plain_parts_is_left_by_the_entropy_rule() -> None:
    text = f'See example.com/api/v1/tokens?{QUERY} for the list'

    assert redact(text) == text
    assert findings(text) == []


def test_a_query_that_is_no_finding_takes_no_placeholder_number() -> None:
    text = f'GET /api/v1/tokens?{QUERY} and then use the token {R20} here'

    assert redact(text) == f'GET /api/v1/tokens?{QUERY} and then use the token [redacted token 1] here'


@pytest.mark.parametrize(
    'text',
    [
        'GET /api/v1/tokens?limit=20&token=[redacted token 1] returns the list',
        'GET /api/v1/tokens?[redacted token 1] returns the list',
    ],
    ids=['placeholder under a secret name', 'placeholder as the query'],
)
def test_a_route_query_that_holds_a_placeholder_comes_back_unchanged(text: str) -> None:
    assert redact(text) == text


SECOND_PASS_LINES = [
    f'GET /api/v1/tokens?{QUERY} returns the list',
    f'GET /api/tokens?{QUERY} returns the list',
    f'GET /tokens?{QUERY} returns the list',
    f'GET /api/v1/tokens?token={R24}&limit=5',
    f'username=bob&password={R14}&scope=read',
    f'GET /api/v1/tokens?limit={R40}&offset=40',
    f'GET /api/v1/tokens?t={R24}',
    f'GET /api/v1/secrets?value={R14}',
    f'GET /api/tokens?t={R24}',
    f'GET /api/v1/tokens?code={R20}&state=ab',
    f'Forgot the user/password? It is "{R14}" for now.',
    f'What is the login/password? admin: {R14}',
    f'See example.com/api/v1/tokens?{QUERY} for the list',
    f'GET /api/v1/tokens?{QUERY} and then use the token {R20} here',
    ID_IN_A_ROUTE,
]


@pytest.mark.parametrize('text', SECOND_PASS_LINES)
def test_a_second_pass_changes_nothing(text: str) -> None:
    once = redact(text)

    assert redact(once) == once


def test_the_rules_leave_both_copies_of_a_shown_hex_id_in_a_route_query() -> None:
    assert findings(ID_IN_A_ROUTE) == []
    assert redact(ID_IN_A_ROUTE) == ID_IN_A_ROUTE


def test_a_model_finding_on_the_id_stays_on_the_value_and_its_copy_is_replaced() -> None:
    head = ROUTE_WITH_THE_ID.removesuffix(HEX32)

    def flag(text: str) -> list[Span]:
        at = text.find(ROUTE_WITH_THE_ID)
        return [] if at < 0 else [Span(at + len(head), at + len(ROUTE_WITH_THE_ID), Kind.SECRET)]

    redactor = Redactor([veto(widen(FakeStage('model', find=flag)), by=Allowlist()), *default_rules()])
    redaction = redactor.redact_with_findings(ID_IN_A_ROUTE)

    assert [(ID_IN_A_ROUTE[f.start : f.end], f.stages) for f in redaction.findings] == [(HEX32, ()), (HEX32, ('model',))]
    assert redaction.text == (
        f'See https://app.example.com/.well-known/site-challenge/[redacted secret 1]\nGET {head}[redacted secret 1]'
    )


@pytest.mark.model
def test_the_default_pipeline_leaves_a_paging_query_after_a_naming_segment_as_written(model_dir: Path) -> None:
    text = f'GET /api/v1/tokens?{QUERY} returns the list'

    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)

    assert redaction.findings == ()
    assert redaction.text == text


@pytest.mark.model
def test_the_default_pipeline_replaces_a_random_value_under_a_plain_query_name(model_dir: Path) -> None:
    text = f'GET /api/v1/tokens?t={R24}'

    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)

    assert R24 not in redaction.text
    assert any('newmean' in finding.stages for finding in redaction.findings)
    assert all('keywords' not in finding.stages for finding in redaction.findings)

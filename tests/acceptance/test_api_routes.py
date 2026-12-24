"""Acceptance tests of how the default rules read an API route or an absolute path, driven through the public API."""

from pathlib import Path

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import Entropy
from secret_redactor.stages import default_rules
from tests.stages.route_values import COST_VALUES
from tests.stages.route_values import DASHED_HEX
from tests.stages.route_values import DASHED_KEY
from tests.stages.route_values import DIGITS_40
from tests.stages.route_values import GITHUB_TOKEN
from tests.stages.route_values import HEX_40
from tests.stages.route_values import JWT
from tests.stages.route_values import PART_A
from tests.stages.route_values import PART_B
from tests.stages.route_values import PART_C
from tests.stages.route_values import RANDOM_24
from tests.stages.route_values import RANDOM_28
from tests.stages.route_values import RANDOM_40
from tests.stages.route_values import SLASHED_40
from tests.stages.route_values import UUID_VALUE

DOCUMENTED_LINE = 'Call `/api/v2/gadgets/{gadgetName}/parts/{partNumber}/{revisionTag}` to read it.'
"""A route with placeholder segments written in inline code, as API documentation writes one."""

HISTORY_ROUTE = '/api/v2/widgets/7781/history?ownerId=Q7&fromTime=1712345678901&toTime=1712345678999&status=open'
"""A route with a query of harmless values."""


def findings(text: str) -> list[tuple[str, str, tuple[str, ...]]]:
    redaction = Redactor(default_rules()).redact_with_findings(text)
    return [(text[f.start : f.end], f.kind, f.stages) for f in redaction.findings]


def redact(text: str) -> str:
    return Redactor(default_rules()).redact(text)


def entropy_finding(value: str) -> list[tuple[str, str, tuple[str, ...]]]:
    return [(value, Kind.SECRET, ('entropy',))]


def test_the_generated_values_give_what_the_route_tests_rely_on_when_they_stand_alone() -> None:
    def found(value: str) -> list[str]:
        return [value[span.start : span.end] for span in Entropy().detect(value)]

    assert found(RANDOM_40) == [RANDOM_40]
    assert found(RANDOM_24) == []
    assert found(SLASHED_40) == [SLASHED_40]
    assert all(found(piece) == [] for piece in SLASHED_40.split('/'))
    assert all(found(value) == [] for value in COST_VALUES)


@pytest.mark.parametrize(
    'text',
    [
        DOCUMENTED_LINE,
        'Use `/api/v3/widgets/blue-gadget/{widgetCode}` here.',
        f'See `{HISTORY_ROUTE}` for the list.',
        'See `/api/v2/metrics/hourly-rollup?series=GADGET_PART_COUNT_MAX&region=WIDGET_ZONE_WEST_EDGE&size=500` now.',
        'See `/api/v2/metrics/weekly-digest?offset=%3D` now.',
        'See `/api/v2/parts/bulk/V3/gadget-ledger/87654321Q987654321Z-k` now.',
        'See `/api/v2/blobs/widget-export/34XYZ5W6V7U8T9S0R1Q2P3N4M5` now.',
        'Send `GET /api/v2/metrics/weekly-digest?size=2&pageCursor=B7&orderBy=C4` first.',
        f'Call {HISTORY_ROUTE} to list them.',
        f'Send GET {HISTORY_ROUTE} to list them.',
        'See `/api/v2/metrics/weekly-digest?size=2&pageCursor=B7&orderBy=C4`, then wait.',
        'Call /api/v2/gadgets/{gadgetKey}/parts/{partNumber}/{revisionTag}.',
        'See `/api/v2/widgets/7781/history?ownerId=&fromTime=1712345678901&toTime=&status=open` now.',
        f'```\ncurl -s {HISTORY_ROUTE}\n```',
        'It moved (see /api/v2/gadgets/{gadgetKey}/parts/{partNumber}/{revisionTag}) last week.',
        'Call `/v1/gadgets/{gadgetName}/parts/{partNumber}/{revisionTag}` to read it.',
        'Call `/v1/widgets/{widgetId}/parts?limit=20&cursor=B7` to read it.',
    ],
)
def test_a_documented_route_that_holds_no_secret_comes_back_as_written(text: str) -> None:
    assert findings(text) == []
    assert redact(text) == text


def test_a_short_route_gives_no_finding() -> None:
    assert findings('See `/api/v2/widgets/summary?size=9` now.') == []


def test_a_random_value_as_a_segment_is_replaced_and_the_route_around_it_stays_visible() -> None:
    text = f'Open `/api/v2/download/{RANDOM_40}` once.'

    assert findings(text) == entropy_finding(RANDOM_40)
    assert redact(text) == 'Open `/api/v2/download/[redacted secret 1]` once.'


@pytest.mark.parametrize('version', ['v1', 'v2', 'v10'])
def test_a_random_value_in_a_route_led_by_a_version_is_replaced_and_the_route_stays_visible(version: str) -> None:
    text = f'Open `/{version}/download/{RANDOM_40}` once.'

    assert findings(text) == entropy_finding(RANDOM_40)
    assert redact(text) == f'Open `/{version}/download/[redacted secret 1]` once.'


@pytest.mark.parametrize('version', ['v1', 'v2', 'v10'])
def test_a_short_random_value_in_a_route_led_by_a_version_is_left(version: str) -> None:
    text = f'Open `/{version}/download/{RANDOM_24}/file` once.'

    assert findings(text) == []
    assert redact(text) == text


def test_a_random_value_that_starts_with_a_version_segment_keeps_only_that_segment_visible() -> None:
    text = f'The value /v1/{PART_B}/{PART_C} is here.'

    assert findings(text) == entropy_finding(f'{PART_B}/{PART_C}')
    assert redact(text) == 'The value /v1/[redacted secret 1] is here.'


@pytest.mark.parametrize(
    'text', [f'Open `/api/v2/session?state={RANDOM_40}` once.', f'Open /api/v2/session?state={RANDOM_40} once.']
)
def test_a_random_value_under_a_plain_query_name_is_replaced_alone(text: str) -> None:
    assert findings(text) == entropy_finding(RANDOM_40)


@pytest.mark.parametrize(
    'text',
    [
        f'Open `/api/v2/download/{RANDOM_24}/file` once.',
        f'Open `/api/v2/session?state={RANDOM_24}` once.',
        f'Open `/api/v2/download/{UUID_VALUE}/file` once.',
        f'Open `/api/v2/session?state={UUID_VALUE}` once.',
        f'Open `/api/v2/download/{HEX_40}/file` once.',
        f'Open `/api/v2/session?state={DASHED_HEX}` once.',
        f'Open `/api/v2/session?state={DIGITS_40}` once.',
        f'Open `/api/v2/activations/{DASHED_KEY}` once.',
    ],
)
def test_a_value_the_entropy_rule_leaves_standing_alone_is_left_inside_a_route_too(text: str) -> None:
    assert findings(text) == []
    assert redact(text) == text


def test_a_last_piece_that_reaches_the_length_floor_only_with_a_sentence_period_is_left() -> None:
    value = RANDOM_40[:31]

    assert findings(f'Open {value}. Then stop.') == entropy_finding(f'{value}.')
    assert findings(f'Open /api/v2/download/{value}. Then stop.') == []


def test_neighboring_slash_parts_that_are_no_identifiers_are_scored_as_one_value() -> None:
    assert findings(f'Open `/api/v2/verify/{SLASHED_40}` once.') == entropy_finding(SLASHED_40)


def test_a_letters_only_segment_after_a_slash_holding_value_ends_the_value_and_stays_visible() -> None:
    text = f'Open `/api/v2/verify/{SLASHED_40}/Qzk` once.'

    assert findings(text) == entropy_finding(SLASHED_40)
    assert redact(text) == 'Open `/api/v2/verify/[redacted secret 1]/Qzk` once.'


def test_a_value_under_a_query_name_that_names_a_secret_is_found_by_the_name() -> None:
    text = f'Open `/api/v2/session?api_key={RANDOM_28}` once.'

    assert findings(text) == [(RANDOM_28, Kind.API_KEY, ('key-values', 'keywords', 'entropy'))]


@pytest.mark.parametrize(
    ('text', 'token'),
    [(f'Open `/api/v2/verify/{GITHUB_TOKEN}` once.', GITHUB_TOKEN), (f'Open `/api/v2/session?state={JWT}` once.', JWT)],
    ids=['github-pat as a segment', 'jwt as a query value'],
)
def test_a_provider_token_inside_a_route_is_replaced_alone(text: str, token: str) -> None:
    assert findings(text) == [(token, Kind.TOKEN, ('token-shapes', 'entropy'))]


def test_two_passing_query_values_are_replaced_apart_and_a_second_pass_changes_nothing() -> None:
    text = f'Open `/api/v2/session?state={RANDOM_40}&mode={RANDOM_40[::-1]}` once.'

    once = redact(text)

    assert once == 'Open `/api/v2/session?state=[redacted secret 1]&mode=[redacted secret 2]` once.'
    assert redact(once) == once


def test_a_closer_and_a_period_after_the_last_piece_stay_out_of_the_placeholder() -> None:
    text = f'see (/api/v2/download/{RANDOM_40}). next'

    assert findings(text) == entropy_finding(RANDOM_40)
    assert redact(text) == 'see (/api/v2/download/[redacted secret 1]). next'


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'Open `/api/v2/download/{RANDOM_24}/` once.', f'/api/v2/download/{RANDOM_24}/'),
        (f'Open /api/v2/download/{RANDOM_24}/. Then stop.', f'/api/v2/download/{RANDOM_24}/'),
        (f'Open `/api/v2//download/{RANDOM_24}` once.', f'/api/v2//download/{RANDOM_24}'),
        (f'Open `/api/v2/page#{RANDOM_40}` once.', f'/api/v2/page#{RANDOM_40}'),
        (f'Open `/API/v2/download/{RANDOM_24}` once.', f'/API/v2/download/{RANDOM_24}'),
        (f'see /api/v2/download/{RANDOM_24}/file](notes once', f'/api/v2/download/{RANDOM_24}/file](notes'),
    ],
    ids=['trailing slash', 'trailing slash before a period', 'empty segment', 'hash', 'capital first segment', 'link mark'],
)
def test_a_value_that_is_no_route_is_scored_whole(text: str, value: str) -> None:
    assert findings(text) == entropy_finding(value)


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'Open `/api/v2/session?{RANDOM_40}` once.', RANDOM_40),
        (f'Open `/api/v2/session?state={PART_A}%2F{PART_B}` once.', f'{PART_A}%2F{PART_B}'),
        (f'Open `/api/v2/session?state={RANDOM_40}==` once.', f'{RANDOM_40}=='),
        (f'Open `/api/v2/session?state={PART_A}?{PART_B}` once.', f'{PART_A}?{PART_B}'),
        (f'Open `/api/v2/page;view={RANDOM_40}` once.', f'page;view={RANDOM_40}'),
        (f'see /api/v2/download/{RANDOM_40}](notes once', RANDOM_40),
    ],
    ids=['item without =', 'percent escape', 'value ending in =', 'second question mark', 'semicolon', 'link mark'],
)
def test_each_piece_of_a_route_is_read_as_the_rule_reads_it(text: str, value: str) -> None:
    assert findings(text) == entropy_finding(value)


def test_a_short_query_item_without_a_name_gives_no_finding() -> None:
    assert findings(f'Open `/api/v2/session?{RANDOM_24}&mode=full` once.') == []


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'Read `/srv/app/keys/{RANDOM_40}.json` once.', entropy_finding(f'{RANDOM_40}.json')),
        (f'Read `/opt/app/{RANDOM_24}/config.yaml` once.', []),
        ('see /opt/app/releases/v12/shared/config/settings.yaml now', []),
    ],
    ids=['random file name', 'short random directory', 'plain path'],
)
def test_an_absolute_path_with_a_lowercase_first_directory_is_read_as_a_route(
    text: str, expected: list[tuple[str, str, tuple[str, ...]]]
) -> None:
    assert findings(text) == expected


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'The value /{PART_A}/{PART_B}/{PART_C} is here.', f'/{PART_A}/{PART_B}/{PART_C}'),
        (f'The value /{PART_A.lower()}x/{PART_B}/{PART_C} is here.', f'/{PART_A.lower()}x/{PART_B}/{PART_C}'),
        (f'Open `/апи/v2/download/{RANDOM_24}` once.', f'/апи/v2/download/{RANDOM_24}'),
        (f'Set cfg=/api/v2/download/{RANDOM_24}/file once.', f'/api/v2/download/{RANDOM_24}/file'),
        (f'Open `/api/{RANDOM_24}x9Q` once.', f'/api/{RANDOM_24}x9Q'),
        (f'Open `/v1beta1/download/{RANDOM_24}` once.', f'/v1beta1/download/{RANDOM_24}'),
        (f'Open `/v1beta/download/{RANDOM_24}` once.', f'/v1beta/download/{RANDOM_24}'),
        (f'Open `/V1/download/{RANDOM_24}` once.', f'/V1/download/{RANDOM_24}'),
        (f'Open `/1/download/{RANDOM_24}` once.', f'/1/download/{RANDOM_24}'),
        (f'Open `/v٣/download/{RANDOM_24}` once.', f'/v٣/download/{RANDOM_24}'),
        (f'Open `/api2/download/{RANDOM_24}` once.', f'/api2/download/{RANDOM_24}'),
    ],
    ids=[
        'random first segment',
        'first segment with a digit',
        'first segment outside ASCII',
        'assignment',
        'two segments',
        'version with letters and a digit after it',
        'version with letters after it',
        'capital version',
        'digits only',
        'version digit outside ASCII',
        'word with a digit after it',
    ],
)
def test_a_token_without_the_route_shape_is_scored_whole(text: str, value: str) -> None:
    assert findings(text) == entropy_finding(value)


@pytest.mark.parametrize(
    'text',
    [
        f'See `{HISTORY_ROUTE[1:]}` now.',
        'Call `api.example.com/api/v2/gadgets/{gadgetKey}/parts/{partNumber}/{revisionTag}` to read it.',
    ],
    ids=['relative route', 'host without a scheme'],
)
def test_a_token_without_the_route_shape_glued_from_plain_parts_gives_no_finding(text: str) -> None:
    assert findings(text) == []


def test_a_route_after_a_scheme_and_a_host_gives_no_finding() -> None:
    assert findings(f'Open `https://api.example.com/api/v2/session?state={RANDOM_40}` once.') == []


def test_a_placeholder_segment_before_a_long_mixed_id_is_scored_with_it_as_one_piece() -> None:
    text = 'See `/api/v2/files/{exportRef}/34XYZ5W6V7U8T9S0R1Q2P3N4M5` now.'

    assert findings(text) == entropy_finding('{exportRef}/34XYZ5W6V7U8T9S0R1Q2P3N4M5')


def test_a_route_of_placeholder_segments_only_gives_no_finding() -> None:
    assert findings('See `/api/v2/items/{itemRef}/{partRef}/{revisionRef}/{ownerRef}` now.') == []


@pytest.mark.model
def test_the_default_pipeline_leaves_a_documented_route_as_written(model_dir: Path) -> None:
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(DOCUMENTED_LINE)

    assert redaction.findings == ()
    assert redaction.text == DOCUMENTED_LINE


@pytest.mark.model
def test_the_default_pipeline_replaces_a_random_value_inside_a_route(model_dir: Path) -> None:
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(f'Open `/api/v2/download/{RANDOM_40}` once.')

    assert RANDOM_40 not in redaction.text

"""Tests of how the entropy stage reads an API route, and an absolute path of the same shape, piece by piece."""

import pytest

from secret_redactor import Kind
from secret_redactor.stages import Entropy
from tests.stages.route_values import PART_A
from tests.stages.route_values import PART_B
from tests.stages.route_values import PART_C
from tests.stages.route_values import RANDOM_24
from tests.stages.route_values import RANDOM_40
from tests.stages.route_values import SLASHED_40
from tests.stages.route_values import UUID_VALUE

JOINED_LINE = 'See `/api/v2/files/{exportRef}/34XYZ5W6V7U8T9S0R1Q2P3N4M5` now.'
"""A placeholder segment next to a long mixed id: neither segment is identifier-like."""


def found(text: str) -> list[str]:
    spans = Entropy().detect(text)
    assert all(span.kind == Kind.SECRET for span in spans)
    return [text[span.start : span.end] for span in spans]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'Open `/api/v2/download/{RANDOM_40}` once.', [RANDOM_40]),
        (f'Open `/api/v2/session?state={RANDOM_40}` once.', [RANDOM_40]),
        (f'Open `/api/v2/verify/{SLASHED_40}` once.', [SLASHED_40]),
        (f'Open `/api/v2/session?{RANDOM_40}` once.', [RANDOM_40]),
        (f'Open `/api/v2/session?state={PART_A}%2F{PART_B}` once.', [f'{PART_A}%2F{PART_B}']),
        (f'Open `/api/v2/session?state={PART_A}?{PART_B}` once.', [f'{PART_A}?{PART_B}']),
        (f'Open `/api/v2/page;view={RANDOM_40}` once.', [f'page;view={RANDOM_40}']),
        (f'Open /api/v2/export/report-{RANDOM_40} once.', [f'report-{RANDOM_40}']),
        (f'Read `/srv/app/keys/{RANDOM_40}.json` once.', [f'{RANDOM_40}.json']),
        (f'Open `/api/v2/verify/{SLASHED_40}/Qzk` once.', [SLASHED_40]),
        (f'see (/api/v2/download/{RANDOM_40}). next', [RANDOM_40]),
        (f'Open `/api/v2/session?state={RANDOM_40}==` once.', [f'{RANDOM_40}==']),
        (f'Open /api/v2/items/view={RANDOM_40} once.', [f'view={RANDOM_40}']),
        (f'Open `/v1/download/{RANDOM_40}` once.', [RANDOM_40]),
        (f'Open `/v10/download/{RANDOM_40}` once.', [RANDOM_40]),
        (f'The value /v1/{PART_B}/{PART_C} is here.', [f'{PART_B}/{PART_C}']),
    ],
    ids=[
        'segment',
        'query value',
        'joined run',
        'item without =',
        'percent escape',
        'second question mark',
        'semicolon',
        'prefixed segment',
        'file name',
        'run ended by a word',
        'closer and period',
        'first =',
        'segment scored whole',
        'led by a version',
        'led by a version of two digits',
        'random value led by a version',
    ],
)
def test_a_route_reports_only_its_passing_pieces(text: str, expected: list[str]) -> None:
    assert found(text) == expected


@pytest.mark.parametrize(
    'text',
    [
        'Call `/api/v2/gadgets/{gadgetName}/parts/{partNumber}/{revisionTag}` to read it.',
        'See `/api/v2/widgets/7781/history?ownerId=Q7&fromTime=1712345678901&toTime=1712345678999&status=open` for the list.',
        'See `/api/v2/blobs/widget-export/34XYZ5W6V7U8T9S0R1Q2P3N4M5` now.',
        f'Open `/api/v2/download/{RANDOM_24}/file` once.',
        f'Open /api/v2/download/{RANDOM_40[:31]}. Then stop.',
        f'Open `/api/v2/download/{UUID_VALUE}/file` once.',
        f'Read `/opt/app/{RANDOM_24}/config.yaml` once.',
        'Call `/v1/gadgets/{gadgetName}/parts/{partNumber}/{revisionTag}` to read it.',
        f'Open `/v2/download/{RANDOM_24}/file` once.',
    ],
    ids=[
        'placeholders',
        'query',
        'mixed id',
        'short segment',
        'short before a period',
        'uuid',
        'short directory',
        'placeholders after a version',
        'short segment after a version',
    ],
)
def test_a_route_whose_pieces_do_not_pass_gives_nothing(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'Open `/api/v2/download/{RANDOM_24}/` once.', f'/api/v2/download/{RANDOM_24}/'),
        (f'Open /api/v2/download/{RANDOM_24}/. Then stop.', f'/api/v2/download/{RANDOM_24}/'),
        (f'Open `/api/v2//download/{RANDOM_24}` once.', f'/api/v2//download/{RANDOM_24}'),
        (f'Open `/api/v2/page#{RANDOM_40}` once.', f'/api/v2/page#{RANDOM_40}'),
        (f'Open `/API/v2/download/{RANDOM_24}` once.', f'/API/v2/download/{RANDOM_24}'),
        (
            'See `api/v2/widgets/7781/history?ownerId=Q7&fromTime=1712345678901&toTime=1712345678999&status=open` now.',
            'api/v2/widgets/7781/history?ownerId=Q7&fromTime=1712345678901&toTime=1712345678999&status=open',
        ),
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
        'trailing slash',
        'trailing slash before a period',
        'empty segment',
        'hash',
        'capital first segment',
        'relative route',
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
def test_a_value_that_is_no_route_is_scored_whole(text: str, expected: str) -> None:
    assert found(text) == [expected]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [(JOINED_LINE, '{exportRef}/34XYZ5W6V7U8T9S0R1Q2P3N4M5'), (f'Open `/api/v2/verify/{SLASHED_40}` once.', SLASHED_40)],
    ids=['placeholder and mixed id', 'slash-holding value'],
)
def test_neighboring_segments_that_are_not_identifier_like_are_one_piece(text: str, expected: str) -> None:
    assert found(text) == [expected]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('See /api/v2/widgets/listAllWidgetRevisionsForGadgetV2 now.', 'listAllWidgetRevisionsForGadgetV2'),
        ('Read /srv/data/WidgetRevisionLedgerExportBatch2.log once.', 'WidgetRevisionLedgerExportBatch2.log'),
    ],
    ids=['route', 'absolute path'],
)
def test_a_long_plain_segment_is_judged_by_itself(text: str, expected: str) -> None:
    assert found(text) == [expected]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'see /api/v2/download/{RANDOM_24}/file](notes once', f'/api/v2/download/{RANDOM_24}/file](notes'),
        (f'see /api/v2/download/{RANDOM_40}](notes once', RANDOM_40),
    ],
    ids=['no piece passes', 'a piece passes'],
)
def test_a_token_with_a_link_mark_and_no_link_falls_back_to_the_whole_token(text: str, expected: str) -> None:
    assert found(text) == [expected]

"""Acceptance tests of how the default rules read an HTTP method and a route after a naming word, through the public API.

API documentation names an endpoint as a method word in capitals, one space and a path, as in
`POST /api/v1/widgets`, and a table row or a sentence often puts a naming word such as `token` or
`secret` a few words before it. Such a value has no secret shape, so it comes back as written,
while a method before anything that is no path keeps its reading. Every random value is drawn at
run time from a seeded maker.
"""

import random
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import Entropy
from secret_redactor.stages import default_rules

SEED = 20261217
"""The fixed seed of every generated value here."""

_rng = random.Random(SEED)

RANDOM_28 = synth.random_string(_rng, synth.ALNUM, 28)
"""A random value of letters and digits that the keywords stage reports after a naming word."""
RANDOM_32 = synth.random_string(_rng, synth.ALNUM, 32)
"""A random value of letters and digits that the entropy stage finds standing alone."""
RANDOM_16 = synth.random_string(_rng, synth.ALNUM, 16)
"""A random value of letters and digits shorter than the entropy stage's `min_length`."""

FIRST_LINE = 'To get a token, call `POST /api/v1/widgetsets` first.'
"""A sentence that names a token a few words before the endpoint that issues it."""

Finding = tuple[str, str, tuple[str, ...]]


def findings(text: str) -> list[Finding]:
    redaction = Redactor(default_rules()).redact_with_findings(text)
    return [(text[f.start : f.end], f.kind, f.stages) for f in redaction.findings]


def redact(text: str) -> str:
    return Redactor(default_rules()).redact(text)


def keywords_finding(text: str, kind: str = Kind.TOKEN) -> list[Finding]:
    """Return the keywords finding of the text between the first pair of backticks.

    Returns:
        One finding of that text with the given kind, by the keywords stage alone.
    """
    start = text.index('`') + 1
    return [(text[start : text.index('`', start)], kind, ('keywords',))]


def test_the_generated_values_give_what_these_tests_rely_on_when_they_stand_alone() -> None:
    def found(value: str) -> list[str]:
        return [value[span.start : span.end] for span in Entropy().detect(value)]

    assert found(RANDOM_32) == [RANDOM_32]
    assert found(RANDOM_28) == []
    assert found(RANDOM_16) == []


@pytest.mark.parametrize(
    'text',
    [
        FIRST_LINE,
        'The key list: `POST /api/v1/widgetsets/V2/gadgetrecords` returns every item.',
        '| Secret | `GET /api/v1/gadgets/1234` |',
        'Rotate the secret with `PATCH /api/v1/widgetsets/V2` and check `PATCH /api/v1/widgetsets/V2` later.',
        'The access key comes from `DELETE /api/v1/widgetsets/V2/gadgetrecords`.',
        'The key is `GET /api/v1/gadgets` and the route `GET /api/v1/gadgets/{id}` reads one.',
        'token: "GET /api/v1/widgetsets"',
        'The token is sent with `POST /api/v1/widgetsapi/A1/notifications` first.',
        '| Refresh the tokens | Gadget V2, Parts V2 | `POST /api/v2/gadgets/G7/partsync` |',
        '| Rotate the client secret | Gadget V2, Widgets | `POST /api/v2/gadgetsets` |',
        '| Widget | Gadget | renewing a token: use `GET /api/v2/widgets/7781` | 200; shown once a day |',
        '| The secret that every call sends | Gadget V2 | `PATCH /api/v2/gadgetsets/G7` `{"ref": "{G7}/items"}` |',
        '\n'.join(
            [
                FIRST_LINE,
                'Then call `POST /api/v1/widgetsets` again.',
                'See `POST /api/v1/widgetsets/{widgetId}/gadgets` for one item.',
                'Use `POST /api/v1/widgetsets/V2/items` for the next version.',
            ]
        ),
        'To get a token, call `HEAD /api/v1/widgetsets` first.',
        'To get a token, call `PUT /api/v1/widgetsets` first.',
        'To get a token, call `OPTIONS /api/v1/widgetsets` first.',
    ],
)
def test_a_method_and_a_route_after_a_naming_word_come_back_as_written(text: str) -> None:
    assert findings(text) == []
    assert redact(text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (
            'The token is `POST https://api.example.com/v1/widgets` here.',
            keywords_finding('The token is `POST https://api.example.com/v1/widgets` here.'),
        ),
        (
            '| 1 | Route and secrets | System | Unsigned `POST https://api.example.com/v1/widgets/events` | `400` from api |',
            [('POST https://api.example.com/v1/widgets/events', Kind.SECRET, ('keywords',))],
        ),
        (
            'To get a token, call `GET /api/v1/widgets?limit=10` first.',
            keywords_finding('To get a token, call `GET /api/v1/widgets?limit=10` first.'),
        ),
        (
            'To get a token, call `GET /api/v1/widgets/{id}` first.',
            keywords_finding('To get a token, call `GET /api/v1/widgets/{id}` first.'),
        ),
        (
            'The token goes with `GET /api/v1/stats/daily-report?limit=1&pageIndex=A1&sortBy=A2` here.',
            keywords_finding('The token goes with `GET /api/v1/stats/daily-report?limit=1&pageIndex=A1&sortBy=A2` here.'),
        ),
        (
            'To get a token, call `post /api/v1/widgetsets` first.',
            keywords_finding('To get a token, call `post /api/v1/widgetsets` first.'),
        ),
        (
            'To get a token, call `POST  /api/v1/widgetsets` first.',
            keywords_finding('To get a token, call `POST  /api/v1/widgetsets` first.'),
        ),
        (
            'To get a token, call `FETCH /api/v1/widgetsets` first.',
            keywords_finding('To get a token, call `FETCH /api/v1/widgetsets` first.'),
        ),
        (f'The token is `POST {RANDOM_28}` here.', keywords_finding(f'The token is `POST {RANDOM_28}` here.')),
        (
            f'| Refresh the tokens | Gadget V2, Parts V2 | `{RANDOM_28}` |',
            keywords_finding(f'| Refresh the tokens | Gadget V2, Parts V2 | `{RANDOM_28}` |'),
        ),
        (
            f'The token comes from `GET /api/v1/widgets?sig={RANDOM_32}` today.',
            [(f'GET /api/v1/widgets?sig={RANDOM_32}', Kind.TOKEN, ('keywords', 'entropy'))],
        ),
    ],
    ids=[
        'method and URL',
        'method and URL in a table row',
        'path with a query',
        'path with braces',
        'path with a longer query',
        'lowercase method',
        'two spaces',
        'capital word that is no method',
        'method before a value that is no path',
        'random value in a table row',
        'random query value',
    ],
)
def test_a_value_that_is_no_method_and_path_keeps_its_reading(text: str, expected: list[Finding]) -> None:
    assert findings(text) == expected


@pytest.mark.parametrize(
    'text',
    [
        'Call `POST /api/v1/widgetsets` first.',
        'To get a token, call `/api/v1/widgetsets` first.',
        'Send `POST /api/v1/widgetsapi/A1/notifications` first.',
        'To get a token, call `GET` `/api/v1/widgetsets/V2/gadgetrecords` first.',
    ],
    ids=['no naming word', 'bare path', 'no naming word before a longer route', 'method in its own backticks'],
)
def test_a_text_that_gives_no_finding_without_a_method_and_path_still_gives_none(text: str) -> None:
    assert findings(text) == []
    assert redact(text) == text


def test_a_long_random_segment_of_such_a_route_is_replaced_alone_and_the_method_and_route_stay_visible() -> None:
    text = f'The token comes from `GET /api/v1/widgets/{RANDOM_32}` today.'

    assert findings(text) == [(RANDOM_32, Kind.SECRET, ('entropy',))]
    assert redact(text) == 'The token comes from `GET /api/v1/widgets/[redacted secret 1]` today.'


def test_a_short_random_segment_of_such_a_route_is_left_to_the_model() -> None:
    text = f'The token comes from `GET /api/v1/widgets/{RANDOM_16}` today.'

    assert findings(text) == []
    assert redact(text) == text


@pytest.mark.model
def test_the_default_pipeline_leaves_a_method_and_a_route_after_a_naming_word_as_written(model_dir: Path) -> None:
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(FIRST_LINE)

    assert redaction.findings == ()
    assert redaction.text == FIRST_LINE


@pytest.mark.model
def test_the_default_pipeline_replaces_a_long_random_segment_of_such_a_route(model_dir: Path) -> None:
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(f'The token comes from `GET /api/v1/widgets/{RANDOM_32}` today.')

    assert RANDOM_32 not in redaction.text

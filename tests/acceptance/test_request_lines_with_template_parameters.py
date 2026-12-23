"""Acceptance tests of how the default rules read a request line whose path holds template parameters, through the public API.

API documentation names an endpoint with template parameters in braces, as in
`GET /api/{tenantId}/tokens/{tokenId}`, and a sentence or a table row often puts a word such as
`token` or `secret` before it. Such a line comes back as written after a naming word, while a
template that is not a whole segment, a template that holds another mark, a query and a lowercase
method keep their reading. The rules page documents these lines and the costs pinned here. Every
random value is drawn at run time from a seeded maker, and every case asserts that a second call
changes nothing.
"""

import random
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import Entropy
from secret_redactor.stages import builtin_token_shapes
from secret_redactor.stages import default_rules

SEED = 20261217
"""The fixed seed of the generated random values."""

_rng = random.Random(SEED)

RANDOM_28 = synth.random_string(_rng, synth.ALNUM, 28)
"""A random value of letters and digits shorter than the entropy stage's `min_length`."""
RANDOM_32 = synth.random_string(_rng, synth.ALNUM, 32)
"""A random value of letters and digits that the entropy stage finds standing alone."""
RANDOM_16 = synth.random_string(_rng, synth.ALNUM, 16)
"""A short random value of letters and digits."""

UUID = '5c1e9a2b-' + '7d3f-4a8c-' + 'b6e0-' + '2f9d4c7a1b38'
"""A made-up uuid, built from parts."""

SHAPED = synth.make_token(next(shape for shape in builtin_token_shapes() if shape.id == 'github-pat'), random.Random(20261219))
"""A made-up token of a built-in shape, made of letters, digits and `_`."""

Finding = tuple[str, str, tuple[str, ...]]


def redact(text: str) -> str:
    """Return the redacted text, after asserting that a second call gives it back unchanged."""
    redactor = Redactor(default_rules())
    redacted = redactor.redact(text)
    assert redactor.redact(redacted) == redacted
    return redacted


def findings(text: str) -> list[Finding]:
    redaction = Redactor(default_rules()).redact_with_findings(text)
    return [(text[f.start : f.end], f.kind, f.stages) for f in redaction.findings]


def test_the_generated_values_give_what_these_tests_rely_on() -> None:
    def found(value: str) -> list[str]:
        return [value[span.start : span.end] for span in Entropy().detect(value)]

    assert found(RANDOM_32) == [RANDOM_32]
    assert found(RANDOM_28) == []
    assert found(RANDOM_16) == []
    assert found('/api/{id}/' + RANDOM_28) == ['{id}/' + RANDOM_28]


@pytest.mark.parametrize(
    'text',
    [
        'token: `GET /api/{tenantId}/tokens/{tokenId}`',
        'token: `GET /api/{tenantId}/tokens/{tokenId}` returns 401',
        'token: "GET /users/{id}/tokens"',
        '| token | `DELETE /v1/{user_id}/keys/{key.id}` |',
        'api_token = "GET /api/{tenantId}/tokens"',
        'Rotate the secret with `PATCH /api/{tenantId}/secrets/{secretId}` first.',
        'token: `GET /api/{tenantId}/`',
    ],
    ids=[
        'backticks after a colon',
        'backticks before more words',
        'double quotes',
        'table row',
        'assignment',
        'sentence',
        'trailing slash',
    ],
)
def test_a_request_line_with_template_parameters_after_a_naming_word_comes_back_as_written(text: str) -> None:
    assert findings(text) == []
    assert redact(text) == text


@pytest.mark.parametrize(
    'text',
    [
        'token: `GET /api/{id:int}/x`',
        'token: `GET /api/v{version}/x`',
        'token: `GET /api/{id}?limit=10`',
        'token: `GET /api/{id}/items?limit=10`',
        'token: `get /api/{id}`',
        'token: `GET  /api/{id}`',
        'token: `GET ./api/{id}`',
        'token: `/api/{id}/tokens`',
    ],
    ids=[
        'template that holds a colon',
        'template inside a segment',
        'query after a template',
        'query after a later segment',
        'lowercase method',
        'two spaces',
        'relative start',
        'no method word',
    ],
)
def test_a_value_that_is_no_request_line_with_templates_keeps_its_reading(text: str) -> None:
    value = text[text.index('`') + 1 : -1]

    assert findings(text) == [(value, Kind.TOKEN, ('key-values', 'keywords'))]
    assert redact(text) == 'token: `[redacted token 1]`'


def test_a_request_line_in_prose_without_quotes_is_not_replaced() -> None:
    text = 'the token endpoint is GET /api/{tenantId}/tokens/{tokenId} and it fails'

    assert findings(text) == []
    assert redact(text) == text


def test_a_short_random_segment_after_a_template_comes_back_as_written() -> None:
    """A documented cost of the clause: a random segment whose piece stays short is left to the model."""
    text = 'token: `GET /api/{id}/' + RANDOM_16 + '`'

    assert findings(text) == []
    assert redact(text) == text


def test_a_random_segment_that_reaches_the_score_with_the_template_before_it_is_replaced_with_the_template() -> None:
    """A documented cost of the clause: the entropy stage reads the template and the segment as one piece."""
    text = 'token: `GET /api/{id}/' + RANDOM_28 + '`'

    assert findings(text) == [('{id}/' + RANDOM_28, Kind.SECRET, ('entropy',))]
    assert redact(text) == 'token: `GET /api/[redacted secret 1]`'


def test_a_long_random_segment_after_a_word_segment_is_replaced_alone() -> None:
    """A documented cost of the clause: a long random segment keeps its entropy finding."""
    text = 'token: `GET /api/{id}/keys/' + RANDOM_32 + '`'

    assert findings(text) == [(RANDOM_32, Kind.SECRET, ('entropy',))]
    assert redact(text) == 'token: `GET /api/{id}/keys/[redacted secret 1]`'


def test_a_uuid_after_a_word_segment_comes_back_as_written() -> None:
    """A documented cost of the clause: a uuid apart from a template is left to the model."""
    text = 'token: `GET /api/{id}/keys/' + UUID + '`'

    assert findings(text) == []
    assert redact(text) == text


def test_a_provider_token_in_a_segment_is_replaced_alone() -> None:
    text = 'token: `GET /api/{id}/keys/' + SHAPED + '`'

    assert findings(text) == [(SHAPED, Kind.TOKEN, ('token-shapes', 'entropy'))]
    assert redact(text) == 'token: `GET /api/{id}/keys/[redacted token 1]`'


@pytest.mark.model
def test_the_default_pipeline_leaves_a_request_line_with_template_parameters_as_written(model_dir: Path) -> None:
    text = 'token: `GET /api/{tenantId}/tokens/{tokenId}`'

    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)

    assert redaction.findings == ()
    assert redaction.text == text

"""A test name with a short prefix, as verification lists and test plans cite it, stays as written.

The name is a prefix of letters and digits with `_`, then a sentence in camel case, optionally followed by `()`.
A value of that shape under a secret name, after a naming word or in a credential position is replaced as before,
and a name outside the shape, a camel-case route segment without a prefix and a random value after a short prefix
are still reported. The cost: a generated value of exactly that shape stays as written with the rules alone.
Every name here is made up.
"""

import random
import string
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import default_rules

S = 'aParcelScannedAtTheDoorIsMarkedDelivered'
"""A made-up sentence in camel case."""
RNG = random.Random(20261222)


def findings(text: str) -> list[tuple[str, str, tuple[str, ...]]]:
    return [(text[found.start : found.end], found.kind, found.stages) for found in Redactor(default_rules()).find(text)]


def redacted(text: str) -> str:
    return Redactor(default_rules()).redact(text)


def test_a_verification_list_comes_back_as_written() -> None:
    text = '\n'.join(
        [
            '#### Automated checks',
            f'- p3_{S}: red on 4be19a0c2, green on 9d1f7e3a0',
            '- ship7_aParcelOnHoldKeepsItsInsurance(): green',
            '| inv3_aRefundIsSentOnceWhenTheCardIsDeclined | passed |',
        ]
    )

    assert findings(text) == []
    assert redacted(text) == text
    assert redacted(redacted(text)) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'API_TOKEN=p9_{S}', 'API_TOKEN=[redacted token 1]'),
        (f'password: p9_{S}', 'password: [redacted password 1]'),
        (f'the token p9_{S} works', 'the token [redacted token 1] works'),
    ],
)
def test_a_test_name_under_a_secret_name_or_after_a_naming_word_is_replaced(text: str, expected: str) -> None:
    assert redacted(text) == expected


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('See /api/v2/widgets/listAllWidgetRevisionsForGadgetV2 now.', 'listAllWidgetRevisionsForGadgetV2'),
        ('- p6_aParcelWithJSONBodyIsAcceptedOnce: green', 'p6_aParcelWithJSONBodyIsAcceptedOnce'),
    ],
)
def test_a_name_outside_the_shape_is_still_reported(text: str, value: str) -> None:
    assert findings(text) == [(value, Kind.SECRET, ('entropy',))]


def test_a_random_value_after_a_short_prefix_is_still_reported() -> None:
    value = 'x9_' + synth.random_string(RNG, synth.ALNUM, 32)

    assert findings(f'- {value}: green') == [(value, Kind.SECRET, ('entropy',))]


def test_a_generated_value_of_exactly_the_shape_stays_as_written() -> None:
    rng = random.Random(7)
    runs = (synth.random_string(rng, string.ascii_lowercase, 5) + synth.random_string(rng, synth.UPPER, 1) for _ in range(5))
    text = f'- x9_{"".join(runs)}{synth.random_string(rng, string.ascii_lowercase, 2)}: green'

    assert findings(text) == []
    assert redacted(text) == text


@pytest.mark.model
@pytest.mark.parametrize(
    'text',
    [
        f'- p3_{S}: red on 4be19a0c2, green on 9d1f7e3a0',
        'Green now: inv3_aRefundIsSentOnceWhenTheCardIsDeclined()',
        '- ord12_theQueueDrainsBeforeTheWorkerStops: red on 4be19a0c2, green on 9d1f7e3a0',
    ],
)
def test_the_default_pipeline_leaves_a_test_name_as_written(text: str, model_dir: Path) -> None:
    with Redactor.default(model_dir) as redactor:
        first = redactor.redact(text)
        second = redactor.redact(first)

    assert first == text
    assert second == first

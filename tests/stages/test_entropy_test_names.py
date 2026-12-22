"""Tests of the test name with a short prefix, which the entropy rule leaves as a whole value.

The prefix is one to eight ASCII letters, one to four digits and `_`; the sentence after it is ASCII letters and
digits in camel case that opens with a lowercase letter or with a capital and a lowercase letter, holds at least
three more word starts, no digit right before a lowercase letter, no three capitals in a row and at least three in
four of its letters lowercase; `()` may follow. Every name here is made up.
"""

import random
import string

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor.stages import Entropy
from secret_redactor.stages._harmless import is_harmless

RNG = random.Random(20261222)
S = 'aParcelScannedAtTheDoorIsMarkedDelivered'
"""A made-up sentence in camel case that opens with a lowercase letter."""
S_CAP = 'ParcelScannedAtTheDoorIsMarkedDelivered'
"""The same sentence opened with a capital and a lowercase letter."""


def r32() -> str:
    return synth.random_string(RNG, synth.ALNUM, 32)


def found(text: str) -> list[str]:
    spans = Entropy().detect(text)
    assert all(span.kind == Kind.SECRET for span in spans)
    return [text[span.start : span.end] for span in spans]


def harmless(value: str) -> bool:
    return is_harmless(value, 0, len(value))


LEFT = (
    f'p3_{S}',
    f'checkout3_{S}',
    f'tc1_{S}',
    f'tc1234_{S}',
    f'p4_{S_CAP}',
    'p5_aparcelscannedattheDoorIsmarkedKeptq',
    'p5_awvparcelzscannedxjatthe42DoorIsmarkedkq',
    'p3_aParcelDoorIsMarkedScannedQ7Z2',
    'p6_aParcelScannedAtADoorIsMarkedDelivered',
    f'p7_{S}()',
)
"""Test names at each bound on their accepted side: eight prefix letters, four digits, a capital opening, exactly
three word starts (one of them a digit run), exactly three in four letters lowercase, two capitals in a row, `()`."""


@pytest.mark.parametrize('value', LEFT)
def test_a_test_name_with_a_short_prefix_is_left(value: str) -> None:
    assert found(f'- {value}: green') == []
    assert harmless(value)


@pytest.mark.parametrize(
    'text',
    [
        f'p7_{S}: red',
        f'Then p7_{S}.',
        f'(see p7_{S})',
        f'call p7_{S}();',
        f'`p7_{S}` fails',
        f'"p7_{S}"',
        f'case=p9_{S}',
        f'name: p9_{S}',
    ],
)
def test_a_test_name_is_left_in_each_place_the_scored_form_takes_it(text: str) -> None:
    assert found(text) == []


REPORTED = (
    f'checkouts3_{S}',
    f'3_{S}',
    'tc_aRetryAfter30SecondsKeepsTheJobQueued',
    f'tc12345_{S}',
    f'p3{S}',
    f'p3-{S}',
    f'p3__{S}',
    f'p4_A{S_CAP}',
    f'p4_3{S_CAP}',
    'p5_aparcelscannedattheDoorIsmarkedkeptq',
    'p6_aRetryAfter2faCodesExpireIsReported',
    'p6_aParcelWithIOBodyIsAcceptedOnceAgain',
    'p6_aParcelWithJSONBodyIsAcceptedOnce',
    'p3_aParcelDoorMarkedYardKeptQ7Z2',
    'p6_aUserCanLogInAndOutOfTheAppAtAnyTime',
    f'p7_{S}(x)',
    'p8_aParcelScannedAtTheDöorIsMarkedDelivered',
    'aRetryAfter30SecondsKeepsTheJobQueued',
)
"""Values at each bound on its failing side: nine prefix letters, no letter, no digit, five digits, no `_`, a dash,
two `_`, two opening capitals, an opening digit, two word starts, a digit before a lowercase letter, three capitals
in a row, an acronym, fewer than three in four letters lowercase, short words, another tail, a letter outside
ASCII, and no prefix."""


@pytest.mark.parametrize('value', REPORTED)
def test_a_value_outside_the_shape_is_reported_as_before(value: str) -> None:
    assert found(f'- {value}: green') == [value]
    assert not harmless(value)


@pytest.mark.parametrize('prefix', ['x9_', 'tc12_'])
def test_a_random_value_after_a_short_prefix_is_reported(prefix: str) -> None:
    value = prefix + r32()

    assert found(f'- {value}: green') == [value]
    assert not harmless(value)


def test_a_name_qualified_by_its_suite_is_left() -> None:
    assert found(f'- ParcelTrackingTests.p5_{S}: green') == []


def generated_sentence(rng: random.Random) -> str:
    runs = (synth.random_string(rng, string.ascii_lowercase, 5) + synth.random_string(rng, synth.UPPER, 1) for _ in range(5))
    return ''.join(runs) + synth.random_string(rng, string.ascii_lowercase, 2)


@pytest.mark.parametrize('seed', range(20))
def test_a_generated_value_of_exactly_the_shape_is_left(seed: int) -> None:
    body = generated_sentence(random.Random(seed))

    assert found(f'- x9_{body}: green') == []
    assert harmless(f'x9_{body}')
    assert found(f'- x9-{body}: green') == [f'x9-{body}']

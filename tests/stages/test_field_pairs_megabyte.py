"""Time of the reading of pairs of fields: a megabyte of pairs takes about as long as the text with its field words renamed."""

import functools
import gc
import time

import pytest

from secret_redactor.stages import Entropy
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords

SLOWDOWN = 20
"""How many times longer a stage may take on a megabyte of pairs than on the same text with its field words renamed.

A megabyte of pairs holds an assignment or a naming word on every line where the renamed megabyte
holds none, so a stage that reads the pairs of a text once still takes a few times longer on it, and
up to about six times under the line tracing of a coverage run. A look through every pair of the text
for each name grows with the square of their number and passes the bound.
"""

MEGABYTE = 1_000_000

TEXTS = {
    'blank-joined': ('name=a value=b ', 'nome=a valor=b ', ''),
    'glued-in-one-token': ('Key=a,Value=b,', 'Kay=a,Valor=b,', ''),
    'heads-without-second-field': ('key: a\n', 'kay: a\n', 'value: b'),
}
"""Each text as its repeated unit with the field words, the same unit with them renamed, and the line that ends it."""

STAGES = {'KeyValues': KeyValues, 'Keywords': Keywords, 'Entropy': Entropy}


def megabyte(unit: str, ending: str) -> str:
    return unit * (MEGABYTE // len(unit)) + ending


def seconds_to_detect(stage: KeyValues | Keywords | Entropy, text: str) -> float:
    """Return the fewest seconds of three readings of a text, each right after a collection, so a pause does not count."""
    timings = []
    for _ in range(3):
        gc.collect()
        started = time.perf_counter()
        stage.detect(text)
        timings.append(time.perf_counter() - started)
    return min(timings)


@functools.cache
def renamed_seconds(stage_name: str, text_name: str) -> float:
    _, renamed, ending = TEXTS[text_name]
    return seconds_to_detect(STAGES[stage_name](), megabyte(renamed, ending.replace('value', 'valor')))


@pytest.mark.parametrize('text_name', list(TEXTS))
@pytest.mark.parametrize('stage_name', list(STAGES))
def test_a_megabyte_of_pairs_is_read_about_as_fast_as_the_text_with_its_field_words_renamed(
    stage_name: str, text_name: str
) -> None:
    unit, _, ending = TEXTS[text_name]
    text = megabyte(unit, ending)

    assert len(text) > 900_000
    assert seconds_to_detect(STAGES[stage_name](), text) < SLOWDOWN * renamed_seconds(stage_name, text_name)

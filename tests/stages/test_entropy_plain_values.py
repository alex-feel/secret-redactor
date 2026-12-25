"""Tests of how `Entropy` reads a public key token and a page cursor under a name that ends in a plain ending."""

import functools
import gc
import random
import time

import pytest

from benchmark import synth
from secret_redactor.stages import Allowlist
from secret_redactor.stages import Entropy
from tests.stages.allowlist_marks import token
from tests.stages.plain_names import WITHOUT_PLAIN_ENDINGS
from tests.stages.plain_names import base64_cursor
from tests.stages.plain_names import cursor
from tests.stages.plain_names import hex_digits

ENTROPY = Entropy()
WITHOUT_ENDINGS = Entropy(naming_words=WITHOUT_PLAIN_ENDINGS)
"""An `Entropy` whose naming words hold no plain ending, so it scores a value under a name that ends in one as any other."""

LONG = cursor(7, 38)
RANDOM = cursor(8, 40)


def found(text: str, stage: Entropy = ENTROPY) -> list[str]:
    return [text[span.start : span.end] for span in stage.detect(text)]


def test_a_public_key_token_and_the_type_name_glued_after_it_give_no_finding() -> None:
    text = f'Lib, PublicKeyToken={hex_digits(3)}],[Lib.Core.Invoice, Lib]]'

    assert found(text, WITHOUT_ENDINGS) != []
    assert found(text) == []


def test_a_base64_cursor_gives_no_finding() -> None:
    text = f'NextToken={base64_cursor(4)}'

    assert found(text, WITHOUT_ENDINGS) != []
    assert found(text) == []


@pytest.mark.parametrize(
    'text',
    [
        f'nextToken={cursor(5, 30)}&client_secret={RANDOM}',
        f'nextToken={cursor(5, 10)}.{cursor(6, 10)}.{cursor(9, 10)}',
        f'ContinuationToken: 1!48!{cursor(10, 40)}--',
        f'Authorization: Bearer nextPageToken = {LONG}',
    ],
    ids=['ampersand', 'dots', 'blob marker', 'credential position'],
)
def test_a_value_that_is_no_plain_value_keeps_its_finding(text: str) -> None:
    assert found(text) == found(text, WITHOUT_ENDINGS) != []


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'PublicKeyToken={cursor(1, 16)}]].Run()', f'{cursor(1, 16)}]].Run()'),
        (f'PublicKeyToken={hex_digits(2, 17)}]].Run()', f'{hex_digits(2, 17)}]].Run()'),
        (f'<!-- nextPageToken={cursor(1)} -->', cursor(1)),
    ],
    ids=['mixed', 'seventeen hex', 'html comment'],
)
def test_a_passing_piece_under_a_plain_name_gives_its_value_alone(text: str, value: str) -> None:
    assert found(text, WITHOUT_ENDINGS) == [value]
    assert found(text) == [value]


@pytest.mark.parametrize('text', [f'PublicKeyToken={hex_digits(2, 17)}', 'PublicKeyToken=NULL]],'])
def test_a_short_value_in_public_key_token_position_gives_no_finding(text: str) -> None:
    assert found(text) == found(text, WITHOUT_ENDINGS) == []


@pytest.mark.parametrize('form', ['"nextPageToken": "{value}"', 'nextPageToken: {value}', 'nextPageToken = {value}'])
def test_a_cursor_apart_from_its_name_gives_no_finding(form: str) -> None:
    text = form.format(value=LONG)

    assert found(text, WITHOUT_ENDINGS) == [LONG]
    assert found(text) == []


@pytest.mark.parametrize(
    'text',
    [f'sid={RANDOM};nextToken = {LONG}', f'{RANDOM}.nextToken: {LONG}', f'sid={RANDOM};nextToken={LONG}'],
    ids=['apart', 'dotted', 'glued'],
)
def test_a_cursor_whose_name_a_finding_takes_keeps_its_finding(text: str) -> None:
    assert LONG in found(text)
    assert found(text) == found(text, WITHOUT_ENDINGS)


def test_a_cursor_whose_name_no_finding_takes_gives_none() -> None:
    assert found(f'svc.nextToken: {LONG}') == []


def test_many_public_key_tokens_in_an_assembly_list_give_no_finding() -> None:
    rng = random.Random(12)
    lines = [
        f'Lib.Part{index}, Version=1.0.{index}.0, Culture=neutral, PublicKeyToken={synth.make_hex(rng, 16)}'
        for index in range(300)
    ]

    assert found('\n'.join(lines)) == []


MEGABYTE_LINES = 9_000
SLOWDOWN = 5
"""How many times longer `Entropy` may take on lines of plain-named values than on the same lines under a plain word.

A reading linear in the text stays within a small factor; one that tests every plain name against
every finding grows with the square of the number of names and passes it.
"""


def megabyte(name: str) -> str:
    rng = random.Random(13)
    return '\n'.join(
        ' '.join(f'{name}={synth.random_string(rng, synth.ALNUM, 24)}' for _ in range(3)) for _ in range(MEGABYTE_LINES)
    )


def seconds_to_detect(stage: Entropy | Allowlist, text: str) -> float:
    """Return the fewest seconds of three readings of a text, each right after a collection, so a pause does not count."""
    timings = []
    for _ in range(3):
        gc.collect()
        started = time.perf_counter()
        stage.detect(text)
        timings.append(time.perf_counter() - started)
    return min(timings)


@functools.cache
def plain_word_seconds() -> float:
    return seconds_to_detect(ENTROPY, megabyte('nextItem'))


def test_a_megabyte_of_plain_named_values_is_read_about_as_fast_as_under_a_plain_word() -> None:
    text = megabyte('nextToken')

    assert len(text) > 900_000
    assert found(text) == []
    assert ENTROPY.detect(megabyte('nextItem')) != []
    assert seconds_to_detect(ENTROPY, text) < SLOWDOWN * plain_word_seconds()


def many_plain_names(joint: str) -> str:
    rng = random.Random(14)
    return joint.join(f'nextToken={synth.random_string(rng, synth.ALNUM, 24)}' for _ in range(2_000))


@pytest.mark.parametrize(
    ('stage', 'joint', 'count'),
    [(ENTROPY, '&', 1), (Allowlist(), '&', 0), (ENTROPY, ';', 33), (Allowlist(), ';', 33)],
    ids=['entropy &', 'allowlist &', 'entropy ;', 'allowlist ;'],
)
def test_one_token_of_many_plain_names_is_read_in_linear_time(stage: Entropy | Allowlist, joint: str, count: int) -> None:
    text = many_plain_names(joint)
    started = time.perf_counter()
    spans = stage.detect(text)
    assert time.perf_counter() - started < 5
    assert len(spans) == count


def test_the_marks_on_one_token_of_many_plain_names_are_whole_cursors_no_finding_touches() -> None:
    text = many_plain_names(';')
    marks = Allowlist().detect(text)
    reported = ENTROPY.detect(text)

    assert {span.kind for span in marks} == {'page cursor'}
    assert {span.end - span.start for span in marks} == {24}
    assert {text[span.start - len('nextToken=') : span.start] for span in marks} == {'nextToken='}
    assert not any(mark.start < span.end and span.start < mark.end for mark in marks for span in reported)
    assert found(many_plain_names('&')) == [many_plain_names('&')[len('nextToken=') :]]


def test_text_without_a_plain_name_is_read_as_without_the_plain_endings() -> None:
    rng = random.Random(15)
    for _ in range(200):
        text = ' '.join(
            rng.choice(
                [
                    f'password={synth.make_password(rng, 20)}',
                    f'api_key: {synth.random_string(rng, synth.ALNUM, 40)}',
                    token(rng.choice(['github-pat', 'aws-access-token', 'jwt']), rng.randrange(100)),
                    f'sha={synth.make_hex(rng, 40)}',
                    'see the docs at https://example.com/docs',
                    synth.random_string(rng, synth.BASE64, rng.randint(16, 48)),
                ]
            )
            for _ in range(rng.randint(1, 5))
        )
        assert ENTROPY.detect(text) == WITHOUT_ENDINGS.detect(text), text

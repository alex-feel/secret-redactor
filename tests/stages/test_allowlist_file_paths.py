"""Tests of what the allowlist marks around a file path that the entropy stage leaves."""

import random
import re

import pytest

from benchmark import synth
from tests.stages.allowlist_marks import marked
from tests.stages.uuid_draws import scored

MIRROR = 'alpha/delta/q7z-overrides/settings.json'
WINDOWS_MIRROR = 'C:\\alpha\\delta\\q7z-overrides\\settings.json'
PLAIN_PART = re.compile(r'[^\W\d_]+\d*|\d+')


def odd_value(length: int = 8) -> str:
    rng = random.Random(20261218)
    while PLAIN_PART.fullmatch(value := synth.random_string(rng, synth.LOWER_ALNUM, length)):
        pass
    return value


@pytest.mark.parametrize(
    ('text', 'target'),
    [
        (f'[notes]: {MIRROR}', MIRROR),
        (f'[notes]: {MIRROR} "Title"', MIRROR),
        (f'[notes]: {WINDOWS_MIRROR}', WINDOWS_MIRROR),
        (f'[notes]: vault/backups/{odd_value()}/payments-db.sql.gz', f'vault/backups/{odd_value()}/payments-db.sql.gz'),
    ],
    ids=['bare', 'with a title', 'windows', 'random short part'],
)
def test_the_target_of_a_reference_definition_is_marked_whole(text: str, target: str) -> None:
    assert marked(text) == [(target, 'link target')]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'see `{MIRROR}` here', []),
        (f'see {MIRROR} here', []),
        (f'Edit [setup]({MIRROR}) now', [(MIRROR, 'link target')]),
        (f'config_file={MIRROR}', []),
        ('[notes]: qa/Rh8ubx31/worker-builds-to-preview.json', []),
    ],
    ids=['backticks', 'prose', 'inline link target', 'plain name', 'reference definition still reported'],
)
def test_other_surroundings_are_marked_as_before(text: str, expected: list[tuple[str, str]]) -> None:
    assert marked(text) == expected


@pytest.mark.parametrize(
    ('template', 'target'),
    [
        ('[shot]: uploads/{U}.png', 'uploads/{U}.png'),
        ('[shot]: uploads/{U}.png "Shot"', 'uploads/{U}.png'),
        ('[hook]: st.{U}', 'st.{U}'),
    ],
    ids=['path', 'path with a title', 'word joined by a dot'],
)
def test_the_target_of_a_reference_definition_that_joins_a_uuid_to_plain_parts_is_marked(template: str, target: str) -> None:
    text, first, _ = scored(template)
    assert marked(text) == [(target.format(U=first), 'link target')]


def test_the_target_of_a_reference_definition_with_a_random_part_beside_a_uuid_stays_unmarked() -> None:
    text, _, _ = scored('[shot]: qZxWvBnMpLkJ/{U}.png')
    assert marked(text) == []

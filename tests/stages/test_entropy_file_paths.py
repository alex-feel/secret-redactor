"""Tests of the entropy stage on a file path whose parts are plain but for one short lowercase part."""

import random
import re

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import Entropy
from secret_redactor.stages import default_rules

MIRRORS = [
    'alpha/delta/q7z-overrides/settings.json',
    'charlie/delta/q7z-overrides/settings.json',
    'alpha/delta/overlays-stg/xy58b-3.json',
    'qa/rh8ubx31/worker-builds-to-preview.json',
    'deploy/e2e-suites/smoke-run-nightly.yaml',
]
"""Made-up paths whose one part outside the identifier grammar is a short run of lowercase letters and digits."""

PLAIN_PART = re.compile(r'[^\W\d_]+\d*|\d+')
"""A part the identifier-like shape accepts: letters, letters followed by digits, or digits."""


def found(text: str) -> list[str]:
    spans = Entropy().detect(text)
    assert all(span.kind == Kind.SECRET for span in spans)
    return [text[span.start : span.end] for span in spans]


def surroundings(path: str) -> list[str]:
    windows = path.replace('/', '\\')
    return [
        f'see {path} here',
        f'The file is {path}.',
        f'see `{path}` here',
        f'Use `{path}`, then',
        f'Run `{path}`; next',
        f'It is `{path}`. Next',
        f'(`{path}`).',
        f'see "{path}" here',
        f'Edit [`{path}`]({path}) now',
        f'Run ./{path} now',
        f'see `{windows}` here',
        f'see `C:\\{windows}` here',
        f'see C:\\{windows} here',
    ]


@pytest.mark.parametrize('text', [text for path in MIRRORS for text in surroundings(path)])
def test_a_path_with_one_short_lowercase_part_is_left_in_every_surrounding(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    'path',
    [
        'alpha/delta/q7z9q7z9-overrides/settings.json',
        'alpha/delta/9q7z-overrides/settings.json',
        'alpha/delta/q7z-overrides/settings.JSON',
        'qa/rh8ubx31/worker-builds-to-preview.yamlx',
        'alpha/delta/q7z-overrides/settings.c',
        'qa/rh8ubx31/w\u00f6rker-builds-to-preview.json',
        'alpha/delta/q7z_overrides@settings:v2.json',
        '/Qa/rh8ubx31/worker-builds-to-preview.json',
    ],
    ids=[
        'eight characters',
        'leading digit',
        'capital extension',
        'five-letter extension',
        'one-letter extension',
        'part of another alphabet',
        'underscore, at sign and colon',
        'absolute without route shape',
    ],
)
def test_the_odd_part_may_stand_anywhere_within_the_bounds(path: str) -> None:
    assert found(f'see `{path}` now') == []


@pytest.mark.parametrize(
    'text',
    ['NOTE=alpha/delta/q7z-overrides/settings.json', 'deployment_configuration_file=alpha/q7z-x/settings.json'],
    ids=['value long enough to score', 'value too short to score'],
)
def test_a_path_under_a_plain_name_is_left_with_its_name(text: str) -> None:
    assert found(text) == []


def test_a_path_the_relative_path_test_does_not_read_as_words_is_replaced_under_a_secret_name() -> None:
    """An extension of one capital fails the extension bound, so the path is read as a value of the name."""
    text = 'token=alpha/delta/q7z-overrides/Settings.R'

    assert Redactor(default_rules()).redact(text) == 'token=[redacted token 1]'


@pytest.mark.parametrize(
    'text',
    [
        'see `qa/Rh8ubx31/worker-builds-to-preview.json` now',
        'see `qa/rh8\u00fcbx31/worker-builds-to-preview.json` now',
        'see `qa/rh8ubx31/q7z-builds-to-preview.json` now',
        'see `qa/rh8ubx31/rh8ubx31-builds-to-preview.json` now',
        'see `qa-rh8ubx31-worker-builds-to-preview.json` now',
        'see `qa/rh8ubx31/worker+builds-to-preview.json` now',
        'see alpha/delta/q7z-overrides/settings.json;beta/delta/overlays/values.yaml now',
        'see abcdefghijklmnopqrstuvwxyz12345/.json now',
    ],
    ids=[
        'capital in the part',
        'letter outside ASCII',
        'two odd parts',
        'the same odd part twice',
        'no slash',
        'plus sign',
        'two paths joined by a semicolon',
        'two parts',
    ],
)
def test_a_path_outside_the_bounds_is_reported_whole_as_before(text: str) -> None:
    path = text.split('`')[1] if '`' in text else text.split(' ')[1]

    assert found(text) == [path]


@pytest.mark.parametrize(
    'text',
    [
        'see `alpha/delta/q7z9q7z9q-overrides/settings.json` now',
        'see `qa/rh8ubx31/worker-builds-to-preview.mp4` now',
        'see `qa/rh8ubx31/worker-builds-to-preview.js2` now',
        'see `qa/rh8ubx31/worker-builds-to-preview.jsonld` now',
        'see `alpha/delta/q7z-overrides/settings.Json5` now',
        'see `qa/rh8ubx31/worker-builds-to-preview.js\u00f6n` now',
        'see `qa/rh8ubx31/worker-builds-to-preview.json:12:5` now',
        'see `qa/rh8ubx31/worker-builds-to-preview` now',
        'see `alpha/delta/q7z-overrides/settings.json.` now',
    ],
    ids=[
        'nine characters',
        'extension with a digit',
        'extension of letters and a digit',
        'six-letter extension',
        'extension of mixed case and a digit',
        'extension with a letter outside ASCII',
        'line and column',
        'no extension',
        'sentence mark inside backticks',
    ],
)
def test_a_path_whose_one_odd_part_is_shorter_than_min_length_is_left_without_an_extension_too(text: str) -> None:
    """The odd part is bounded by the stage's `min_length`, and a path with no hex run needs no extension."""
    assert found(text) == []


def test_a_route_piece_with_two_odd_parts_is_still_reported() -> None:
    value = synth.random_string(random.Random(20261218), synth.ALNUM, 32)

    assert found(f'see /api/v2/a9b-cdef/{value}/files.yaml now') == [f'a9b-cdef/{value}']


@pytest.mark.parametrize(
    'text',
    [
        'see /alpha/delta/q7z-overrides/settings.json now',
        'see /srv/app/../e2e-nightlyreleasecandidatebuilds.yaml now',
        'see /api/v1/files?path=alpha/delta/q7z-overrides/settings.json now',
    ],
    ids=['a route of plain segments', 'a run after two dots', 'a query value'],
)
def test_a_route_piece_that_is_such_a_path_is_left(text: str) -> None:
    assert found(text) == []


def test_a_neighbor_after_a_semicolon_keeps_the_whole_token_reported() -> None:
    session = synth.random_string(random.Random(31), synth.ALNUM, 40)
    value = f'alpha/delta/q7z-overrides/settings.json;session={session}'

    assert found(f'cfg: {value}') == [value]


def test_a_path_beside_a_verification_record_is_left() -> None:
    record = synth.random_string(random.Random(24), synth.ALNUM, 24)

    assert found(f'Value: example-site-verification={record} see `alpha/delta/q7z-overrides/settings.json` here') == []


def test_a_path_joined_to_a_verification_record_is_scored_as_the_rest_of_its_token() -> None:
    record = synth.random_string(random.Random(24), synth.ALNUM, 24)

    assert found(f'example-site-verification={record};cfg=alpha/delta/q7z-overrides/settings.json') == [
        ';cfg=alpha/delta/q7z-overrides/settings.json'
    ]


def odd_values() -> list[tuple[str, str]]:
    """Return twelve seeded values outside the identifier grammar, with the alphabet each was drawn from."""
    rng = random.Random(20261218)
    values: list[tuple[str, str]] = []
    for alphabet in (synth.LOWER_ALNUM, synth.LOWER_HEX):
        for length in (6, 8):
            drawn: list[str] = []
            while len(drawn) < 3:
                value = synth.random_string(rng, alphabet, length)
                if not PLAIN_PART.fullmatch(value):
                    drawn.append(value)
            values.extend((value, alphabet) for value in drawn)
    return values


ODD_VALUES = odd_values()


def backup_line(value: str) -> str:
    return f'see `vault/backups/{value}/payments-db.sql.gz` now'


@pytest.mark.parametrize(('value', 'alphabet'), ODD_VALUES, ids=[value for value, _ in ODD_VALUES])
def test_a_random_lowercase_value_as_the_one_odd_part_is_left(value: str, alphabet: str) -> None:
    """A lowercase value is reported once it has `min_length` characters; a hex value is left at any length."""
    capital = next(index for index, character in enumerate(value) if character.isalpha())
    capitalized = value[:capital] + value[capital].upper() + value[capital + 1 :]
    rng = random.Random(value)
    min_length = Entropy().min_length
    longest = value + synth.random_string(rng, alphabet, min_length - 1 - len(value))
    lengthened = longest + synth.random_string(rng, alphabet, 1)

    assert found(backup_line(value)) == []
    assert found(backup_line(capitalized)) == [f'vault/backups/{capitalized}/payments-db.sql.gz']
    assert found(backup_line(longest)) == []
    if alphabet == synth.LOWER_HEX:
        assert found(backup_line(lengthened)) == []
    else:
        assert found(backup_line(lengthened)) == [f'vault/backups/{lengthened}/payments-db.sql.gz']

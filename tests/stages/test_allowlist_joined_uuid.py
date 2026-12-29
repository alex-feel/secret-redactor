"""Tests of the allowlist mark on a path or a file name that joins a uuid to plain parts."""

import functools
import random
import time
import uuid
from collections.abc import Callable

import pytest

from secret_redactor.stages import DEFAULT_ENDPOINT_SUFFIXES
from secret_redactor.stages import Allowlist
from secret_redactor.stages import Entropy
from secret_redactor.stages._allowlist_regions import joined_uuid_path
from secret_redactor.stages._allowlist_regions import whole_values
from secret_redactor.stages._endpoint_suffixes import endpoint_pattern
from secret_redactor.stages._entropy_shapes import UuidJoinBounds
from secret_redactor.stages._text import TextView
from tests.stages.allowlist_marks import marked
from tests.stages.uuid_draws import pair

U, V = pair('joined uuid marks')
"""Two drawn uuids, written `<U>` and `<V>` in the lines below."""
KIND = 'joined uuid'


def fill(template: str) -> str:
    return template.replace('<U>', U).replace('<V>', V)


MARKS = [
    ('saved to uploads/<U>.png', ['uploads/<U>.png']),
    ('rotated /var/log/app/session-<U>.log', ['/var/log/app/session-<U>.log']),
    ('cache C:\\Users\\runner\\AppData\\Local\\Temp\\<U>.tmp', ['C:\\Users\\runner\\AppData\\Local\\Temp\\<U>.tmp']),
    ('media at ./recordings/<V>.mp4', ['./recordings/<V>.mp4']),
    ('wrote session-<U>.log today', ['session-<U>.log']),
    ('moved tenants/<U>/jobs/<V>', ['tenants/<U>/jobs/<V>']),
    ('kept ~/cache/<U>.bin', ['~/cache/<U>.bin']),
    ('kept logs/<U>/qZxWvBn for later', ['logs/<U>/qZxWvBn']),
    ('See uploads/<U>.png.', ['uploads/<U>.png']),
    ('(see uploads/<U>.png)', ['uploads/<U>.png']),
    ('path "uploads/<U>.png" written', ['uploads/<U>.png']),
    ('GET /<U> returned', ['/<U>']),
    ('dir C:\\data\\<U>\\', ['C:\\data\\<U>\\']),
    ('file: logs/session-<U>.log', ['logs/session-<U>.log']),
    ('output_path = "exports/<U>.csv"', ['exports/<U>.csv']),
    ('UPLOAD_FILE=uploads/<U>.png', ['UPLOAD_FILE=uploads/<U>.png']),
    ('token_path = keys/<U>.pem', []),
    ('api_key: uploads/<U>.png', []),
    ('PASSWORD_FILE=/run/secrets/<U>.txt', ['PASSWORD_FILE=']),
    ('{\\"token\\":\\"<U>\\"}', []),
    ("{\\'id\\':\\'<U>\\'}", []),
    ('request <U> failed', []),
    ('queued job_<U> now', []),
    ('got <U>:name back', []),
    ('pair <U>-<V> done', []),
    ('key mob-<U> used', []),
    ('saved qZxWvBnMkLpQ/<U>.png', []),
    ('file <U>.backup1 kept', []),
    ('host <U>.internal up', []),
    ('[shot](uploads/<U>.png)', []),
    ('[shot]: uploads/<U>.png', []),
    ('open https://files.example.com/uploads/<U>.png now', []),
    ('"C:\\\\data\\\\<U>.tmp"', ['C:\\\\data\\\\<U>.tmp']),
    ('part uploads/<U>.mp4 and <U>.7z', ['uploads/<U>.mp4']),
    ('use mob-<U> here', []),
    ('read docs/setup.md first', []),
    ('font <U>.woff2 kept', ['<U>.woff2']),
    ('file <U>.backup kept', []),
    ('file <U>.12345 kept', []),
    ('run as corp\\<U> now', ['corp\\<U>']),
    ('run <U>\\ now', []),
    ('at uploads/<U>.png:42 here', ['uploads/<U>.png:42']),
    ('{\\"path\\":\\"uploads/<U>.png\\"}', ['uploads/<U>.png']),
    ('the key is at /keys/<U>.pem', ['/keys/<U>.pem']),
    ('the api key is uploads/<U>.png', []),
    ('login --password ./cache/<U>.bin', ['./cache/<U>.bin']),
    ('file: <U>', []),
    ('UPLOAD_ID=<U>', []),
    ('report_name: <U>.pdf', ['<U>.pdf']),
    ('file:logs/session-<U>.log', ['file:logs/session-<U>.log']),
    ('api_key = /var/log/app/session-<U>.log', []),
    ('key_file=./keys/<U>.pem', ['key_file=./keys/<U>.pem']),
    ('open https://<U>@api.example.com/v1/items now', []),
    ('open https://tok123@files.example.com/uploads/<U>.png now', []),
    ('url=https://files.example.com/uploads/<U>.png', []),
    ('clone git@files.example.com:team/<U>.git now', ['git@files.example.com:team/<U>.git']),
    ('mail <U>@reply.example.com now', ['<U>@reply.example.com']),
    ('host <U>.svc.cluster.local up', ['<U>.svc.cluster.local']),
    ('pull registry.example.com/team/worker:<U> now', ['registry.example.com/team/worker:<U>']),
    ('[shot](uploads/<U>.png "the shot")', []),
    ('[uploads/<U>.png](uploads/<V>.png)', ['uploads/<U>.png']),
]


@pytest.mark.parametrize(('template', 'expected'), MARKS)
def test_a_path_or_file_name_that_joins_a_uuid_to_plain_parts_is_marked(template: str, expected: list[str]) -> None:
    text = fill(template)

    assert [value for value, kind in marked(text) if kind == KIND] == [fill(value) for value in expected]


def kinds_over(text: str, piece: str) -> set[str]:
    """Return the kinds of the marks that cover every character of the first occurrence of a piece."""
    start = text.index(piece)
    return {span.kind for span in Allowlist().detect(text) if span.start <= start and start + len(piece) <= span.end}


def kinds_touching(text: str, piece: str) -> set[str]:
    """Return the kinds of the marks that hold any character of the first occurrence of a piece."""
    start = text.index(piece)
    return {span.kind for span in Allowlist().detect(text) if span.start < start + len(piece) and start < span.end}


@pytest.mark.parametrize(
    ('template', 'piece', 'kind'),
    [
        ('request <U> failed', '<U>', 'uuid'),
        ('[shot](uploads/<U>.png)', 'uploads/<U>.png', 'link target'),
        ('[shot]: uploads/<U>.png', 'uploads/<U>.png', 'link target'),
        ('[shot](uploads/<U>.png "the shot")', 'uploads/<U>.png', 'link target'),
        ('[uploads/<U>.png](uploads/<V>.png)', 'uploads/<V>.png', 'link target'),
        ('open https://files.example.com/uploads/<U>.png now', '<U>', 'url part'),
        ('url=https://files.example.com/uploads/<U>.png', '<U>', 'url part'),
        ('open https://tok123@files.example.com/uploads/<U>.png now', '<U>', 'url part'),
    ],
)
def test_the_other_kinds_over_a_uuid_stand_as_they_are(template: str, piece: str, kind: str) -> None:
    text = fill(template)

    assert kind in kinds_over(text, fill(piece))
    assert KIND not in kinds_touching(text, fill(piece))


@pytest.mark.parametrize(
    ('template', 'piece'),
    [
        ('file: <U>', '<U>'),
        ('UPLOAD_ID=<U>', '<U>'),
        ('open https://<U>@api.example.com/v1/items now', '<U>'),
        ('open https://tok123@files.example.com/uploads/<U>.png now', 'tok123'),
    ],
)
def test_a_bare_uuid_under_a_plain_name_and_a_url_user_stay_unmarked(template: str, piece: str) -> None:
    text = fill(template)

    assert kinds_touching(text, fill(piece)) == set()


@pytest.mark.parametrize(
    ('template', 'expected'),
    [
        ('uploads/<U>.png', True),
        ('corp\\<U>', True),
        ('<U>.a', True),
        ('<U>.woff2', True),
        ('qZxWvBn/<U>', True),
        ('<U>', False),
        ('job_<U>', False),
        ('<U>\\', False),
        ('<U>.backup', False),
        ('<U>.12345', False),
        ('<U>.7z', False),
        ('uploads/x<U>.png', False),
        ('qZxWvBnM/<U>', False),
        ('logs/<U>/qZxWvBn', True),
        ('logs/<U>/qZxWvBnM', False),
    ],
)
def test_a_path_or_file_name_test_with_the_default_bounds(template: str, expected: bool) -> None:
    assert joined_uuid_path(fill(template), UuidJoinBounds()) is expected


def test_the_path_or_file_name_test_uses_the_bounds_it_is_given() -> None:
    value = fill('qZxWvBnM/<U>')

    assert not joined_uuid_path(value, UuidJoinBounds())
    assert joined_uuid_path(value, UuidJoinBounds(min_mean_word_length=0))


MEGABYTE = 1_000_000
SLOWDOWN = 5
"""How many times longer the reading of lines with links may take than the reading of lines without one."""


@functools.cache
def megabyte(template: str) -> TextView:
    rng = random.Random(f'joined uuid megabyte:{template}')
    lines: list[str] = []
    size = 0
    while size < MEGABYTE:
        line = template.replace('<U>', str(uuid.UUID(int=rng.getrandbits(128))))
        lines.append(line)
        size += len(line) + 1
    return TextView('\n'.join(lines))


def fewest_seconds(read: Callable[[TextView], object], view: TextView) -> float:
    """Return the fewest seconds of three readings of a view, so a pause of the machine does not count."""
    timings = []
    for _ in range(3):
        started = time.perf_counter()
        read(view)
        timings.append(time.perf_counter() - started)
    return min(timings)


def read_whole_values(view: TextView) -> object:
    return list(whole_values(view, UuidJoinBounds(), endpoint_pattern(DEFAULT_ENDPOINT_SUFFIXES), Entropy().min_length))


@pytest.mark.parametrize('template', ['[shot](uploads/<U>.png)', '[doc](docs/setup.md) saved to uploads/<U>.png'])
def test_the_reading_of_lines_with_links_takes_about_as_long_as_of_lines_without(template: str) -> None:
    plain = fewest_seconds(read_whole_values, megabyte('saved to uploads/<U>.png'))

    assert fewest_seconds(read_whole_values, megabyte(template)) < SLOWDOWN * plain

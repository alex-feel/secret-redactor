"""Tests of the file named by a uuid, which the entropy rule leaves as written.

Upload and export services name a stored file by a uuid and its original extension, as in `<uuid>.json`. Such a name
is a uuid, a dot and one to five ASCII letters; a longer extension, one with a digit, a second extension or anything
glued before or after the name keeps it scored.
"""

import random
import uuid

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor.stages import Entropy
from secret_redactor.stages._harmless import is_harmless
from tests.stages import russian
from tests.stages import unspaced as u

_UUIDS = random.Random(20261222)
_DRAWN = [str(uuid.UUID(int=_UUIDS.getrandbits(128))) for _ in range(13)]
U = _DRAWN[2]
"""A made-up uuid whose file names the entropy rule reports when it reads them as any other candidate."""
U2 = _DRAWN[12]
"""A second such uuid."""

_LETTERS = random.Random(20261223)
R12 = synth.random_string(_LETTERS, synth.ALNUM, 12)
R24 = synth.random_string(_LETTERS, synth.ALNUM, 24)
R32 = synth.random_string(_LETTERS, synth.ALNUM, 32)


def found(text: str) -> list[str]:
    spans = Entropy().detect(text)
    assert all(span.kind == Kind.SECRET for span in spans)
    return [text[span.start : span.end] for span in spans]


def harmless(value: str) -> bool:
    return is_harmless(value, 0, len(value))


@pytest.mark.parametrize(
    'text',
    [
        f'{U}.json',
        f'{U}.xhtml',
        f'{U}.PNG',
        f'{U}.Json',
        f'{U.upper()}.png',
        f'{U}.p',
        f'`{U}.json`',
        f'"{U}.json"',
        f'(saved as {U}.png)',
        f'({U}.png)',
        f'({U}.png).',
        f'Uploaded {U}.json.',
        f'Is it {U}.json?',
        f'{U}.json: not found',
        f'{U}.json),',
        f'[{U}.json]',
        f'file:{U}.png',
        f'file={U}.json',
        f'--file={U}.png',
        f'name: {U}.json',
        f'"file": "{U}.json"',
        f'The upload returned {U}.json and the export {U2}.png.',
    ],
)
def test_a_file_named_by_a_uuid_is_left(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize('value', [f'{U}.json', f'{U}.p', f'{U}.xhtml', f'{U}.PNG'])
def test_a_file_named_by_a_uuid_is_harmless_as_a_whole(value: str) -> None:
    assert harmless(value)


@pytest.mark.parametrize(
    'value',
    [
        f'{U}.backup',
        f'{U}.json.bak',
        f'{U}.tar.gz',
        f'{U}_thumb.png',
        f'@{U}.png',
        f'{R24}{U}.png',
        f'{U}.png{R24}',
        f'{U}.png?size=2',
        f'{U}.{R12}',
        f'{R32}.json',
        f'{U}.{russian.KEY}',
        f'uploads/{U}.json',
        f'{U}.mp4',
        f'{U}.json\\n',
    ],
)
def test_a_name_beyond_the_shape_is_reported_whole(value: str) -> None:
    assert found(value) == [value]
    assert not harmless(value)


def test_a_windows_path_is_reported_from_its_first_backslash() -> None:
    assert found(f'C:\\files\\{U}.png') == [f'\\files\\{U}.png']


@pytest.mark.parametrize('value', [f'{U}.mp4', f'{U}.h264', f'{U}.JSON5', f'{U}.', f'{U}.json5'])
def test_an_extension_with_a_digit_or_none_is_no_part_of_the_shape(value: str) -> None:
    assert not harmless(value)


@pytest.mark.parametrize('text', [f'/var/uploads/{U}.json', f'/api/v1/files/{U}.png', f'/api/files/list?name={U}.json'])
def test_a_piece_of_a_route_with_the_shape_is_left(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'finding'),
    [
        (f'/srv/media/{U}.mp4', f'{U}.mp4'),
        (f'/uploads/{U}.json', f'/uploads/{U}.json'),
        (f'path=/var/uploads/{U}.json', f'/var/uploads/{U}.json'),
        (f'/bucket/{U2}/{U}.png', f'{U2}/{U}.png'),
    ],
)
def test_a_route_piece_beyond_the_shape_and_a_path_that_is_no_route_are_reported(text: str, finding: str) -> None:
    assert found(text) == [finding]


@pytest.mark.parametrize('text', [U, f'see {U}. next'])
def test_a_uuid_alone_stays_excluded(text: str) -> None:
    assert found(text) == []


def test_a_mark_glued_to_the_name_inside_prose_written_without_blanks_keeps_the_run_scored() -> None:
    assert found(f'{u.FILE}:{U}.png{u.UPLOADED}') == [f':{U}.png']

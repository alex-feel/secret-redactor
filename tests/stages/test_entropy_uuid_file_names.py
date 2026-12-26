"""Tests of the file named by a uuid, which the entropy rule leaves as written.

Upload and export services name a stored file by a uuid and its original extension, as in `<uuid>.json` or
`<uuid>.mp4`. Such a name is a uuid, a dot and an extension of one to five ASCII letters and digits with at least one
letter. A longer extension, a second extension, a directory or a word glued before or after the name is no part of the
shape, and such a value is left by the clause of a uuid joined to plain parts when every other part is plain.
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
from tests.stages.uuid_draws import scored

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
        f'{R24}{U}.png',
        f'{U}.png{R24}',
        f'{U}.png?size=2',
        f'{U}.{R12}',
        f'{R32}.json',
    ],
)
def test_a_name_beyond_the_shape_is_reported_whole(value: str) -> None:
    assert found(value) == [value]
    assert not harmless(value)


@pytest.mark.parametrize(
    'value',
    [
        f'{U}.backup',
        f'{U}.json.bak',
        f'{U}.tar.gz',
        f'{U}_thumb.png',
        f'@{U}.png',
        f'{U}.{russian.KEY}',
        f'uploads/{U}.json',
        f'{U}.json\\n',
    ],
)
def test_a_name_beyond_the_shape_of_plain_parts_is_left_by_the_joined_clause(value: str) -> None:
    assert found(value) == []
    assert not harmless(value)


def test_a_windows_path_is_left_whole() -> None:
    assert found(f'C:\\files\\{U}.png') == []


@pytest.mark.parametrize('value', [f'{U}.mp4', f'{U}.m4a', f'{U}.7z', f'{U}.h264', f'{U}.json5', f'{U}.JSON5', f'{U}.woff2'])
def test_an_extension_of_letters_and_digits_with_a_letter_is_the_shape(value: str) -> None:
    assert harmless(value)
    assert found(value) == []


@pytest.mark.parametrize('value', [f'{U}.264', f'{U}.', f'{U}.woff22', f'{U}.backup'])
def test_an_extension_of_digits_alone_none_or_more_than_five_characters_is_no_part_of_the_shape(value: str) -> None:
    assert not harmless(value)


@pytest.mark.parametrize('template', ['{U}.m4a', '{U}.7z', '{U}.a1b2c'])
def test_an_extension_that_is_no_plain_part_is_left_by_the_shape(template: str) -> None:
    value, _, _ = scored(template)
    assert harmless(value)
    assert found(value) == []


def test_an_extension_of_six_characters_that_is_no_plain_part_is_reported() -> None:
    assert found(f'{U}.a1b2c3') == [f'{U}.a1b2c3']


@pytest.mark.parametrize('text', [f'/var/uploads/{U}.json', f'/api/v1/files/{U}.png', f'/api/files/list?name={U}.json'])
def test_a_piece_of_a_route_with_the_shape_is_left(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    'text', [f'/srv/media/{U}.backup', f'/uploads/{U}.json', f'path=/var/uploads/{U}.json', f'/bucket/{U2}/{U}.png']
)
def test_a_route_piece_beyond_the_shape_and_a_path_that_is_no_route_are_left(text: str) -> None:
    assert found(text) == []


def test_a_route_piece_named_by_a_uuid_with_a_digit_extension_is_left_by_the_shape_and_by_the_joined_clause() -> None:
    """The piece `<uuid>.mp4` is the shape, and its extension is a plain part beside the uuid, so either reading leaves it."""
    assert harmless(f'{U}.mp4')
    assert found(f'/srv/media/{U}.mp4') == []


@pytest.mark.parametrize('text', [U, f'see {U}. next'])
def test_a_uuid_alone_stays_excluded(text: str) -> None:
    assert found(text) == []


def test_a_mark_glued_to_the_name_inside_prose_written_without_blanks_is_left_as_a_joined_run() -> None:
    assert found(f'{u.FILE}:{U}.png{u.UPLOADED}') == []

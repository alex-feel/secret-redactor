"""Tests of the allowlist marking filler, a dummy value of one repeated character, under any name."""

import pytest

from secret_redactor.stages import Keywords
from tests.stages.allowlist_marks import marked

FILLER = 'filler'
ZEROS = '0' * 16
SEVENS = '7' * 16
NIL_UUID = '-'.join('0' * length for length in (8, 4, 4, 4, 12))
MAX_UUID = '-'.join('f' * length for length in (8, 4, 4, 4, 12))
TOKEN_PREFIX = 'gh' + 'p_'
"""The prefix of a built-in token shape that ends in `_`, written in two parts."""
KELVIN_SIGN = chr(0x212A)
"""A letter outside ASCII that case-insensitive matching takes for `k`."""
DASHES = '-' * 5
KEY_LABEL = 'PRIVATE' + ' KEY'


def filler_regions(text: str) -> list[str]:
    return [value for value, kind in marked(text) if kind == FILLER]


def regions_over(text: str, value: str) -> list[str]:
    """Return the kinds of the regions whose extent is exactly the first occurrence of a value in a text.

    Returns:
        The kinds, sorted.
    """
    start = text.index(value)
    return sorted(kind for found, kind in marked(text) if found == value and text.index(found) == start)


def key_block(line: str) -> str:
    return '\n'.join([f'{DASHES}BEGIN {KEY_LABEL}{DASHES}', line, f'{DASHES}END {KEY_LABEL}{DASHES}'])


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'password: {SEVENS}', SEVENS),
        (f'DB_PASSWORD={SEVENS}', SEVENS),
        (f'{{"api_key": "{SEVENS}"}}', SEVENS),
        (f'api_key: {SEVENS}', SEVENS),
        (f'the password is {"A" * 24} here.', 'A' * 24),
        (f'(see {ZEROS}).', ZEROS),
        (f'the password - {SEVENS} for now', SEVENS),
        (ZEROS, ZEROS),
        (f'set it to `{ZEROS}` first', ZEROS),
        ('ID=' + '0' * 32, '0' * 32),
        ('ID=' + 'f' * 32, 'f' * 32),
        (f'ID={NIL_UUID}', NIL_UUID),
        (f'ID={MAX_UUID}', MAX_UUID),
        (f'SECRET={MAX_UUID.upper()}', MAX_UUID.upper()),
        (f'SECRET=test_{ZEROS}', f'test_{ZEROS}'),
        ('API_KEY=' + 'x' * 16, 'x' * 16),
        (f'<!-- id: {ZEROS} -->', ZEROS),
        (f'mysql --password {ZEROS}', ZEROS),
        (f'see {TOKEN_PREFIX}{"0" * 36} now', f'{TOKEN_PREFIX}{"0" * 36}'),
    ],
)
def test_filler_is_marked_over_the_value(text: str, value: str) -> None:
    assert regions_over(text, value) == [FILLER]
    assert filler_regions(text) == [value]


def test_filler_right_behind_a_placeholder_is_marked_beside_it() -> None:
    text = f'[redacted secret 1]ID={ZEROS}'

    assert marked(text) == [('[redacted secret 1]', 'placeholder'), (ZEROS, FILLER)]


@pytest.mark.parametrize(
    'text',
    [
        f'password={SEVENS}',
        f'mysql --password={ZEROS}',
        f'https://admin:{SEVENS}@example.com/x',
        'Authorization: Bearer ' + '0' * 32,
        f'curl -u admin:{SEVENS} https://example.com',
        f'API_KEY: {ZEROS}.',
        f'password: {SEVENS},',
        f'see "{SEVENS}." now',
        f'password:{SEVENS}',
        'Body: ID=' + '0' * 32,
        f'a=b={ZEROS}',
        'AK' + 'IA' + 'X' * 16,
        KELVIN_SIGN * 16,
        'API_KEY=' + 'x' * 15,
        'API_KEY=' + '*' * 16,
        'API_KEY=changeme',
        f'see <{ZEROS}> now',
        f'see {{{ZEROS}}} now',
        f'password={MAX_UUID}',
    ],
)
def test_no_filler_is_marked_where_an_exclusion_or_the_form_keeps_the_value(text: str) -> None:
    assert filler_regions(text) == []


def test_a_value_a_naming_word_reads_with_the_name_glued_to_it_stays_unmarked() -> None:
    text = f'token ID={ZEROS}'

    assert [text[span.start : span.end] for span in Keywords().detect(text)] == [f'ID={ZEROS}']
    assert filler_regions(text) == []


@pytest.mark.parametrize(
    'value',
    [
        '-'.join(['0' * 8, '0' * 4, '0' * 4, '0' * 4, '0' * 11 + 'f']),
        '-'.join(['f' * 8, 'f' * 4, 'f' * 4, 'f' * 4, 'f' * 11 + 'F']),
    ],
)
def test_an_assigned_uuid_of_two_characters_marks_nothing(value: str) -> None:
    assert marked(f'ID={value}') == []


def test_a_url_whose_last_segment_is_a_prefix_glued_to_a_run_is_marked_whole() -> None:
    url = 'https://example.com/files/' + 'AK' + 'IA' + 'X' * 16
    text = f'see {url} now'

    assert marked(text) == [(url, 'url part')]


@pytest.mark.parametrize(
    ('text', 'value', 'kind'),
    [
        ('0' * 40, '0' * 40, 'hex id'),
        ('f' * 32, 'f' * 32, 'hex id'),
        ('API_KEY="' + '0' * 32 + '"', '0' * 32, 'hex id'),
        (NIL_UUID, NIL_UUID, 'uuid'),
        (MAX_UUID, MAX_UUID, 'uuid'),
        (f'password: {MAX_UUID}', MAX_UUID, 'uuid'),
        (f'example-site-verification={ZEROS}', ZEROS, 'verification record'),
    ],
)
def test_filler_with_the_extent_of_an_id_or_a_record_keeps_that_kind_alone(text: str, value: str, kind: str) -> None:
    assert marked(text) == [(value, kind)]


def test_an_assigned_run_the_text_shows_elsewhere_is_a_hex_id_and_no_filler() -> None:
    run = '0' * 32
    text = f'ID={run}\nhttps://example.com/{run}'

    assert regions_over(text, run) == ['hex id']
    assert filler_regions(text) == []


def test_a_link_target_that_is_filler_is_marked_twice_with_one_extent() -> None:
    assert regions_over(f'see [x]({ZEROS}) now', ZEROS) == [FILLER, 'link target']


def test_filler_inside_a_private_key_block_is_not_marked() -> None:
    line = 'Q' * 64

    assert [kind for value, kind in marked(key_block(line)) if value == line] == []
    assert marked(line) == [(line, FILLER)]


def test_a_hex_line_inside_a_private_key_block_keeps_its_hex_id_region() -> None:
    line = 'A' * 64

    assert [kind for value, kind in marked(key_block(line)) if value == line] == ['hex id']


def test_assigned_filler_shows_no_id_to_another_assigned_copy() -> None:
    run = '1' * 32
    text = f'X={run}\nY={run}'

    assert marked(text) == [(run, FILLER), (run, FILLER)]

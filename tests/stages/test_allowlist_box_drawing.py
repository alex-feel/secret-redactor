"""Tests of the allowlist's marks over runs of box-drawing characters, such as the borders of a table drawn in a terminal."""

import random
import re

import pytest
from hypothesis import given
from hypothesis import settings
from hypothesis import strategies as st

from benchmark import synth
from secret_redactor._occurrences import glued
from secret_redactor.stages import Allowlist
from secret_redactor.stages import Entropy
from secret_redactor.stages import Keywords
from secret_redactor.stages import PrivateKeys
from secret_redactor.stages import TokenShape
from secret_redactor.stages import default_rules
from tests.stages.allowlist_marks import WORD_LIKE_PLACEHOLDER
from tests.stages.allowlist_marks import hex_value
from tests.stages.allowlist_marks import marked

BOX = 'box drawing'
RUN = re.compile('[\u2500-\u257f]+')
"""A run of characters of the Unicode block Box Drawing, as the test reads it."""
FREE = ('═', BOX)
"""The mark of a free run added on a line of its own after a text that marks nothing of this kind."""
BLOCK = ''.join(chr(code) for code in range(0x2500, 0x2580))
"""Every character of the block, built at run time because two of them read as ambiguous in source."""
NBSP = chr(0xA0)
E_ACUTE = chr(0xE9)
COMBINING_ACUTE = chr(0x301)
DASHES = '-' * 5
KEY_LABEL = 'PRIVATE' + ' KEY'

SINGLE = {'top': '┌┬┐', 'middle': '├┼┤', 'bottom': '└┴┘', 'line': '─', 'bar': '│'}
DOUBLE = {'top': '╔╦╗', 'middle': '╠╬╣', 'bottom': '╚╩╝', 'line': '═', 'bar': '║'}
STYLES = (SINGLE, DOUBLE)


def boxes(text: str, stage: Allowlist | None = None) -> list[tuple[str, str]]:
    return [mark for mark in (marked(text) if stage is None else marked(text, stage)) if mark[1] == BOX]


def box_spans(text: str) -> list[tuple[int, int]]:
    return [(span.start, span.end) for span in Allowlist().detect(text) if span.kind == BOX]


def seeded(alphabet: str, length: int, seed: int = 20261218) -> str:
    return synth.random_string(random.Random(seed), alphabet, length)


def table(rows: list[list[str]], style: dict[str, str], *, spaced: bool) -> str:
    """Draw a table of the given cells, with a border line above, between and below the rows.

    Returns:
        The table, one line per border and per row.
    """
    pad = ' ' if spaced else ''
    widths = [max(len(row[column]) for row in rows) + 2 * len(pad) for column in range(len(rows[0]))]

    def border(corners: str) -> str:
        return corners[0] + corners[1].join(style['line'] * width for width in widths) + corners[2]

    def row(cells: list[str]) -> str:
        bar = style['bar']
        padded = (
            pad + cell.ljust(width - 2 * len(pad)) + pad if spaced else cell for cell, width in zip(cells, widths, strict=True)
        )
        return bar + bar.join(padded) + bar

    lines = [border(style['top'])]
    for index, cells in enumerate(rows):
        if index:
            lines.append(border(style['middle']))
        lines.append(row(cells))
    lines.append(border(style['bottom']))
    return '\n'.join(lines)


def key_block() -> list[str]:
    """Build the lines of a private key block at run time.

    Returns:
        The lines, armor lines included.
    """
    rng = random.Random(20261218)
    body = [synth.random_string(rng, synth.BASE64, 64) for _ in range(3)]
    return [f'{DASHES}BEGIN {KEY_LABEL}{DASHES}', *body, f'{DASHES}END {KEY_LABEL}{DASHES}']


def test_a_border_line_alone_is_one_region() -> None:
    assert marked('└─────┴────┘') == [('└─────┴────┘', BOX)]


def test_a_double_box_marks_its_lines_and_bars_but_not_its_content() -> None:
    assert marked('╔═╗\n║ x ║\n╚═╝') == [('╔═╗', BOX), ('║', BOX), ('║', BOX), ('╚═╝', BOX)]


def test_a_double_box_whose_content_touches_the_bars_marks_its_border_lines_alone() -> None:
    assert marked('╔═╗\n║x║\n╚═╝') == [('╔═╗', BOX), ('╚═╝', BOX)]


@pytest.mark.parametrize('style', STYLES)
def test_a_table_with_blanks_around_its_cells_has_every_box_drawing_character_marked(style: dict[str, str]) -> None:
    text = table([['service', 'Status'], ['billing', 'ready'], ['Owner', '42']], style, spaced=True)
    regions = box_spans(text)
    marked_offsets = {offset for start, end in regions for offset in range(start, end)}

    assert marked_offsets == {offset for offset, character in enumerate(text) if RUN.fullmatch(character)}
    assert not any(text[offset].isalnum() for offset in marked_offsets)


def test_the_whole_block_in_a_row_between_two_words_is_one_region() -> None:
    assert marked(f'left {BLOCK} right') == [(BLOCK, BOX)]


@pytest.mark.parametrize('character', list(BLOCK))
def test_each_character_of_the_block_alone_between_blanks_is_one_region(character: str) -> None:
    assert marked(f'a {character} b') == [(character, BOX)]


def test_the_characters_beside_the_block_are_no_run() -> None:
    assert marked(f'{chr(0x24FF)} {chr(0x2580)} ─') == [('─', BOX)]


TOUCHED_BY_A_LETTER_OR_DIGIT = (
    'a─b',
    'a── b',
    'a ──b',
    'a──',
    '──a',
    '7─ x',
    'x ─7',
    'Ж── x',
    f'x ──{E_ACUTE}',
    '²─ x',
    '½─ x',
)


@pytest.mark.parametrize('text', TOUCHED_BY_A_LETTER_OR_DIGIT)
def test_a_run_a_letter_or_digit_touches_is_not_marked(text: str) -> None:
    assert marked(text) == []
    assert marked(text + '\n═') == [FREE]


ENCLOSED = (
    '_─_',
    '.──.',
    '-─-',
    '(─)',
    '"─"',
    '"────"',
    '`──`',
    '█─█',
    ']─[',
    'x.─.y',
    '[redacted secret 1]──[redacted secret 2]',
)


@pytest.mark.parametrize('text', ENCLOSED)
def test_a_run_other_characters_enclose_is_not_marked(text: str) -> None:
    assert boxes(text) == []
    assert marked(text + '\n═') == [*marked(text), FREE]


def test_a_run_between_two_placeholders_leaves_only_the_placeholders() -> None:
    assert marked('[redacted secret 1]──[redacted secret 2]') == [
        ('[redacted secret 1]', 'placeholder'),
        ('[redacted secret 2]', 'placeholder'),
    ]


MARKED_RUNS = (
    '─',
    '\n─\n',
    '.── x',
    'x ──.',
    '(─ x',
    '─.',
    '.─',
    '.─\n',
    '.─' + NBSP,
    '\t─.',
    '" ──── "',
    '├─/dev/sda1',
    '└───.github',
    '█─ x',
    'e' + COMBINING_ACUTE + '─ x',
)


@pytest.mark.parametrize('text', MARKED_RUNS)
def test_a_run_with_whitespace_or_an_end_of_the_text_on_one_side_and_no_letter_or_digit_beside_it_is_marked(text: str) -> None:
    assert boxes(text) == [(run, BOX) for run in RUN.findall(text)]


def test_a_value_glued_to_the_bars_of_a_row_leaves_every_bar_unmarked() -> None:
    text = f'│billing│{seeded(synth.ALNUM, 14)}│'
    assert marked(text) == []
    assert marked(text + '\n═') == [FREE]


def test_a_value_with_blanks_around_it_leaves_every_bar_marked() -> None:
    assert boxes(f'│ billing │ {seeded(synth.ALNUM, 14)} │') == [('│', BOX)] * 3


def test_a_cell_of_punctuation_leaves_the_bar_before_it_marked() -> None:
    assert box_spans(f'│--│{seeded(synth.ALNUM, 14)}│') == [(0, 1)]


def test_a_glued_value_that_ends_in_punctuation_leaves_the_bar_after_it_marked() -> None:
    text = f'│billing│{seeded(synth.ALNUM, 14)}!│'
    assert box_spans(text) == [(len(text) - 1, len(text))]


@pytest.mark.parametrize('row', ['│(billing)│({})│', '│[billing]│[{}]│', '│"billing"│"{}"│'])
def test_a_glued_row_of_wrapped_cells_marks_only_its_first_and_last_bar(row: str) -> None:
    text = row.format(seeded(synth.ALNUM, 14))
    assert box_spans(text) == [(0, 1), (len(text) - 1, len(text))]


@pytest.mark.parametrize(
    ('text', 'run'),
    [('border ════ here', '════'), ('a ─ b', '─'), ('──[x]', '──')],
)
def test_a_run_between_words_or_before_an_opener_is_marked(text: str, run: str) -> None:
    assert boxes(text) == [(run, BOX)]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('[redacted secret 1]──', [('[redacted secret 1]', 'placeholder'), ('──', BOX)]),
        ('──[redacted secret 1]', [('──', BOX), ('[redacted secret 1]', 'placeholder')]),
        ('├─────┤[redacted secret 1]', [('├─────┤', BOX), ('[redacted secret 1]', 'placeholder')]),
    ],
)
def test_a_run_beside_a_placeholder_with_an_end_of_the_text_on_its_other_side_is_marked(
    text: str, expected: list[tuple[str, str]]
) -> None:
    assert marked(text) == expected


def test_a_run_ending_a_url_is_marked_beside_the_url_part() -> None:
    text = 'https://example.com/a/─ now'
    assert boxes(text) == [('─', BOX)]
    assert {kind for _, kind in marked(text)} == {'url part', BOX}


@pytest.mark.parametrize(
    ('text', 'kind'),
    [
        ('https://example.com/a-─-b/c', 'url part'),
        ('see [x](docs/a-─-b.md)', 'link target'),
        ('see [x](docs/─) now', 'link target'),
    ],
)
def test_a_run_inside_a_url_or_a_link_target_with_other_characters_on_both_sides_is_not_marked(text: str, kind: str) -> None:
    assert {mark_kind for _, mark_kind in marked(text)} == {kind}
    assert marked(text + '\n═') == [*marked(text), FREE]


WORD_LIKE = Allowlist(placeholder=WORD_LIKE_PLACEHOLDER)


@pytest.mark.parametrize('text', ['RedactedsecretNo1x──', '──RedactedsecretNo1x'])
def test_a_placeholder_form_of_letters_and_digits_touches_a_run_beside_it(text: str) -> None:
    assert marked(text, WORD_LIKE) == [('RedactedsecretNo1x', 'placeholder')]
    assert marked(text + '\n═', WORD_LIKE) == [('RedactedsecretNo1x', 'placeholder'), FREE]


def test_a_placeholder_form_of_letters_and_digits_with_a_blank_before_the_run_leaves_it_marked() -> None:
    assert marked('RedactedsecretNo1x ──', WORD_LIKE) == [('RedactedsecretNo1x', 'placeholder'), ('──', BOX)]


@pytest.mark.parametrize('text', ['█▀▄ ▌', '-|+=', '—'])
def test_block_elements_ascii_bars_and_dashes_of_other_blocks_are_no_run(text: str) -> None:
    assert marked(text) == []
    assert marked(text + ' ─') == [('─', BOX)]


def covers(spans: list[tuple[int, int]], offset: int) -> bool:
    return any(start <= offset < end for start, end in spans)


EXCLUDED_RUNS = (
    'Border: ────',
    'sep=════',
    'x=ab.─',
    'border = ──.',
    '"border": "── ──"',
    'password: ───',
    'DB_PASSWORD=https://example.com/a/─',
)


@pytest.mark.parametrize('text', EXCLUDED_RUNS)
def test_a_run_inside_an_assigned_value_the_stage_keeps_unmarked_stays_unmarked(text: str) -> None:
    assert marked(text) == []
    assert marked(text + '\n═') == [FREE]


def test_a_run_inside_a_value_keywords_reads_after_a_naming_word_stays_unmarked() -> None:
    text = f'key {seeded(synth.ALNUM, 16)}.─ here'
    reported = [(span.start, span.end) for span in Keywords().detect(text)]
    assert covers(reported, text.index('─'))
    assert marked(text) == []
    assert marked(text + '\n═') == [FREE]


def test_a_run_of_eight_after_a_naming_word_stays_the_keyword_rules_finding() -> None:
    text = 'password ────────'
    reported = [(span.start, span.end) for span in Keywords().detect(text)]
    assert covers(reported, text.index('─'))
    assert marked(text) == []
    assert marked(text + '\n═') == [FREE]


def test_a_run_inside_a_value_entropy_reports_stays_unmarked() -> None:
    rng = random.Random(20261218)
    text = f'see {synth.random_string(rng, synth.ALNUM, 24)}-{synth.random_string(rng, synth.ALNUM, 24)}-─ now'
    reported = [(span.start, span.end) for span in Entropy().detect(text)]
    assert covers(reported, text.index('─'))
    assert marked(text) == []
    assert marked(text + '\n═') == [FREE]


@pytest.mark.parametrize('text', ['password ───────', 'password\n────────'])
def test_a_run_of_seven_after_a_naming_word_or_a_run_on_the_next_line_is_marked(text: str) -> None:
    assert boxes(text) == [(RUN.findall(text)[0], BOX)]


def test_a_run_inside_a_token_shape_match_stays_unmarked() -> None:
    text = 'use acme_abcd_─ now'
    shape = TokenShape(id='acme', pattern='acme_[a-z]{4}_─', kind='api key', prefixes=('acme_',))
    assert marked(text + '\n═', Allowlist(token_shapes=[shape])) == [FREE]
    assert boxes(text) == [('─', BOX)]


@pytest.mark.parametrize(
    ('text', 'runs', 'kind'),
    [
        ('Docs: https://example.com/a/─', ['─'], 'url part'),
        ('Docs: https://example.com/a-─-b/c', [], 'url part'),
        ('Note: [a ─ b](docs/x.md)', ['─'], 'link target'),
    ],
)
def test_a_run_inside_a_part_of_an_assigned_value_left_to_another_reading_is_marked_as_elsewhere(
    text: str, runs: list[str], kind: str
) -> None:
    assert boxes(text) == [(run, BOX) for run in runs]
    assert {mark_kind for _, mark_kind in marked(text)} - {BOX} == {kind}


@pytest.mark.parametrize(
    ('text', 'run'),
    [('TOKEN=$(cat a ─ b)', '─'), ('Border: ──── and ════ more', '════')],
)
def test_a_run_in_a_command_substitution_or_past_the_end_of_a_value_is_marked(text: str, run: str) -> None:
    assert boxes(text) == [(run, BOX)]


URL_HOLES = (
    'see https://deploy:ab12-─-cd34@example.com/x now',
    'see https://ab12-─-cd34@example.com/x now',
    'see amqp://example.com/vhost;user=ab-─-cd now',
    'see https://example.com/x?pageToken=ab12-─-cd34 now',
    'see https://example.com/x?token=ab12-─-cd34 now',
    'see https://deploy:ab12-─@example.com/x now',
    'see amqp://example.com/vhost;user=ab-─ now',
    'see https://example.com/x?pageToken=ab12-─ now',
    'see https://example.com/x?token=ab12-─ now',
    'see https://example.com/x#token=ab12-─ now',
)


@pytest.mark.parametrize('text', URL_HOLES)
def test_a_run_inside_a_part_of_a_url_the_stage_never_marks_is_not_marked(text: str) -> None:
    marks = marked(text)
    assert marks
    assert {kind for _, kind in marks} == {'url part'}
    assert marked(text + '\n═') == [*marks, FREE]


def test_a_run_ending_a_plain_query_value_is_marked_and_one_inside_it_is_not() -> None:
    assert boxes('see https://example.com/x?page=ab12-─ now') == [('─', BOX)]
    assert {kind for _, kind in marked('see https://example.com/x?page=ab12-─-cd34 now')} == {'url part'}


def test_a_shown_hex_id_beside_glued_bars_stays_unmarked_with_the_bars() -> None:
    digits = hex_value(7)
    text = f'site-challenge={digits}\n│{digits}│'
    assert marked(text) == []
    assert marked(text + '\n═') == [FREE]


def test_a_shown_hex_id_beside_bars_with_blanks_is_marked_with_the_bars() -> None:
    digits = hex_value(7)
    text = f'site-challenge={digits}\n│ {digits} │'
    assert marked(text) == [(digits, 'hex id'), ('│', BOX), (digits, 'hex id'), ('│', BOX)]


def test_the_bars_of_a_key_block_in_a_box_are_marked_only_outside_the_block() -> None:
    text = '\n'.join(f'│ {line} │' for line in key_block())
    [block] = PrivateKeys().detect(text)
    bars = [offset for offset, character in enumerate(text) if character == '│']
    assert any(block.start <= offset < block.end for offset in bars)
    assert box_spans(text) == [(bars[0], bars[0] + 1), (bars[-1], bars[-1] + 1)]


def test_bars_glued_to_the_armor_lines_of_a_key_block_are_marked() -> None:
    text = '│' + '\n'.join(key_block()) + '│'
    assert PrivateKeys().detect(text)
    assert box_spans(text) == [(0, 1), (len(text) - 1, len(text))]


def test_a_run_after_a_key_block_on_its_last_line_is_marked() -> None:
    text = '\n'.join(key_block()) + ' ──'
    assert PrivateKeys().detect(text)
    assert boxes(text) == [('──', BOX)]


RULES = default_rules()
WORDS = ('service', 'billing', 'Status', 'ready', 'Owner', 'down')
PUNCTUATED = ('(down)', '[Owner]', '"ready"', 'billing!', '--', '-')


def plain_cell(rng: random.Random) -> str:
    choice = rng.randrange(3)
    if choice == 0:
        return rng.choice(WORDS)
    if choice == 1:
        return str(rng.randrange(10 ** rng.randint(1, 10)))
    return rng.choice(PUNCTUATED)


def secret_cell(rng: random.Random) -> str:
    value = synth.random_string(rng, synth.ALNUM, rng.randint(8, 48))
    short = synth.random_string(rng, synth.ALNUM, rng.randint(8, 12))
    run = ''.join(rng.choice('─═│┼╬') for _ in range(rng.randint(1, 3)))
    return rng.choice(
        [
            value,
            f'password {value}',
            f'note={value}',
            f'note: {value}',
            f'DB_PASSWORD={value}',
            f'DB_PASSWORD: {value}',
            f'https://deploy:{short}{run}@example.com/x',
            f'https://{short}{run}@example.com/x',
            f'https://example.com/x?token={short}{run}',
            f'amqp://example.com/vhost;user={short}{run}',
            f'https://example.com/{short}{run}/x',
            f'{short}{run}{synth.random_string(rng, synth.ALNUM, rng.randint(8, 12))}',
        ]
    )


def boxed_key_block(rng: random.Random) -> str:
    rng_block = random.Random(rng.randrange(2**32))
    body = [synth.random_string(rng_block, synth.BASE64, 64) for _ in range(rng.randint(1, 4))]
    lines = [f'{DASHES}BEGIN {KEY_LABEL}{DASHES}', *body, f'{DASHES}END {KEY_LABEL}{DASHES}']
    style = rng.choice(STYLES)
    pad = rng.choice(['', ' '])
    return '\n'.join(f'{style["bar"]}{pad}{line}{pad}{style["bar"]}' for line in lines)


def drawn(seed: int) -> tuple[str, bool]:
    """Draw a made-up table, or a private key block in a box.

    Returns:
        The text, and whether it holds only words, numbers and punctuated words.
    """
    rng = random.Random(seed)
    if rng.randrange(7) == 0:
        return boxed_key_block(rng), False
    plain = rng.randrange(4) == 0
    columns = rng.randint(1, 6)
    rows = [
        [plain_cell(rng) if plain or rng.randrange(3) else secret_cell(rng) for _ in range(columns)]
        for _ in range(rng.randint(1, 4))
    ]
    return table(rows, rng.choice(STYLES), spaced=rng.randrange(2) == 0), plain


def free_runs(text: str, reported: set[int]) -> list[tuple[int, int]]:
    """Return the runs neither clause of the glue bound takes and no rule stage reports a character of."""
    found = []
    for match in RUN.finditer(text):
        start, end = match.span()
        if glued(text, start, end):
            continue
        if start > 0 and end < len(text) and not text[start - 1].isspace() and not text[end].isspace():
            continue
        if reported.intersection(range(start, end)):
            continue
        found.append((start, end))
    return found


@settings(max_examples=200, deadline=None)
@given(seed=st.integers(0, 2**32))
def test_the_stage_marks_exactly_the_free_runs_of_a_table_and_nothing_a_rule_reports(seed: int) -> None:
    text, plain = drawn(seed)
    reported = {offset for stage in RULES for span in stage.detect(text) for offset in range(span.start, span.end)}
    spans = Allowlist().detect(text)

    assert reported.isdisjoint(offset for span in spans for offset in range(span.start, span.end)), text
    if plain:
        assert sorted((span.start, span.end) for span in spans if span.kind == BOX) == free_runs(text, reported), text

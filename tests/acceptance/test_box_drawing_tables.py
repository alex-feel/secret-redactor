"""Acceptance tests of tables drawn with box-drawing characters, through the public API."""

import random
import re

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import Entropy
from secret_redactor.stages import PrivateKeys
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.helpers import check_redaction

SECRET_1 = '[redacted secret 1]'
ANY_FIRST = r'\[redacted [a-z ]+ 1\]'
PUNCTUATION = '!@#%^&*+'
DASHES = '-' * 5
KEY_LABEL = 'PRIVATE' + ' KEY'

SINGLE = {'top': '┌┬┐', 'middle': '├┼┤', 'bottom': '└┴┘', 'line': '─', 'bar': '│'}
DOUBLE = {'top': '╔╦╗', 'middle': '╠╬╣', 'bottom': '╚╩╝', 'line': '═', 'bar': '║'}


def seeded(alphabet: str, length: int, seed: int = 20261218) -> str:
    return synth.random_string(random.Random(seed), alphabet, length)


VALUE = seeded(synth.ALNUM, 14)
LONG_VALUE = seeded(synth.ALNUM, 40, seed=5)
PUNCTUATION_VALUE = seeded(PUNCTUATION, 8)
LEFT = seeded(synth.ALNUM, 8, seed=1)
RIGHT = seeded(synth.ALNUM, 8, seed=2)


def table(rows: list[list[str]], style: dict[str, str] = SINGLE, *, spaced: bool = True) -> str:
    """Draw a table of the given cells, with blanks around each cell or with the cells glued to the bars.

    Returns:
        The table, one line per border and per row.
    """
    pad = ' ' if spaced else ''
    widths = [max(len(row[column]) for row in rows) for column in range(len(rows[0]))]

    def border(corners: str) -> str:
        return corners[0] + corners[1].join(style['line'] * (width + 2 * len(pad)) for width in widths) + corners[2]

    def row(cells: list[str]) -> str:
        filled = (pad + (cell.ljust(width) if spaced else cell) + pad for cell, width in zip(cells, widths, strict=True))
        return style['bar'] + style['bar'].join(filled) + style['bar']

    lines = [border(style['top'])]
    for index, cells in enumerate(rows):
        if index:
            lines.append(border(style['middle']))
        lines.append(row(cells))
    lines.append(border(style['bottom']))
    return '\n'.join(lines)


def stand_in(*flagged: str) -> Redactor:
    """Return the default rules after a stand-in model that flags each string given, vetoed by the allowlist.

    Returns:
        The redactor.
    """
    model = FakeStage('model', values=dict.fromkeys(flagged, Kind.SECRET))
    return Redactor([veto(widen(model), by=Allowlist()), *default_rules()])


def redacted(redactor: Redactor, text: str) -> str:
    """Redact a text, check the invariants of the redaction and that a second pass changes nothing.

    Returns:
        The redacted text.
    """
    redaction = redactor.redact_with_findings(text)
    check_redaction(text, redaction)
    assert redactor.redact(redaction.text) == redaction.text
    return redaction.text


HARMLESS = [['service', 'Status'], ['billing', 'ready'], ['Owner', 'down']]


@pytest.mark.parametrize('style', [SINGLE, DOUBLE])
def test_a_bottom_border_the_model_reports_comes_back_as_written(style: dict[str, str]) -> None:
    text = table(HARMLESS, style)
    bottom = text.splitlines()[-1]
    redaction = stand_in(bottom).redact_with_findings(text)
    assert redaction.text == text
    assert redaction.findings == ()
    assert redacted(stand_in(bottom), text) == text


@pytest.mark.parametrize('flagged', ['────', '\n└'])
def test_a_part_of_a_border_or_a_border_with_the_line_break_before_it_comes_back_as_written(flagged: str) -> None:
    text = table(HARMLESS)
    reported = flagged if flagged != '\n└' else '\n' + text.splitlines()[-1]
    assert redacted(stand_in(reported), text) == text


def test_a_secret_in_a_cell_with_blanks_around_it_is_replaced_and_the_table_stays() -> None:
    text = table([['service', 'password'], ['billing', VALUE]])
    assert redacted(stand_in(VALUE), text) == text.replace(VALUE, SECRET_1)


@pytest.mark.parametrize('label', ['billing', 'password'])
def test_a_secret_glued_to_the_bars_makes_the_row_one_placeholder(label: str) -> None:
    assert redacted(stand_in(VALUE), f'│{label}│{VALUE}│') == SECRET_1


def test_a_glued_table_keeps_every_line_but_the_row_of_the_secret() -> None:
    text = table([['service', 'password'], ['billing', VALUE]], spaced=False)
    row = f'│billing│{VALUE}│'
    assert row in text.splitlines()
    assert redacted(stand_in(VALUE), text) == text.replace(row, SECRET_1)


def test_a_glued_secret_beside_a_cell_of_punctuation_leaves_the_first_bar() -> None:
    assert redacted(stand_in(VALUE), f'│--│{VALUE}│') == '│' + SECRET_1


@pytest.mark.parametrize(
    ('label', 'line'),
    [
        ('billing', 'The billing service owns it.'),
        ('password', 'The password rotates monthly.'),
        ('api', 'The api service owns it.'),
    ],
)
def test_a_glued_row_copies_no_neighbor_cell(label: str, line: str) -> None:
    assert redacted(stand_in(VALUE), f'│{label}│{VALUE}│\n{line}') == f'{SECRET_1}\n{line}'


@pytest.mark.parametrize(('opener', 'closer'), [('(', ')'), ('[', ']')])
def test_a_glued_row_of_bracketed_cells_keeps_its_outer_bars_and_copies_nothing(opener: str, closer: str) -> None:
    line = f'The {opener}billing{closer} service owns it.'
    text = f'│{opener}billing{closer}│{opener}{VALUE}{closer}│\n{line}'
    assert redacted(stand_in(VALUE), text) == f'│{SECRET_1}│\n{line}'


def test_a_glued_row_of_quoted_cells_is_read_as_on_the_base() -> None:
    line = 'The "billing" service owns it.'
    text = f'│"billing"│"{VALUE}"│\n{line}'
    assert redacted(stand_in(VALUE), text) == f'│"billing"│"{SECRET_1}"│\n{line}'
    assert redacted(stand_in(f'"billing"│"{VALUE}"'), text) == f'│{SECRET_1}│\n{line}'


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'│{PUNCTUATION_VALUE}│', f'│{PUNCTUATION_VALUE}│'),
        (f'│billing│{PUNCTUATION_VALUE}│', f'{SECRET_1}│'),
        (f'│ {PUNCTUATION_VALUE} │', f'│ {SECRET_1} │'),
    ],
)
def test_a_value_with_no_letter_and_no_digit_glued_to_a_marked_bar_is_the_stated_cost(text: str, expected: str) -> None:
    assert not any(stage.detect(text) for stage in default_rules())
    assert redacted(stand_in(PUNCTUATION_VALUE), text) == expected


def test_short_runs_around_a_secret_after_a_naming_word_stay() -> None:
    text = f'password ─── {VALUE} ───'
    output = redacted(stand_in(VALUE, '───'), text)
    assert re.fullmatch(f'password ─── {ANY_FIRST} ───', output), output


@pytest.mark.parametrize(
    'token',
    [f'{LEFT}─{RIGHT}', f'{LEFT}─++', f'{LEFT}.─.{RIGHT}'],
)
def test_a_token_with_a_run_inside_stays_one_placeholder(token: str) -> None:
    assert redacted(stand_in(token), f'see {token} there') == f'see {SECRET_1} there'


def test_a_run_at_the_edge_of_a_token_comes_back() -> None:
    assert redacted(stand_in(f'{LEFT}.──'), f'see {LEFT}.── there') == f'see {SECRET_1}── there'


@pytest.mark.parametrize(('head', 'tail'), [('key ', ' here'), ('note=', '')])
def test_a_token_a_rule_reads_stays_one_placeholder(head: str, tail: str) -> None:
    token = f'{LEFT}.─.{RIGHT}'
    output = redacted(stand_in(token), f'{head}{token}{tail}')
    assert re.fullmatch(re.escape(head) + ANY_FIRST + re.escape(tail), output), output


def test_a_value_made_only_of_box_drawing_characters_between_words_is_left_as_written() -> None:
    assert redacted(stand_in('════'), 'border ════ here') == 'border ════ here'


@pytest.mark.parametrize(
    ('text', 'flagged', 'expected'),
    [('border x════y here', 'x════y', f'border {SECRET_1} here'), ('sep=════', '════', f'sep={SECRET_1}')],
)
def test_a_value_of_box_drawing_characters_glued_or_assigned_is_replaced(text: str, flagged: str, expected: str) -> None:
    assert redacted(stand_in(flagged), text) == expected


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('see https://ab12-─-cd34@example.com/x now', 'ab12-─-cd34'),
        ('see https://example.com/x?pageToken=ab12-─-cd34 now', 'ab12-─-cd34'),
        ('see amqp://example.com/vhost;user=ab-─-cd now', 'ab-─-cd'),
        ('see https://example.com/x?pageToken=ab12-─ now', 'ab12-─'),
        ('see amqp://example.com/vhost;user=ab-─ now', 'ab-─'),
    ],
)
def test_a_value_in_a_part_of_a_url_never_marked_stays_one_placeholder(text: str, value: str) -> None:
    assert redacted(stand_in(value), text) == text.replace(value, SECRET_1)


def test_a_private_key_block_in_a_box_keeps_its_outer_bars() -> None:
    rng = random.Random(20261218)
    body = [synth.random_string(rng, synth.BASE64, 64) for _ in range(3)]
    lines = [f'{DASHES}BEGIN {KEY_LABEL}{DASHES}', *body, f'{DASHES}END {KEY_LABEL}{DASHES}']
    text = '\n'.join(f'│{line}│' for line in lines)
    assert PrivateKeys().detect(text)
    assert redacted(stand_in(text), text) == '│[redacted private key 1]│'


def test_the_rules_alone_leave_a_short_glued_secret() -> None:
    text = f'│billing│{VALUE}│'
    assert redacted(Redactor(default_rules()), text) == text


def test_the_rules_alone_replace_a_long_glued_value_as_one_token() -> None:
    text = f'│billing│{LONG_VALUE}│'
    assert [(span.start, span.end) for span in Entropy().detect(text)] == [(0, len(text))]
    output = redacted(Redactor(default_rules()), text)
    assert re.fullmatch(ANY_FIRST, output), output
    assert redacted(stand_in(LONG_VALUE), text) == output


def test_a_long_value_with_blanks_around_it_is_replaced_alone() -> None:
    text = f'│ billing │ {LONG_VALUE} │'
    assert redacted(stand_in(LONG_VALUE), text) == f'│ billing │ {SECRET_1} │'

"""Tests of the `PrivateKeys` stage.

Armor lines are assembled at run time, so the source holds no private key block.
"""

import random
import time

import pytest

from benchmark import synth
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._stage import Stage
from secret_redactor._types import Kind
from secret_redactor.stages import PrivateKeys

DASHES = '-' * 5
SEED = 20261208


def begin(label: str) -> str:
    return f'{DASHES}BEGIN {label}{DASHES}'


def end(label: str) -> str:
    return f'{DASHES}END {label}{DASHES}'


def body_lines(seed: int, count: int = 3, width: int = 64) -> list[str]:
    rng = random.Random(seed)
    return [synth.random_string(rng, synth.BASE64, width) for _ in range(count - 1)] + ['QUJD' + 'ZA==']


def found(text: str) -> list[str]:
    spans = PrivateKeys().detect(text)
    assert all(span.kind == Kind.PRIVATE_KEY for span in spans)
    return [text[span.start : span.end] for span in sorted(spans, key=lambda span: span.start)]


def test_stage_has_its_name_and_the_default_placeholder_form() -> None:
    stage = PrivateKeys()
    assert stage.name == 'private-keys'
    assert stage.placeholder is DEFAULT_PLACEHOLDER
    assert isinstance(stage, Stage)


@pytest.mark.parametrize('label', synth.PEM_LABELS)
@pytest.mark.parametrize('newline', ['\n', '\r\n'])
def test_a_whole_block_is_one_finding_armor_lines_included(label: str, newline: str) -> None:
    block = synth.make_pem_block(random.Random(SEED), label, newline=newline)
    text = f'here is the key:{newline}{block}{newline}thanks'
    assert found(text) == [block]


def test_two_blocks_are_two_findings() -> None:
    rng = random.Random(SEED)
    first = synth.make_pem_block(rng, 'RSA PRIVATE KEY')
    second = synth.make_pem_block(rng, 'EC PRIVATE KEY')
    assert found(f'{first}\nand the other one\n{second}') == [first, second]


def test_a_block_flattened_onto_one_line_is_paired() -> None:
    lines = body_lines(1)
    block = ' '.join([begin('PRIVATE KEY'), *lines, end('PRIVATE KEY')])
    assert found(f'key: {block} done') == [block]


def test_a_block_with_escaped_line_breaks_is_paired() -> None:
    block = '\\n'.join([begin('PRIVATE KEY'), *body_lines(2), end('PRIVATE KEY')])
    assert found(f'{{"private_key": "{block}\\n"}}') == [block]


def test_a_block_missing_its_last_line_covers_through_its_body_lines() -> None:
    block = synth.make_pem_block(random.Random(SEED), 'OPENSSH PRIVATE KEY', terminated=False)
    text = f'pasted:\n{block}\nthat is all I have\nsee you'
    assert found(text) == [block]


def test_an_unterminated_block_ends_at_a_blank_line() -> None:
    lines = body_lines(3)
    block = '\n'.join([begin('PRIVATE KEY'), *lines])
    assert found(f'{block}\n\nQUJDREVGR0g=') == [block]


def test_an_unterminated_block_with_no_body_is_its_begin_line() -> None:
    marker = begin('RSA PRIVATE KEY')
    assert found(f'it starts with {marker} and then nothing') == [marker]


def test_an_unterminated_block_takes_a_body_glued_to_its_begin_line() -> None:
    lines = body_lines(4)
    block = begin('PRIVATE KEY') + '\n'.join(lines)
    assert found(f'{block}\nsee you') == [block]


def test_a_block_of_one_label_is_not_closed_by_another_label() -> None:
    lines = body_lines(5)
    unterminated = '\n'.join([begin('RSA PRIVATE KEY'), *lines])
    other_end = end('EC PRIVATE KEY')
    assert found(f'{unterminated}\n{other_end}') == [unterminated]


def test_an_end_line_before_the_begin_line_closes_nothing() -> None:
    lines = body_lines(6)
    block = '\n'.join([begin('PRIVATE KEY'), *lines])
    assert found(f'{end("PRIVATE KEY")}\n{block}') == [block]


def test_each_begin_line_pairs_with_the_next_end_line_of_its_label() -> None:
    lines = body_lines(7)
    inner = '\n'.join([begin('PRIVATE KEY'), *lines, end('PRIVATE KEY')])
    text = f'{begin("PRIVATE KEY")}\nnot base64 here\n{inner}'
    assert found(text) == [text]


@pytest.mark.parametrize('label', ['CERTIFICATE', 'PUBLIC KEY', 'RSA PUBLIC KEY', 'PGP PUBLIC KEY BLOCK', 'PRIVATE KEYS'])
def test_blocks_that_hold_no_private_key_are_not_found(label: str) -> None:
    block = '\n'.join([begin(label), *body_lines(8), end(label)])
    assert found(block) == []


def test_a_label_may_hold_up_to_forty_characters_before_private_key() -> None:
    allowed = 'A' * 39 + ' '
    too_long = 'A' * 40 + ' '
    assert found(begin(f'{allowed}PRIVATE KEY')) == [begin(f'{allowed}PRIVATE KEY')]
    assert found(begin(f'{too_long}PRIVATE KEY')) == []


def test_a_pgp_block_with_armor_headers_and_checksum_is_found_whole() -> None:
    lines = ['Version: Example 1.0', 'Comment: test key', '', *body_lines(9), '=QUJD']
    block = '\n'.join([begin('PGP PRIVATE KEY BLOCK'), *lines, end('PGP PRIVATE KEY BLOCK')])
    assert found(f'{block}\n') == [block]


@pytest.mark.parametrize('label', ['PGP PRIVATE KEY BLOCK', 'RSA PRIVATE KEY'])
def test_an_unterminated_block_with_headers_covers_its_headers_and_body(label: str) -> None:
    headers = (
        ['Version: Example 1.0', '']
        if label.startswith('PGP')
        else ['Proc-Type: 4,ENCRYPTED', 'DEK-Info: AES-128-CBC,0123456789ABCDEF', '']
    )
    block = '\n'.join([begin(label), *headers, *body_lines(10)])
    assert found(f'{block}\nthat is all') == [block]


@pytest.mark.parametrize('label', ['PGP PRIVATE KEY BLOCK', 'RSA PRIVATE KEY'])
def test_an_unterminated_block_with_a_blank_line_and_no_headers_covers_its_body(label: str) -> None:
    block = '\n'.join([begin(label), '', *body_lines(18, count=6), '=QUJD'])
    assert found(f'{block}\nthat is all') == [block]


@pytest.mark.parametrize(
    'tail', ['', '\n', '\nthat is all I have', '\n\nQUJDREVGR0g=', '\n\n\nQUJDREVGR0g=', '\nNote: the rest\nQUJDREVGR0g=']
)
def test_an_unterminated_block_skips_one_blank_line_only_before_a_body(tail: str) -> None:
    marker = begin('PGP PRIVATE KEY BLOCK')
    assert found(f'{marker}\n{tail}') == [marker]


def test_headers_without_a_blank_line_end_the_block_after_the_headers() -> None:
    head = '\n'.join([begin('RSA PRIVATE KEY'), 'Proc-Type: 4,ENCRYPTED'])
    assert found(f'{head}\nQUJDREVGR0g=\nSElKS0xNTk8=') == [head]


@pytest.mark.parametrize('line', ['{marker} word\n', '{marker} x ', 'name: {marker}\n', '{marker}\nComment: {marker}\n'])
def test_many_unterminated_blocks_are_each_found_in_linear_time(line: str) -> None:
    marker = begin('PRIVATE KEY')
    text = line.format(marker=marker) * 20_000
    started = time.perf_counter()
    assert found(text)
    assert time.perf_counter() - started < 5


def test_a_header_line_never_runs_into_the_next_armor_line() -> None:
    marker = begin('PRIVATE KEY')
    assert found(f'{marker}\nComment: see {marker}\n') == [marker, marker]


def test_a_block_is_cut_around_a_placeholder_inside_it() -> None:
    lines = body_lines(11)
    placeholder = '[redacted secret 1]'
    text = '\n'.join([begin('PRIVATE KEY'), lines[0], placeholder, lines[1], end('PRIVATE KEY')])
    pieces = found(text)
    assert pieces == [text[: text.index(placeholder) - 1], text[text.index(placeholder) + len(placeholder) + 1 :]]
    assert all(placeholder not in piece for piece in pieces)


def test_a_block_leaves_out_the_tokens_a_placeholder_borders() -> None:
    lines = body_lines(15, count=4)
    placeholder = '[redacted secret 1]'
    middle = f'{lines[1][:20]}{placeholder}{lines[1][20:]}'
    text = '\n'.join([begin('PRIVATE KEY'), lines[0], middle, lines[2], end('PRIVATE KEY')])

    pieces = found(text)

    assert pieces == [text[: text.index(middle) - 1], text[text.index(middle) + len(middle) + 1 :]]


def test_a_block_whose_begin_line_a_placeholder_borders_is_not_reported() -> None:
    lines = body_lines(16)
    block = '\n'.join([begin('RSA PRIVATE KEY'), *lines, end('RSA PRIVATE KEY')])

    assert found(f'[redacted token 1]{block}') == []
    assert found(f'x{block}') == [block]
    assert found(f'[redacted token 1] {block}') == [block]


def test_an_unterminated_block_stops_at_a_placeholder_line() -> None:
    lines = body_lines(12)
    block = '\n'.join([begin('PRIVATE KEY'), lines[0]])
    assert found(f'{block}\n[redacted private key 1]\n{lines[1]}') == [block]


def test_text_without_markers_gives_nothing() -> None:
    assert PrivateKeys().detect('') == []
    assert PrivateKeys().detect('the private key is in the vault, ask the team') == []


def test_placeholders_leave_no_piece_without_a_letter_or_digit() -> None:
    lines = body_lines(13)
    text = '\n'.join([begin('PRIVATE KEY'), lines[0], '[redacted secret 1]', '[redacted secret 2]', end('PRIVATE KEY')])
    pieces = found(text)
    assert len(pieces) == 2
    assert all(any(character.isalnum() for character in piece) for piece in pieces)


def test_a_body_glued_to_the_begin_line_alone_is_covered() -> None:
    block = begin('PRIVATE KEY') + 'QUJDREVGR0hJSktMTU5P'
    assert found(f'{block}\nsee you') == [block]


def test_an_unterminated_pgp_block_covers_its_checksum_line() -> None:
    block = '\n'.join([begin('PGP PRIVATE KEY BLOCK'), 'Version: Example 1.0', '', *body_lines(14), '=QUJD'])
    assert found(f'{block}\nsee you') == [block]


def test_an_indented_unterminated_block_covers_its_indented_body() -> None:
    block = '\n'.join([begin('PRIVATE KEY'), *(f'    {line}' for line in body_lines(15))])
    assert found(f'key: |\n    {block}\nnext: value') == [block]


def test_a_line_of_only_letters_after_an_unterminated_body_is_read_as_body() -> None:
    block = '\n'.join([begin('PRIVATE KEY'), *body_lines(16), 'thanks'])
    assert found(f'{block}\nsee you') == [block]


def test_a_name_and_colon_line_after_a_bare_begin_line_is_read_as_an_armor_header() -> None:
    block = '\n'.join([begin('PRIVATE KEY'), 'Note: the rest is missing'])
    assert found(f'{block}\nsee you') == [block]


def test_an_unterminated_block_flattened_onto_one_line_is_its_begin_line() -> None:
    marker = begin('PRIVATE KEY')
    assert found(f'{marker} {" ".join(body_lines(17))}') == [marker]

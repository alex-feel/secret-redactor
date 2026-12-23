"""Tests of how `Entropy` reads a candidate that holds prose written without blanks between words."""

import random

import pytest

from benchmark import synth
from secret_redactor.stages import Allowlist
from secret_redactor.stages import Entropy
from secret_redactor.stages import PasswordShapes
from secret_redactor.stages._value_shapes import holds_unspaced_letter
from secret_redactor.stages._value_shapes import shannon_entropy
from tests.stages import unspaced as u

MEGABYTE = 1 << 20


def value(seed: int, length: int) -> str:
    return synth.random_string(random.Random(seed), synth.ALNUM, length)


def hex_value(seed: int, length: int) -> str:
    return synth.make_hex(random.Random(seed), length)


def uuid_value(seed: int) -> str:
    rng = random.Random(seed)
    return '-'.join(synth.make_hex(rng, length) for length in (8, 4, 4, 4, 12))


def found(text: str) -> list[str]:
    return [text[span.start : span.end] for span in Entropy().detect(text)]


def assert_reported_when_read_whole(token: str) -> None:
    """Assert the conditions under which a scorer that reads the token whole reports it.

    The token has at least 32 characters, a letter and a digit, and at least 4 bits per character,
    so a line that is left only because its candidate is read by runs cannot pass for another reason.
    """
    assert len(token) >= 32
    assert any(character.isalpha() for character in token)
    assert any(character.isdigit() for character in token)
    assert shannon_entropy(token) >= 4.0


def fullwidth(text: str) -> str:
    return ''.join(chr(ord(character) + 0xFEE0) for character in text)


@pytest.mark.parametrize(
    'character',
    [
        '\u0e01',
        '\u0e81',
        '\u0f40',
        '\u1000',
        '\u1780',
        '\u3042',
        '\u30a2',
        '\u31f0',
        '\u3400',
        '\u4e00',
        '\uac00',
        '\uf900',
        '\uff66',
        '\U00020000',
        '\u9fff',
        '\ud7a3',
        '\uff9f',
        '\U0003134a',
        '\u30fc',
    ],
)
def test_a_letter_of_a_script_written_without_blanks_is_told(character: str) -> None:
    text = f'ab{character}cd'

    assert holds_unspaced_letter(text, 0, len(text))


@pytest.mark.parametrize(
    'character',
    [
        '\u0e31',
        '\u0e50',
        '\u30fb',
        '\u3007',
        '\u1100',
        '\u3131',
        '\u3105',
        '\u3005',
        '\uff21',
        '\uff65',
        '\U00031350',
        '\u0436',
        '\u00e9',
    ],
)
def test_a_mark_digit_or_letter_of_another_script_is_not(character: str) -> None:
    text = f'ab{character}cd'

    assert not holds_unspaced_letter(text, 0, len(text))


def test_a_letter_outside_the_stretch_is_not_counted() -> None:
    text = f'abc{u.KEY}def'

    assert not holds_unspaced_letter(text, 0, 3)
    assert not holds_unspaced_letter(text, 5, len(text))
    assert holds_unspaced_letter(text, 2, 4)


def fullwidth_sentence() -> str:
    return f'{u.UPGRADED_TO_VERSION}2{u.AFTER}{fullwidth("API3")}{u.API}{u.TIMES_OUT_AT_STARTUP}'


@pytest.mark.parametrize(
    'sentence',
    [u.ZH, u.JA, u.TH, u.LO, u.KO, fullwidth_sentence()],
    ids=['zh', 'ja', 'th', 'lo', 'ko', 'zh-fullwidth'],
)
def test_a_sentence_written_without_blanks_is_left(sentence: str) -> None:
    assert_reported_when_read_whole(sentence)

    assert found(f'see {sentence} now') == []


def test_other_scripts_written_without_blanks_are_still_scored_whole() -> None:
    letters = fullwidth('ABCDEFGHIJKLMNOPQRSTUVWXYZ012345')
    decomposed = f'가{value(1, 32)}가'
    fallback = f'{u.VERSION}2]({u.ZH_AFTER_VERSION_LINK}'

    for token in (u.RUSSIAN_UNSPACED, u.GERMAN_COMPOUND, letters, decomposed, fallback):
        assert found(f'see {token} now') == [token]


def test_a_spaced_sentence_and_a_token_a_placeholder_borders_give_nothing() -> None:
    assert found(u.KO_SPACED) == []
    assert found(f'{u.KEY_IS}[redacted secret 1]{u.DO_NOT_LEAK}{u.ZH}') == []


def test_a_value_glued_to_such_prose_is_reported_alone() -> None:
    key = value(2, 32)
    thai = value(3, 40)
    between = value(4, 40)
    first, second = value(5, 32), value(6, 32)

    assert_reported_when_read_whole(f'{u.KEY_IS}{key}{u.DO_NOT_LEAK}')
    assert found(f'{u.KEY_IS}{key}{u.DO_NOT_LEAK}') == [key]
    assert found(f'{u.THAI_PASSWORD_IS}{thai}{u.THAI_POLITE_END}') == [thai]
    assert found(f'{u.PLEASE_SET}{between}{u.SET_AS_NEW_KEY_AND_RESTART}') == [between]
    assert found(f'{u.FIRST}{first}{u.SECOND}{second}{u.END}') == [first, second]


def test_an_ascii_mark_goes_with_its_run_and_a_fullwidth_mark_does_not() -> None:
    key = value(7, 32)

    assert found(f'{u.KEY}:{key}{u.DO_NOT_LEAK}') == [f':{key}']
    assert found(f'{u.KEY}{u.FULLWIDTH_COLON}{key}{u.IDEOGRAPHIC_FULL_STOP}') == [key]


def test_an_assignment_run_reports_its_value() -> None:
    long_value, short_value, connection = value(8, 32), value(9, 31), value(10, 32)

    assert found(f'{u.DATABASE}password={long_value}{u.THEN_RESTART}') == [long_value]
    assert found(f'{u.DATABASE}password={short_value}{u.THEN_RESTART}') == [short_value]
    assert found(f'Server=db;Password={u.PASSWORD_IS}{connection};') == [connection]


def test_a_code_name_glued_to_such_prose_is_reported_alone() -> None:
    assert found(f'{u.CALL}getUserProfileByIdentifier2Async{u.RETURNED_NULL}') == ['getUserProfileByIdentifier2Async']


def test_a_run_is_read_as_written() -> None:
    route, bracketed, opened = value(11, 32), value(12, 32), value(13, 32)
    option, glued_option = value(14, 32), value(15, 32)
    colon, period = value(16, 31), value(17, 31)

    assert found(f'/api/v1/{u.USER}/{route}/{u.DETAILS}') == [f'/{route}/']
    assert found(f'{u.KEY_IS}({bracketed}){u.DO_NOT_LEAK}') == [f'({bracketed})']
    assert found(f'({opened}{u.DO_NOT_LEAK}') == [opened]
    assert found(f'--password={option}{u.THEN_RESTART}') == [option]
    assert found(f'{u.USE}--password={glued_option}{u.LOG_IN}') == [f'--password={glued_option}']
    assert found(f'{u.KEY}:{colon}') == [f':{colon}']
    assert found(f'{u.KEY_IS}{period}.') == [f'{period}.']
    assert found(f'getUserProfileByIdentifier2Async={u.CHINESE_DESCRIPTION}') == ['getUserProfileByIdentifier2Async=']


def test_the_whole_token_reading_of_a_bracket_is_kept() -> None:
    passing, short = value(18, 32), value(19, 31)
    token = f'{u.KEY_IS}{short}]({u.DO_NOT_LEAK_THIS_VALUE}'

    assert found(f'{u.VERSION}2]({passing}{u.AFTER_THAT_THE_SERVER}') == [passing]
    assert found(token) == [token]


HARMLESS_GLUED = {
    'commit-id': f'{u.COMMIT}{hex_value(20, 40)}{u.FIXED_THIS_PROBLEM}',
    'uuid': f'{u.FILE}{uuid_value(21)}{u.UPLOADED}',
    'digest': f'{u.IMAGE}sha256:{hex_value(22, 64)}{u.WAS_FETCHED}',
    'stack-frame': f'{u.EXCEPTION}org.example.queue.Sender.runOnce(Sender.java:243){u.FAILED_AT}',
    'short-path-part': f'docs/{u.GUIDE}/{value(23, 16)}/setup.md',
}


@pytest.mark.parametrize('token', HARMLESS_GLUED.values(), ids=HARMLESS_GLUED.keys())
def test_a_harmless_shape_glued_to_such_prose_is_left(token: str) -> None:
    assert_reported_when_read_whole(token)

    assert found(f'see {token} now') == []


STATED_COSTS = {
    'key-of-31': f'{u.KEY_IS}{value(24, 31)}{u.DO_NOT_LEAK}',
    'key-of-24': f'{u.ACCESS_TOKEN}{value(25, 24)}{u.PLEASE_USE}',
    'hex-key': f'{u.SIGNING_KEY_IS}{hex_value(26, 32)}{u.KEEP_IT_SAFE}',
}


@pytest.mark.parametrize('line', STATED_COSTS.values(), ids=STATED_COSTS.keys())
def test_a_short_or_hex_key_glued_to_such_prose_is_left_to_the_model(line: str) -> None:
    """These are the stated costs: with the rules alone, such a key is not reported."""
    assert_reported_when_read_whole(line)

    assert found(line) == []


def test_the_password_shape_stage_reports_nothing_in_such_prose() -> None:
    assert PasswordShapes().detect(f'{u.PASSWORD_IS}{value(27, 10)}!aB3#xyz{u.REMEMBER_IT}') == []
    assert PasswordShapes().detect(f'{u.KEY_IS}{value(28, 32)}{u.DO_NOT_LEAK}') == []


def marked(text: str) -> list[tuple[str, str]]:
    return [(text[span.start : span.end], span.kind) for span in Allowlist().detect(text)]


def test_the_allowlist_marks_no_value_glued_to_such_prose() -> None:
    commit = hex_value(29, 40)
    shown = hex_value(30, 40)
    spaced = hex_value(31, 40)
    url = f'https://example.com/wiki/{u.INSTALL_GUIDE}v2'

    assert marked(u.ZH) == []
    assert marked(u.JA) == []
    assert marked(f'{u.KEY_IS}{value(32, 32)}{u.DO_NOT_LEAK}') == []
    assert marked(f'{u.COMMIT}{commit}{u.FIXED_THIS_PROBLEM}') == []
    assert marked(f'{u.COMMIT}{u.FULLWIDTH_COLON}{shown}{u.IDEOGRAPHIC_FULL_STOP}') == []
    assert marked(f'see {url} now') == [(url, 'url part')]
    assert marked(f'{u.COMMIT} {spaced} {u.FIXED_THIS_PROBLEM}') == [(spaced, 'hex id')]


@pytest.mark.parametrize(
    'unit',
    [
        u.CHINESE_CHARACTER,
        f'{u.CHINESE_CHARACTER}a',
        f'a{u.CHINESE_CHARACTER}',
        f'{u.CHINESE_CHARACTER}1a',
        f'{u.KATAKANA_KA}!',
    ],
)
def test_a_megabyte_of_such_text_finishes(unit: str) -> None:
    text = unit * (MEGABYTE // len(unit))

    assert all(span.end <= len(text) for span in Entropy().detect(text))

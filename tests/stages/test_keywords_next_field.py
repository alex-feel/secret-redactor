"""Tests of the next named field after a short own value of a naming word, which `Keywords` reads only when it is hexadecimal.

A naming word written with a short symbol of letters and digits glued to its own separator, as in
`password=P2, appName=...`, is followed by the next field of a list, not by the word's value: the
search then reads only a later value in hexadecimal digits alone that holds a digit. Every
secret-like value is made up and built from parts at run time.
"""

import pytest

from secret_redactor.stages import Allowlist
from secret_redactor.stages import Keywords
from secret_redactor.stages._next_field import is_hex
from secret_redactor.stages._next_field import is_symbol
from secret_redactor.stages._next_field import opens_next_field
from tests.stages import russian

HEX40 = ('3f9a1c07be52' + 'd84e6a0f') * 2
HEX64 = HEX40 + HEX40[:24]
HEX8 = HEX40[:8]
RANDOM = 'Hk4qZ8wN' + '2pR7tV5mX3bJ'
"""Twenty letters and digits."""
UUID = '-'.join((HEX40[:8], HEX40[8:12], '4' + HEX40[12:15], 'a' + HEX40[15:18], HEX40[18:30]))
APP = 'appName="Kiosk QA"'


def found(text: str) -> list[tuple[str, str]]:
    return [(text[span.start : span.end], span.kind) for span in Keywords().detect(text)]


@pytest.mark.parametrize(
    'tail',
    [
        ', appName="x"',
        '; appName="x"',
        '&client="x"',
        ' appName="x"',
        '   appName="x"',
        '\tappName="x"',
        ', appName:="x"',
        ', appName: "x"',
        ' --branch=x',
        ' -b=x',
        ', app=="x"',
        ', _app=x',
        ', app.name=x',
    ],
    ids=[
        'comma',
        'semicolon',
        'ampersand',
        'one blank',
        'several blanks',
        'tab',
        'colon and equals sign',
        'colon',
        'long option',
        'short option',
        'doubled equals sign',
        'underscore first',
        'dotted name',
    ],
)
def test_a_named_field_after_the_value_opens_the_next_field(tail: str) -> None:
    assert opens_next_field('v1' + tail, 2)


@pytest.mark.parametrize(
    'tail',
    [
        ',\nappName="x"',
        ', ---app="x"',
        ', 9app="x"',
        ' https://example.com/x',
        ' then "x"',
        ', appName "x"',
        '',
    ],
    ids=[
        'line break',
        'three dashes',
        'digit first',
        'url scheme',
        'prose',
        'name without a separator',
        'end of the text',
    ],
)
def test_no_named_field_after_the_value_opens_none(tail: str) -> None:
    assert not opens_next_field('v1' + tail, 2)


def test_blanks_after_the_final_comma_of_the_value_open_the_next_field() -> None:
    assert opens_next_field('v1, appName="x"', 3)


@pytest.mark.parametrize('value', ['v1', 'a', 'P2', 'ab12cd3', 'v1,', 'v1;', russian.PASSWORD])
def test_letters_and_digits_alone_are_a_symbol(value: str) -> None:
    assert is_symbol(value, 0, len(value))


@pytest.mark.parametrize('value', ['P-2', 'p.2', '***', ',', '"v1"'])
def test_a_value_with_a_mark_is_no_symbol(value: str) -> None:
    assert not is_symbol(value, 0, len(value))


@pytest.mark.parametrize(
    'value',
    [HEX8, HEX40, HEX40.upper(), '0x' + HEX40, HEX40 + ',', HEX40 + ';'],
    ids=['8 digits', '40 digits', 'upper case', 'lowercase prefix', 'final comma', 'final semicolon'],
)
def test_hexadecimal_digits_with_a_digit_are_hex(value: str) -> None:
    assert is_hex(value, 0, len(value))


@pytest.mark.parametrize(
    'value',
    ['deadbeef' + 'cafefeed', '0X' + HEX40, HEX40 + '.', HEX40 + ')', UUID, 'sha256:' + HEX64, RANDOM],
    ids=['no digit', 'upper-case prefix', 'final period', 'final closer', 'uuid', 'prefixed digest', 'random'],
)
def test_other_values_are_no_hex(value: str) -> None:
    assert not is_hex(value, 0, len(value))


def test_keywords_reads_no_field_after_a_short_own_value() -> None:
    assert found('token=v1, ' + APP) == []


def test_keywords_reads_a_hexadecimal_field_after_a_short_own_value() -> None:
    assert found('token=v1, sig=' + HEX40) == [(HEX40, 'token')]


def test_a_later_naming_word_alone_reports_its_value_after_a_step_symbol() -> None:
    assert found('password=P2, token=' + RANDOM) == [(RANDOM, 'token')]


def test_the_allowlist_marks_a_harmless_later_field_after_a_short_own_value() -> None:
    text = 'token=v1, digest=sha256:' + HEX64

    assert [text[span.start : span.end] for span in Allowlist().detect(text)] == ['digest=sha256:' + HEX64]


def test_the_allowlist_leaves_a_hexadecimal_later_field_unmarked() -> None:
    assert Allowlist().detect('token=v1, sig=' + HEX40) == []


def test_a_later_naming_word_reports_its_value_under_its_own_kind() -> None:
    assert found('token=v1, secret=' + RANDOM) == [(RANDOM, 'secret')]

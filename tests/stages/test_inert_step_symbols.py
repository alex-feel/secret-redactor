"""Tests of the step symbols, the short names of a letter and digits that the inert-value test takes for no secret."""

import pytest

from secret_redactor.stages._inert import DEFAULT_INERT_VALUES

is_inert = DEFAULT_INERT_VALUES.is_inert


STEP_SYMBOLS = ('P2', 'P12', 'Px', 'A0', 'A1', 'A99', 'Z9', 'Z00', 'Zx', 'Q7', 'Mx', 'Ix', 'P0', 'P00', 'K12', 'L2')


@pytest.mark.parametrize('value', STEP_SYMBOLS)
def test_step_symbols_are_inert(value: str) -> None:
    assert is_inert(value)


@pytest.mark.parametrize(
    'value',
    [
        'p2',
        'pX',
        'ix',
        'P',
        'P123',
        'P2x9',
        'PxX',
        'Pxx',
        'P1x',
        '1A',
        '\u00c42',
        '\u00c912',
        '\u212a2',
        '\u01302',
        '\u212ax',
        '\u04202',
        '\u041f2',
        'P\u00b2',
        'P\u0662',
        '\uff302',
        'P 2',
        'P-2',
        'P_2',
        'P2,',
        'P2.',
        'P2;',
        'Pw',
        'Pa',
        'Pw123',
        'pw1',
        'pA',
        'pa',
        'PW1',
        'pW1',
        'PA1',
        'Pwd1',
        'PwX',
        'Pw1x',
        'P1w',
        '1Pw',
        'PAB',
        'Pw1,',
        'Pw1.',
        'PA,',
        'PA.',
        'Pw 1',
        'P A',
        'P\u00e41',
        'P\u017f1',
        'P\u01311',
        '\u212aa1',
        'P\u212a',
        '\u212aA',
        'P\u0130',
        '\u00c4A',
        'P\u00c4',
        '\u0420A',
        'P\u04301',
        'Pw\u00b2',
        'Pw\u0662',
        '\uff30w1',
        '\uff30A',
    ],
)
def test_values_near_the_step_symbols_are_not_inert(value: str) -> None:
    assert not is_inert(value)


def test_a_step_symbol_is_judged_only_in_the_given_range() -> None:
    text = 'k=P2;more'

    assert is_inert(text, 2, 4)
    assert not is_inert(text, 2, 5)
    assert not is_inert(text)


@pytest.mark.parametrize(
    'value',
    [
        'Pw1',
        'Pq12',
        'Pa12',
        'Aa0',
        'Zz9',
        'Aa00',
        'Zz99',
        'Ab1',
        'Xy7',
        'Tm42',
        'Px1',
        'PA',
        'PB',
        'PW',
        'AA',
        'ZZ',
        'AZ',
        'KQ',
        'PX',
    ],
)
def test_wider_step_symbols_are_inert(value: str) -> None:
    assert is_inert(value)


def test_a_wider_step_symbol_is_judged_only_in_the_given_range() -> None:
    assert is_inert('k=Pw1;more', 2, 5)
    assert is_inert('k=PA.x', 2, 4)
    assert not is_inert('k=Pw1;more', 2, 6)
    assert not is_inert('k=PA.x', 2, 5)
    assert not is_inert('k=Pw1;more')

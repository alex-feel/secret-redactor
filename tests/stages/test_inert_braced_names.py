"""Tests of the inert test on a single-braced name, alone and as the value of a connection-string parameter."""

import time

import pytest

from secret_redactor.stages._inert import DEFAULT_INERT_VALUES

is_inert = DEFAULT_INERT_VALUES.is_inert


def field_is_inert(text: str) -> bool:
    start = text.rindex('{')
    return is_inert(text, start, text.index('}', start) + 1)


@pytest.mark.parametrize(
    'value',
    ['{password}', '{db_password}', '{_x}', '{a}', '{api_key!r}', '{a!s}', '{a!a}', '{VALUE}', '{пароль}', '{x1}'],
)
def test_a_single_braced_name_is_inert(value: str) -> None:
    assert is_inert(value)


@pytest.mark.parametrize(
    'value',
    [
        '{password!x}',
        '{password!}',
        '{cfg.password}',
        '{a[0]}',
        '{a:>5}',
        '{1abc}',
        '{pass word}',
        '{ password }',
        '{password',
        'x{password}',
        '{password}x',
        '{{password}}x',
        '{ab;cd}',
    ],
)
def test_a_braced_value_that_is_no_single_name_is_not_inert(value: str) -> None:
    assert not is_inert(value)


def test_an_empty_pair_of_braces_stays_the_positional_field() -> None:
    assert is_inert('{}')
    assert not is_inert('Pwd={};', 4, 6)


@pytest.mark.parametrize(
    ('text', 'inert'),
    [
        ('password={password}', True),
        ('Server=db;Password={db_password};', True),
        ('Server=db;Pwd={Summer};', False),
        ('Pwd={pwd};', True),
        ('Pwd={letmein};', False),
        ('Server=db; Pwd={Summer}', False),
        ('Server=db; Pwd={pwd}', True),
        ('Server=db;={password}', False),
        ('a;b\nPwd={Summer}', True),
        ('Server=db;P={p}', True),
        ('Server=db;Pwd={p};', True),
        ('Server=db;P={pwd};', True),
        ('Server=db;Pwd={_};', False),
        ('x={p}', True),
        ('Server=db;Pwd={pass_word}', False),
        ('Server=db;Password={pass};', True),
        ('Server=db;Pwd={password};', False),
        ('Server=db;Pwd={db_password};', False),
        ('Server=db;Password="{password}";', True),
        ("Server=db;Pwd='{Summer}';", True),
        ('Server=db;' + 'x' * 199 + '={Summer}', False),
        ('Server=db;' + 'x' * 240 + '={Summer}', False),
        ('Server=db;' + 'x' * 240 + '_pwd={Summer}', False),
        ('Server=db;' + 'x' * 240 + '_password={password}', True),
    ],
)
def test_a_braced_name_is_inert_unless_a_parameter_name_neither_holds_it_nor_sits_in_it(text: str, inert: bool) -> None:
    assert field_is_inert(text) is inert


@pytest.mark.parametrize(
    ('text', 'inert'),
    [
        ('Pwd={test};Server=db', False),
        ('My test setup:\nPwd={test};Server=db', False),
        ('The summer release database\nPwd={Summer};Server=db', False),
        ('Password={db_password};Server=db', True),
        ('The connection string:\nPassword={db_password};Server=db', True),
        ('conn = "Password={db_password};Server=db"', True),
        ('conn = "Pwd={test};Server=db"', False),
        ('conn = "Pwd={db_password};Server=db"', False),
        ('db_pass = "x"\nconn = f"Pwd={db_pass};Server=db"', False),
        ('connect("Pwd={pwd};Server=db")', True),
        ('connect("Pwd={test};Server=db")', False),
        ('connect("Password={db_password};Server=db")', False),
        ('Pwd = {pwd};Server=db', True),
        ('Pwd = {Summer};Server=db', False),
        ('a;b\nPwd={pwd};', True),
        ('a;b\nPwd={Summer};', False),
        ('x: Pwd={pwd};', True),
        ('user=bob&password={password};x=1', True),
        ('My test setup: Pwd={test};Server=db', True),
        ('a=b={b};', True),
        ('a=b={pwd};c', False),
        ('the password is {password};', True),
        ('curl -u admin:{password}; echo', False),
        ('={password};', False),
        ('k=={password};', False),
        ('{password};', False),
    ],
)
def test_the_name_of_a_parameter_that_only_a_semicolon_closes_is_its_own(text: str, inert: bool) -> None:
    assert field_is_inert(text) is inert


def test_every_braced_name_of_a_dense_line_is_judged_in_linear_time() -> None:
    unit = '={password} '
    text = unit * (1_000_000 // len(unit))
    started = time.perf_counter()
    assert all(is_inert(text, start, start + 10) for start in range(1, len(text), len(unit)))
    assert time.perf_counter() - started < 5


@pytest.mark.parametrize('unit', ['pwd={pwd};', 'a=b={b};'])
def test_every_parameter_of_a_dense_connection_string_is_judged_in_linear_time(unit: str) -> None:
    text = unit * (1_000_000 // len(unit))
    offset = unit.index('{')
    width = unit.index('}') + 1 - offset
    started = time.perf_counter()
    assert all(is_inert(text, start + offset, start + offset + width) for start in range(0, len(text), len(unit)))
    assert time.perf_counter() - started < 5


def test_a_parameter_under_a_long_line_of_words_is_judged_in_linear_time() -> None:
    text = 'word ' * 200_000 + '\nPwd={word};'
    start = text.rindex('{')
    started = time.perf_counter()
    assert not is_inert(text, start, start + 6)
    assert time.perf_counter() - started < 5

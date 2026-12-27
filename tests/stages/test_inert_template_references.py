"""Tests of the inert test on build and template reference forms and on positional format fields."""

import time

import pytest

from secret_redactor.stages._inert import DEFAULT_INERT_VALUES

is_inert = DEFAULT_INERT_VALUES.is_inert


def field_is_inert(text: str) -> bool:
    start = text.rindex('{')
    return is_inert(text, start, text.index('}', start) + 1)


@pytest.mark.parametrize(
    'value',
    [
        '@db.password@',
        '@jdbc.password@',
        '@spring.datasource.db-pass_1@',
        '@a.b@',
        '@API_KEY@',
        '@DB_PASSWORD2@',
        '@A@',
        '$ENV{DB_PASSWORD}',
        '$CACHE{KEY_PASSWORD}',
        '$env{db_password}',
        '$ENV{_X1}',
        '#{password}',
        '#{Octopus.Action.Password}',
        '#{API_TOKEN}#',
        '#{@db_password}',
        '#{$api-key}',
        '#{keys[0]}',
        '#{_x}',
        '{0}',
        '{}',
        '{12}',
        '{0:s}',
        '{1:yyyy-MM-dd}',
        '{0,-12}',
        '{0, 5}',
        '{0,12:N2}',
    ],
)
def test_a_template_reference_form_is_inert(value: str) -> None:
    assert is_inert(value)


@pytest.mark.parametrize(
    'value',
    [
        '@pass@',
        '@Db.Password@',
        '@db.Password@',
        '@Summer2024@',
        '@MY-PASS@',
        '@MY.PASS@',
        '@db.password.@',
        '@1db.password@',
        '@db.password',
        'x@pass@',
        '$opt{password}',
        '$ENV{1X}',
        '$ENV{}',
        "$ENV{'DB_PASSWORD'}",
        '$ENV{X}Summer24',
        '$ENV{F1y!}',
        '#{}',
        '#{1234}',
        '#{pass word}',
        '#{a[b c]}',
        "#{ENV.fetch('X', 'literal')}",
        'Pass#{word}',
        '{123}',
        '{0:{1}}',
        '{0:a b}',
        '{0!r}',
        '{0.name}',
        '{password}',
        '{12}x',
    ],
)
def test_a_value_unlike_the_forms_is_not_inert(value: str) -> None:
    assert not is_inert(value)


@pytest.mark.parametrize(
    ('text', 'inert'),
    [
        ('password={0}', True),
        ('Server=db;Pwd={0}', False),
        ('Server=db; Pwd={0}', True),
        ('Pwd={0};', False),
        ('{0};', False),
        ('Server=db;={0}', True),
        ('a;b\nPwd={0}', True),
        ('Server=db;' + 'x' * 30 + '_password={0}', False),
        ('Server=db;' + 'x' * 199 + '={0}', False),
        ('Server=db;' + 'x' * 240 + '_password={0}', False),
        ('Server=db;Password="{1}";', True),
        ("Server=db;Password='{1}';", True),
        ('Bearer {0}', True),
    ],
)
def test_a_positional_field_is_inert_unless_it_is_a_connection_string_parameter(text: str, inert: bool) -> None:
    assert field_is_inert(text) is inert


@pytest.mark.parametrize(
    'text',
    [
        '@' + 'a.' * 500_000,
        '@' + 'A_' * 500_000,
        '@a.' + 'a-' * 500_000 + '!',
        '$ENV{' + 'A' * 1_000_000,
        '#{' + 'a.' * 500_000,
        '#{a[' + 'x' * 1_000_000,
        '{0:' + 'x' * 1_000_000,
        '{0,' + ' ' * 1_000_000,
        '{' + '1' * 1_000_000,
    ],
    ids=[
        'at-dotted',
        'at-capitals',
        'at-dashes',
        'env',
        'hash-name',
        'hash-index',
        'field-format',
        'field-width',
        'field-digits',
    ],
)
def test_a_long_token_that_opens_a_template_form_and_never_closes_it_is_judged_in_linear_time(text: str) -> None:
    started = time.perf_counter()
    assert not is_inert(text)
    assert time.perf_counter() - started < 5


def test_every_field_of_a_dense_line_and_a_field_after_a_long_name_are_judged_in_linear_time() -> None:
    unit = '={0} '
    text = unit * (1_000_000 // len(unit))
    named = ';' + 'x' * 1_000_000 + '={0}'
    started = time.perf_counter()
    assert all(is_inert(text, start, start + 3) for start in range(1, len(text), len(unit)))
    assert not is_inert(named, len(named) - 3, len(named))
    assert time.perf_counter() - started < 5

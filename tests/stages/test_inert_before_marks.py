"""Tests of the inert test on a value that ends in a run of code marks glued after a stand-in."""

import time
from itertools import product

import pytest

from secret_redactor.stages._inert import DEFAULT_INERT_VALUES
from secret_redactor.stages._inert import InertValues
from secret_redactor.stages._inert import inert_values

MARKS = ',;)]}.:'
PASSWORD_MARKS = inert_values(frozenset({'password'}))
RANDOM = ''.join(['Xq7', 'tR2', 'mL9', 'vK4'])
"""A made-up random value of letters and digits."""


def before_marks(value: str, prefix: str = '', suffix: str = '', inert: InertValues = DEFAULT_INERT_VALUES) -> bool:
    text = prefix + value + suffix
    return inert.is_inert_before_marks(text, len(prefix), len(prefix) + len(value))


def by_definition(inert: InertValues, text: str, start: int, end: int) -> bool:
    """Tell whether some cut with only marks after it leaves an inert value, by trying every cut.

    Returns:
        The answer of the definition, cut by cut.
    """
    return any(
        inert.is_inert(text, start, cut)
        for cut in range(start + 1, end)
        if all(character in MARKS for character in text[cut:end])
    )


@pytest.mark.parametrize(
    'value',
    ['false,', 'None);', 'None):', 'false.', '${NAME},', '${TOKEN}};', 'os.environ[NAME]),', 'P2,', 'xxxxx;', '........'],
)
def test_a_stand_in_with_a_run_of_code_marks_glued_after_it_is_inert(value: str) -> None:
    assert before_marks(value)


@pytest.mark.parametrize(
    'value',
    ['false', 'false!', 'false?', 'false>', 'false,true', 'false-flag,', 'undefined,', 'Sunshine.', ',', ',,,,,,,,'],
)
def test_a_value_without_an_inert_cut_before_its_marks_is_not(value: str) -> None:
    assert not before_marks(value)


def test_a_positional_field_right_before_a_semicolon_stays_a_value() -> None:
    assert not before_marks('{1};', 'Server=db;Pwd=')
    assert not before_marks('{0};')
    assert not before_marks('{0};', 'password=')
    assert not before_marks('{0};', 'Server=db;Pwd=')
    assert before_marks('{0},')
    assert before_marks('{0}:', 'password=')
    assert before_marks('{0})', 'password=')


def test_a_braced_name_before_marks_is_read_where_it_stands() -> None:
    assert before_marks('{password},')
    assert before_marks('{password}),', 'password=')
    assert before_marks('{api_key!r}.', 'api_key=')
    assert before_marks('{db_password},', 'Server=db;Password=')
    assert before_marks('{password};', 'password=')
    assert not before_marks('{Summer},', 'Server=db;Pwd=')
    assert not before_marks('{Summer};', 'Pwd=')
    assert not before_marks('{pass word},', 'password=')
    assert not before_marks('{password}!,', 'password=')


def test_the_mark_kind_words_of_the_object_reach_the_reading() -> None:
    assert before_marks('[REDACTED:password],', inert=PASSWORD_MARKS)
    assert not before_marks('[REDACTED:token],', inert=PASSWORD_MARKS)


CORES = [
    *['', '...', '%s', 'changeme', 'null', 'None', 'true', 'false', 'redacted'],
    *['xxxxx', '****', 'YOUR_PASSWORD', 'example2024', 'your_api_key_123', 'my-sample-token', 'example.com'],
    *['${DB_PASSWORD}', '$${DB}', '$TOKEN', '$$TOKEN', '%(password)s', '{.data.token}', '{.items[0].name}'],
    *['P2', 'P12', 'Px', 'Pw1', 'Pq12', 'PA'],
    *['[REDACTED]', '[пароль]', '%DB_PASSWORD%', '@db.password@', '@API_KEY@', '$ENV{DB_PASSWORD}', '$CACHE{KEY}'],
    *['#{password}', '#{keys[0]}', '#{API_TOKEN}#', '$HOME/.ssh/id_ed25519', '$(CONFIG_DIR)/keys/app.pem'],
    *['abcd****wxyz', 'ab12xxxxxxxx', '7f3a...xxxx', 'xxxx-xxxx-1234', '$env:DB_PASSWORD', '!DB_PASSWORD!'],
    *["[parameters('adminPassword')]", '%env(DB_PASSWORD)%', '$__env{DB_PASSWORD}', '0' * 16, 'test_' + 'a' * 16],
    *['-'.join(['0' * 8, '0' * 4, '0' * 4, '0' * 4, '0' * 12]), '[REDACTED:password]', '***REDACTED***'],
    *['<password>', '<your api key>', '{{ secrets.token }}', '${{ secrets.TOKEN }}', "os.environ['DB_PASSWORD']"],
    *['os.environ[NAME]', "<%= ENV['DB_PASSWORD'] %>", '$(gcloud auth print-access-token)'],
    *['{0}', '{}', '{12}', '{1:s}', '{0,-12}', '{0:yyyy-MM-dd}'],
    *['{password}', '{api_key!r}', '{pwd}', '{Summer}', '{_}', '{pass word}', '{password!x}'],
    *['your', 'a-your', 'yourself2024', '${', '{123}', 'P123', '$HOME/', 'os.getenv[NAME]'],
    *[RANDOM, 'plain', 'a'],
]
"""One value of every inert form and the near misses of those forms."""

TAILS = [
    *(''.join(run) for length in range(1, 4) for run in product(MARKS, repeat=length)),
    *(mark * 12 for mark in MARKS),
    MARKS * 3,
    '}' * 5 + '.' * 5,
    *(tail for run in (',', '.)', ':;]', '}' * 4) for tail in (run + '!', run + '>', run + 'a', run[:1] + '!' + run)),
]
"""Every run of up to three marks, longer runs, and runs with a character that is no mark inside or after them."""

CONTEXTS = [('', ''), ('password=', ''), ('Server=db;Pwd=', ''), ('', ';'), ('password=', ';'), ('Server=db;Pwd=', ';')]


@pytest.mark.parametrize('core', CORES)
def test_the_reading_agrees_with_trying_every_cut(core: str) -> None:
    for inert, tail, (prefix, suffix) in product((DEFAULT_INERT_VALUES, PASSWORD_MARKS), TAILS, CONTEXTS):
        text = prefix + core + tail + suffix
        start, end = len(prefix), len(prefix) + len(core) + len(tail)
        assert inert.is_inert_before_marks(text, start, end) == by_definition(inert, text, start, end), text


@pytest.mark.parametrize(
    'text',
    [
        'a' + '.' * 1_000_000,
        '.' * 1_000_000,
        'a_' * 500_000 + '.' * 1_000_000,
        'ab-' * 300_000 + '}' * 1_000_000,
        '${A' + MARKS * 150_000,
        '{0:' + '.' * 1_000_000,
        'x' * 1_000_000 + ':' * 1_000_000,
        'a' + '.' * 1_000_000 + '!,',
        '$HOME/a' + '.' * 1_000_000 + '!,',
        'example' + '.' * 1_000_000 + '!.',
        '...' + ']' * 500_000 + '.' * 500_000 + 'a.',
        '$HOME/a' + '.' * 500_000 + '//' + '.' * 500_000 + 'b.',
    ],
)
def test_a_megabyte_token_that_ends_in_a_long_run_of_marks_is_judged_in_linear_time(text: str) -> None:
    started = time.perf_counter()
    DEFAULT_INERT_VALUES.is_inert_before_marks(text, 0, len(text))
    assert time.perf_counter() - started < 5

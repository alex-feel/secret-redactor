"""Tests of a value that opens with a brace right after a name and its `=`, as JDBC and ODBC connection strings quote one.

Every secret-like value is made up and built from parts at run time.
"""

from typing import SupportsIndex

import pytest

from secret_redactor import Kind
from secret_redactor.stages import Allowlist
from secret_redactor.stages import Entropy
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages._connection import braced_values
from secret_redactor.stages._connection import parameter_boundaries
from secret_redactor.stages._text import TextView
from tests.stages.connection_reading import components

PART = 'Fy6' + 'q'
REST = 'Hk3' + 'w'
VALUE = '{' + PART + ';Gz=' + REST + '}'
RANDOM = 'Kp9xQ2mZ' + 'Lw4Rt8'
STORE = 'x9Kq' + '2mZw'
PH = '[redacted ' + 'password 1]'


class CountedText(str):
    """A text that counts the characters its searches for a closing brace read."""

    read = 0

    def find(self, sub: str, start: SupportsIndex | None = None, end: SupportsIndex | None = None, /) -> int:
        found = super().find(sub, start, end)
        if sub == '}':
            first = 0 if start is None else int(start)
            last = len(self) if end is None else int(end)
            self.read += (last if found < 0 else found + 1) - first
        return found


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        pytest.param('Pwd={ab;cd=ef};', {4: 14}, id='inner parameter'),
        pytest.param('Pwd={ab}}cd;x=yz9}', {4: 18}, id='doubled closer inside'),
        pytest.param('Pwd={ab}};x=y}', {4: 14}, id='doubled closer then a parameter'),
        pytest.param('Pwd={ab}}}', {4: 10}, id='doubled closer then the closer'),
        pytest.param('Pwd={a;b={c};d=e}', {4: 12}, id='brace inside opens nothing'),
        pytest.param('Pwd={a;b=c};Key={d;e=f};', {4: 11, 16: 23}, id='two values'),
        pytest.param('Pwd={}', {4: 6}, id='empty'),
        pytest.param('Pwd={ }', {4: 7}, id='blank'),
    ],
)
def test_a_braced_value_runs_to_its_first_closing_brace_that_is_not_doubled(text: str, expected: dict[int, int]) -> None:
    assert braced_values(text) == expected


@pytest.mark.parametrize(
    'unit',
    [
        pytest.param('a={', id='unclosed brace'),
        pytest.param('k={}}', id='doubled closers only'),
        pytest.param('k={a;b=c};', id='closed value'),
        pytest.param('k={a;b=c}x', id='closer before another character'),
        pytest.param('k={a={b;', id='brace inside an unclosed value'),
    ],
)
def test_the_closing_brace_search_reads_each_character_at_most_twice(unit: str) -> None:
    text = CountedText(unit * (20_000 // len(unit)))

    braced_values(text)

    assert 0 < text.read <= 2 * len(text)


@pytest.mark.parametrize(
    'after',
    [
        pytest.param(';', id='semicolon'),
        pytest.param('&', id='ampersand'),
        pytest.param(' ', id='blank'),
        pytest.param('\t', id='tab'),
        pytest.param('\n', id='newline'),
        pytest.param('\r', id='carriage return'),
        pytest.param('\f', id='form feed'),
        pytest.param('\v', id='vertical tab'),
        pytest.param('"', id='double quote'),
        pytest.param("'", id='single quote'),
        pytest.param('`', id='backtick'),
        pytest.param('', id='end of text'),
    ],
)
def test_a_closing_brace_before_a_parameter_end_closes_a_braced_value(after: str) -> None:
    assert braced_values('Pwd={ab;x=y}' + after) == {4: 12}


@pytest.mark.parametrize(
    'text',
    [
        pytest.param('Pwd={ab;x=y}.', id='full stop after the closer'),
        pytest.param('Pwd={ab;x=y},', id='comma after the closer'),
        pytest.param('Pwd={ab;x=y})', id='parenthesis after the closer'),
        pytest.param('Pwd={ab;x=y}]', id='bracket after the closer'),
        pytest.param('Pwd={ab;x=y}}', id='brace after the closer'),
        pytest.param('Pwd={ab;x=y}z', id='letter after the closer'),
        pytest.param('Pwd={ab;x=y}\u00a0', id='no-break space after the closer'),
        pytest.param('Pwd={ab;x=y', id='no closer'),
        pytest.param('Pwd={ab;x=y\n};', id='closer on the next line'),
        pytest.param('Pwd={ab\r\n', id='line end without a closer'),
    ],
)
def test_a_brace_without_a_closer_that_ends_a_parameter_opens_no_braced_value(text: str) -> None:
    assert braced_values(text) == {}


@pytest.mark.parametrize('name', ['my-key', 'a.b', '_x', '--password'])
def test_a_braced_value_opens_after_any_name_of_ascii_name_characters(name: str) -> None:
    text = name + '={ab;x=y}'

    assert braced_values(text) == {len(name) + 1: len(text)}


@pytest.mark.parametrize(
    'text',
    [
        pytest.param('Pwd={{ab;x=y}', id='double brace'),
        pytest.param('password: {ab;x=y}', id='colon'),
        pytest.param('Pwd = {ab;x=y}', id='blanks around the equals sign'),
        pytest.param('Pwd ={ab;x=y}', id='blank before the equals sign'),
        pytest.param('Pwd= {ab;x=y}', id='blank after the equals sign'),
        pytest.param('Pwd=a{ab;x=y}', id='character before the brace'),
        pytest.param('é={ab;x=y}', id='name character outside ascii'),
    ],
)
def test_a_brace_not_right_after_a_name_and_its_equals_sign_opens_no_braced_value(text: str) -> None:
    assert braced_values(text) == {}


def test_a_separator_inside_a_braced_value_starts_no_parameter() -> None:
    text = 'Server=a;Pwd={b;c=d};Database=e'

    assert parameter_boundaries(text) == [text.index(';Pwd'), text.index(';Database')]


def test_an_ampersand_after_a_braced_value_is_the_only_boundary() -> None:
    assert parameter_boundaries('Pwd={ab;x=y}&n=1') == [12]


@pytest.mark.parametrize(
    'text', ['Server=a;Pwd={b;c=d};Database=e', 'Pwd={ab;x=y}&n=1', 'x?password={ab;x=y}&ssl=1', 'Pwd={a;b=c};Key={d;e=f};']
)
def test_the_boundaries_are_the_same_with_the_braced_values_handed_in(text: str) -> None:
    assert parameter_boundaries(text, braced_values(text)) == parameter_boundaries(text)


def test_a_brace_without_a_closer_keeps_the_boundaries_inside_it() -> None:
    text = 'Server=a;Pwd={b;c=d;Database=e'

    assert parameter_boundaries(text) == [8, 15, 19]


def test_a_braced_value_in_a_url_query_hides_its_semicolon_from_the_boundary_list() -> None:
    assert parameter_boundaries('x?password={ab;x=y}&ssl=1') == [19]


def test_a_braced_parameter_value_keeps_its_blanks_and_ends_at_its_brace() -> None:
    text = 'Pwd={ab cd;x=y};'
    view = TextView(text)

    assert text[slice(*view.value_at(4, parameters=True))] == '{ab cd;x=y}'
    assert text[slice(*view.value_at(4))] == '{ab'


def test_a_parameter_value_that_opens_with_a_brace_ends_at_a_placeholder_before_its_closer() -> None:
    text = 'Pwd={ab' + '[redacted password 1]' + 'cd;x=y};'
    view = TextView(text)

    assert text[slice(*view.value_at(4, parameters=True))] == '{ab'
    assert text[slice(*view.value_at(4))] == '{ab'


@pytest.mark.parametrize('separator', [';', '&'])
def test_a_braced_parameter_value_leaves_what_follows_its_brace(separator: str) -> None:
    text = 'Pwd={ab}' + separator + 'cd'
    view = TextView(text)

    assert text[slice(*view.value_at(4, parameters=True))] == '{ab}'
    assert text[slice(*view.value_at(4))] == '{ab}' + separator + 'cd'


def test_a_double_brace_parameter_value_is_read_as_any_other() -> None:
    text = 'Pwd={{ab;x=y}}'

    assert text[slice(*TextView(text).value_at(4, parameters=True))] == '{{ab'


def test_a_braced_value_is_one_token_component() -> None:
    assert components('Server=a;Pwd={b;c=d};Database=e') == ['Server', 'a', 'Pwd', '{b;c=d}', 'Database', 'e']


@pytest.mark.parametrize(
    'stage', [UrlCredentials(), KeyValues(), Keywords()], ids=['url-credentials', 'key-values', 'keywords']
)
def test_each_reading_stage_reports_the_braced_password_whole(stage: UrlCredentials | KeyValues | Keywords) -> None:
    text = 'Server=db.example.com;Pwd=' + VALUE + ';Database=app'

    spans = stage.detect(text)

    assert [(text[span.start : span.end], span.kind) for span in spans] == [(VALUE, Kind.PASSWORD)]


def test_entropy_scores_a_braced_value_as_one_candidate() -> None:
    braced = '{' + RANDOM + ';vYb3=' + 'NcH7jF2' + 'sD9qWe' + '}'
    text = 'Server=db.example.com;Note=' + braced + ';Database=app'

    assert [text[span.start : span.end] for span in Entropy().detect(text)] == [braced]


def test_a_braced_value_in_a_url_query_still_ends_at_its_semicolon() -> None:
    text = 'jdbc:mysql://db.example.com/app?password=' + VALUE + '&ssl=true'

    assert [text[span.start : span.end] for span in UrlCredentials().detect(text)] == ['{' + PART]


def test_the_allowlist_marks_no_semicolon_inside_a_braced_value() -> None:
    text = 'Endpoint={https://example.com/a;b=c};Pwd=' + STORE

    marks = [(text[span.start : span.end], span.kind) for span in Allowlist().detect(text)]

    assert marks == [(';Pwd=', 'url part')]


def braced_of(text: str) -> dict[int, int]:
    return braced_values(text, TextView(text).placeholders)


@pytest.mark.parametrize(
    'text',
    [
        pytest.param('Driver={ODBC 18 ' + PH + ';Server=a;Pwd=b; tags {x}', id='closer of a later brace pair'),
        pytest.param('Pwd={' + PH + '}', id='placeholder alone'),
        pytest.param('Pwd={ab;Name=' + PH + ';cd};', id='placeholder beside other text'),
        pytest.param('Pwd={ab ' + PH + ' cd} {"a": 1}', id='closer of a json object after'),
    ],
)
def test_a_brace_whose_first_closer_stands_behind_a_placeholder_opens_no_braced_value(text: str) -> None:
    assert braced_of(text) == {}


def test_a_brace_after_one_whose_closer_stands_behind_a_placeholder_still_opens_its_value() -> None:
    text = 'Driver={ODBC 18 ' + PH + ';Server=a;Pwd={b;c=d};Database=e'

    assert braced_of(text) == {text.index('{b'): text.index(';Database')}


def test_a_later_braced_value_behind_a_placeholder_is_read_as_on_a_text_without_it() -> None:
    text = 'Driver={ODBC 18 ' + PH + ';Server=a;Pwd=b; Driver={SQL Server}'

    assert braced_of(text) == {text.index('{SQL'): len(text)}


def test_a_placeholder_outside_a_braced_value_leaves_it_whole() -> None:
    text = PH + ' Pwd={b;c=d}; Key={e;f=g} ' + PH

    expected = {text.index('{b'): text.index('; Key'), text.index('{e'): text.rindex(' ' + PH)}

    assert braced_of(text) == braced_values(text) == expected


def test_the_text_behind_a_brace_whose_closer_follows_a_placeholder_starts_its_parameters_as_without_the_brace() -> None:
    text = 'Driver={ODBC 18 ' + PH + '; Data Source=a;Initial Catalog=b;User ID=c;Password=d Driver={SQL Server}'
    without = text.replace('={ODBC', '=(ODBC', 1)

    assert parameter_boundaries(text, braced_of(text)) == parameter_boundaries(without) != []


def test_a_braced_value_without_a_placeholder_reads_the_same_with_the_placeholders_handed_in() -> None:
    text = 'Server=a;Pwd={b;c=d};Database=e;Key={f}'

    assert braced_of(text) == braced_values(text) == {13: 20, 36: 39}


@pytest.mark.parametrize(
    'text',
    [
        pytest.param('Pwd={ab ' + PH + '};Server=a', id='closer right after the placeholder'),
        pytest.param('Pwd={' + PH + ' cd};Server=a', id='placeholder right after the brace'),
        pytest.param('Pwd={ab}}c ' + PH + ' d};Server=a', id='doubled closer before the placeholder'),
        pytest.param('Pwd={ab ' + PH + ' c}}d};Server=a', id='doubled closer behind the placeholder'),
    ],
)
def test_a_brace_whose_closer_stands_at_or_behind_a_placeholder_edge_opens_no_braced_value(text: str) -> None:
    assert braced_of(text) == {}


def test_a_brace_inside_an_earlier_brace_whose_closer_stands_behind_a_placeholder_opens_nothing_either() -> None:
    text = 'Pwd={a;b={c ' + PH + ' };d=e};'

    assert braced_of(text) == {}
    assert parameter_boundaries(text, braced_of(text)) == [text.index(';b'), text.index(';d')]


def test_a_placeholder_that_ends_the_line_leaves_the_next_line_its_own_braced_value() -> None:
    text = 'Pwd={ab ' + PH + '\nServer=a;Key={c};'

    assert braced_of(text) == {text.index('{c'): text.index('{c') + 3}


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        pytest.param('Pwd={a ' + PH + ' b};Key={c;d=e};', {36: 43}, id='placeholder in the first'),
        pytest.param('Pwd={a;b=c};Key={d ' + PH + ' e};', {4: 11}, id='placeholder in the second'),
        pytest.param('Pwd={a;b=c};' + PH + ';Key={d;e=f};', {4: 11, 38: 45}, id='placeholder between them'),
    ],
)
def test_only_the_braced_value_without_a_placeholder_before_its_closer_opens(text: str, expected: dict[int, int]) -> None:
    assert braced_of(text) == expected


def test_a_closer_before_the_first_placeholder_closes_the_braced_value_as_without_placeholders() -> None:
    text = 'Pwd={ab;c=d};' + PH + ' Server=a'

    assert braced_of(text) == braced_values(text) == {4: 12}


def test_the_view_reads_the_boundaries_behind_a_brace_whose_closer_follows_a_placeholder() -> None:
    text = 'Driver={ODBC 18 ' + PH + ';Server=a;Pwd=b; tags {x}'

    assert TextView(text).parameter_boundary(0, len(text)) == text.index(';Server')


def test_the_view_ends_a_parameter_value_after_such_a_brace_at_the_placeholder() -> None:
    text = 'Pwd={ab ' + PH + ' cd};Server=a'

    assert text[slice(*TextView(text).value_at(4, parameters=True))] == '{ab'


@pytest.mark.parametrize(
    ('body', 'opens_behind'),
    [
        pytest.param('k={a;' * 4000 + PH + ' x}', False, id='many braces before one placeholder'),
        pytest.param('k={a={b;' * 2000 + PH + '}', False, id='nested braces before one placeholder'),
        pytest.param('k={a}};' * 4000 + PH + ' x}', False, id='doubled closers before the placeholder'),
        pytest.param('k={a;' * 2000 + PH + ' ' + 'k={a;' * 2000 + ' x}', True, id='braces on both sides of the placeholder'),
    ],
)
def test_the_closing_brace_search_reads_each_character_at_most_twice_with_placeholders(body: str, opens_behind: bool) -> None:
    text = CountedText(body)
    behind = body.index(PH) + len(PH) + 3

    found = braced_values(text, TextView(body).placeholders)

    assert 0 < text.read <= 2 * len(text)
    assert found == ({behind: len(body)} if opens_behind else {})

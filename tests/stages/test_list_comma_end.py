"""Tests of the comma that separates the assignments of a list, as in `login=..., password=..., region=...`.

A value that ends in one `,` before blanks and the next `NAME=` or `NAME :=` ends before that comma, in
every assignment and in the connection-string and option credential positions; the token components
that a widened finding grows to keep it. Every secret-like value is built from parts at run time.
"""

import pytest

from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._assignments import list_comma_end
from secret_redactor.stages._components import token_components
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView
from tests.stages import russian

SECRET = 'Kq7r' + 'T2mVb9xW'
TOKEN = 'Zp4wQ9' + 'xLm2Rt8Vy6'
LIST_LINE = 'login=L2, password=' + SECRET + ', region=eu1'


@pytest.mark.parametrize(
    'tail',
    [
        ' region=eu1',
        '\tregion=eu1',
        ' region := eu1',
        ' region:=eu1',
        '  region =eu1',
        ' region = eu1',
        ' db.host=x',
        ' db-host=x',
        ' _region=x',
        ' region=',
    ],
    ids=[
        'blank',
        'tab',
        'walrus-blanks',
        'walrus-glued',
        'two-blanks-then-blank-equals',
        'blanks-around-equals',
        'dotted-name',
        'hyphenated-name',
        'underscore-name',
        'empty-next-value',
    ],
)
def test_a_final_comma_before_the_next_assignment_ends_the_value(tail: str) -> None:
    value = SECRET + ','
    assert list_comma_end(value + tail, 0, len(value)) == len(value) - 1


@pytest.mark.parametrize(
    'tail',
    [
        ' region: eu1',
        ' "region": eu1',
        '\nregion=eu1',
        '\r\nregion=eu1',
        '\u00a0region=eu1',
        ' region==eu1',
        ' --region=eu1',
        ' -Dregion=eu1',
        ' 9region=eu1',
        ' ' + russian.LOGIN + '=app',
        'region=eu1',
        ' user name=x',
        ' x>=1',
        ' x!=1',
        ' x+=1',
        ' region',
        '',
    ],
    ids=[
        'colon-without-equals',
        'quoted-name-colon',
        'line-break',
        'crlf',
        'no-break-space',
        'double-equals',
        'double-dash-name',
        'single-dash-name',
        'digit-opens-name',
        'name-outside-ascii',
        'glued-to-next-name',
        'name-of-two-words',
        'greater-or-equal',
        'not-equal',
        'plus-equals',
        'name-without-equals',
        'end-of-text',
    ],
)
def test_a_final_comma_before_anything_else_stays_in_the_value(tail: str) -> None:
    value = SECRET + ','
    assert list_comma_end(value + tail, 0, len(value)) == len(value)


def test_a_value_that_is_the_comma_alone_keeps_it() -> None:
    assert list_comma_end(', region=eu1', 0, 1) == 1


def test_only_the_last_of_two_commas_is_cut() -> None:
    end = len(SECRET) + 2
    assert list_comma_end(SECRET + ',, region=eu1', 0, end) == end - 1


def test_a_value_without_a_final_comma_keeps_its_end() -> None:
    end = len(SECRET)
    assert list_comma_end(SECRET + ' region=eu1', 0, end) == end


def test_a_value_that_does_not_start_the_text_is_cut_too() -> None:
    end = len(SECRET) + 3
    assert list_comma_end('a=' + SECRET + ', b=1', 2, end) == end - 1


def assigned(text: str) -> list[tuple[str, str]]:
    return [(text[slice(*item.name)], text[slice(*item.value)]) for item in assignments(TextView(text))]


def positions(text: str) -> list[tuple[str, CredentialSource]]:
    return [(text[position.start : position.end], position.source) for position in credential_positions(TextView(text))]


def test_listed_assignments_and_the_password_position_end_before_the_comma() -> None:
    assert assigned(LIST_LINE) == [('login', 'L2'), ('password', SECRET), ('region', 'eu1')]
    assert positions(LIST_LINE) == [(SECRET, CredentialSource.CONNECTION_STRING)]


def test_an_assignment_in_call_arguments_ends_before_the_comma() -> None:
    text = 'f(token=' + TOKEN + ', retries=3)'
    assert ('token', TOKEN) in assigned(text)


@pytest.mark.parametrize('form', ['api_key: ', '"api_key": ', 'api_key = ', 'api_key := ', 'api_key:='])
def test_every_assignment_form_ends_before_the_comma(form: str) -> None:
    values = [value for _, value in assigned(form + TOKEN + ', region=eu1')]
    assert TOKEN in values


def test_the_option_password_ends_before_the_comma() -> None:
    assert positions('--password=' + SECRET + ', region=eu1') == [(SECRET, CredentialSource.CONNECTION_STRING)]


def test_a_quoted_password_ends_at_its_closing_quote() -> None:
    assert positions('password="' + SECRET + '", region=eu1') == [(SECRET, CredentialSource.CONNECTION_STRING)]


def test_token_components_keep_the_list_comma() -> None:
    """The widening of a model finding grows to token components, which still hold the comma after a listed value."""
    found = [LIST_LINE[start:end] for start, end in token_components(TextView(LIST_LINE))]
    assert 'L2,' in found
    assert SECRET + ',' in found


@pytest.mark.parametrize(
    'stage',
    [UrlCredentials(), KeyValues(), Keywords()],
    ids=['url-credentials', 'key-values', 'keywords'],
)
def test_each_rule_stage_reports_the_listed_password_without_its_comma(
    stage: UrlCredentials | KeyValues | Keywords,
) -> None:
    """Each rule stage that reads a listed `password=` value reports it without the comma that separates it."""
    text = 'login=admin, password=' + SECRET + ', region=eu1'
    assert [text[span.start : span.end] for span in stage.detect(text)] == [SECRET]

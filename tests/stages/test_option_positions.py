"""Tests of the credential position a command-line option named password or pwd gives."""

import pytest

from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Kind
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView
from tests.stages import russian
from tests.stages.position_reading import PLACEHOLDER
from tests.stages.position_reading import found

# Command-line options named password or pwd


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('mysql -u admin --password=root app', 'root'),
        ('tool -password=abc run', 'abc'),
        ('tool --pwd=abc run', 'abc'),
        ('tool -pwd=abc run', 'abc'),
        ('tool --PASSWORD=Root1 run', 'Root1'),
        ('tool --Pwd=x run', 'x'),
        ('mysql --password="a b" app', 'a b'),
        ("mysql --password='a;b' app", 'a;b'),
        ('mysql --password=ab; echo done', 'ab;'),
        ('mysql --password=ab;Name=cd app', 'ab;Name=cd'),
        ('mysql --password=ab;User ID=cd app', 'ab'),
        ('mysql --password=a&name=b app', 'a&name=b'),
        ('mysql --password=a,ssl=b app', 'a,ssl=b'),
        ('run "--password=abc" now', 'abc'),
        ('run `--password=abc` now', 'abc'),
        ('mysql --password=/x1!y2 app', '/x1!y2'),
    ],
)
def test_an_option_named_password_or_pwd_is_a_password_position(text: str, value: str) -> None:
    assert found(text) == [(value, Kind.PASSWORD, CredentialSource.CONNECTION_STRING)]


def test_an_option_password_anchors_at_its_dashes() -> None:
    text = 'mysql --password=root app'
    [position] = credential_positions(TextView(text))

    assert position.anchors == (text.index('--'),)


@pytest.mark.parametrize(
    'text',
    [
        'mysql --password= app',
        'mysql --password=/run/secrets/db app',
        'tool --pwd=/srv/app run',
        'tool --pwd=C:\\srv\\app run',
        f'tool --password=/srv/{russian.DATA}/app run',
        'tool --password-file=key.txt run',
        'tool --pass=root run',
        'tool --passwd=root run',
        'tool --db-password=root run',
        'tool --old_pwd=root run',
        'java -Dpassword=root -jar app.jar',
        'tool ---password=root run',
        'tool (--password=root) run',
        'tool [--password=root] run',
        'tool foo--password=root run',
        'tool a;--password=root run',
        'tool --password: root run',
        'tool --password = root run',
        'tool --password := root run',
        'tool --password root run',
        'tool --pa\u017f\u017fword=root run',
    ],
)
def test_no_other_option_and_no_path_after_an_option_is_a_password_position(text: str) -> None:
    assert found(text) == []


def test_a_password_parameter_after_an_option_name_with_a_space_keeps_the_connection_string_end() -> None:
    assert found('tool --user password=ab; run') == [('ab', Kind.PASSWORD, CredentialSource.CONNECTION_STRING)]


# Options beside a placeholder


@pytest.mark.parametrize('tail', [' --password=', ' -pwd=', ' --pass'])
def test_an_option_whose_dashes_or_name_a_placeholder_holds_is_no_position(tail: str) -> None:
    form = PlaceholderFormat('<<{kind} {n}' + tail)
    text = f'{form.render("token", 1)}word=abc run'

    assert found(text, form) == []


def test_an_option_name_that_runs_into_a_placeholder_is_no_position() -> None:
    form = PlaceholderFormat('word={kind} {n}>>')
    text = f'tool --pass{form.render("token", 1)} run'

    assert found(text, form) == []


def test_an_option_after_a_placeholder_that_ends_in_a_blank_anchors_in_the_token_it_borders() -> None:
    form = PlaceholderFormat('<<{kind} {n} ')
    text = f'{form.render("token", 1)}--password=abc run'
    [position] = credential_positions(TextView(text, form))

    assert text[position.start : position.end] == 'abc'
    assert UrlCredentials(placeholder=form).detect(text) == []


def test_an_option_password_in_a_token_a_placeholder_borders_is_found_but_not_reported() -> None:
    text = f'tool --password=abc{PLACEHOLDER} run'
    [position] = credential_positions(TextView(text))

    assert text[position.start : position.end] == 'abc'
    assert UrlCredentials().detect(text) == []

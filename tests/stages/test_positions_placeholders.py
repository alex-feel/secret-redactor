"""Tests of placeholders as hard delimiters for the credential-position recognizers, the assignments and the widening
components, in the default form and in forms whose literals look like names.
"""

import pytest

from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Kind
from secret_redactor.stages._components import token_components
from secret_redactor.stages._positions import CredentialSource
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView
from tests.stages.position_reading import PLACEHOLDER
from tests.stages.position_reading import assigned
from tests.stages.position_reading import found


@pytest.mark.parametrize(
    'text',
    [
        f'https://bob:{PLACEHOLDER}@example.com/x',
        f'https://example.com/?token={PLACEHOLDER}&a=1',
        f'Server=db;Password={PLACEHOLDER};Database=main',
        f'curl -u bob:{PLACEHOLDER} https://example.com',
        f'Authorization: Bearer {PLACEHOLDER}',
        f'X-Api-Key: {PLACEHOLDER}',
        f'https://example.com/bot{PLACEHOLDER}/getMe',
    ],
)
def test_a_placeholder_where_the_value_was_yields_no_position(text: str) -> None:
    assert found(text) == []


def test_a_connection_password_name_glued_to_a_placeholder_still_gives_its_position() -> None:
    text = f'{PLACEHOLDER}password=Xy7!pw'
    [position] = credential_positions(TextView(text))

    assert text[position.start : position.end] == 'Xy7!pw'
    assert position.anchors == (len(PLACEHOLDER),)
    assert found(f'{PLACEHOLDER} password=Xy7!pw') == [('Xy7!pw', Kind.PASSWORD, CredentialSource.CONNECTION_STRING)]


TRICKY_FORM = PlaceholderFormat('<<"x:// curl -u x:{kind} password={n} Authorization: Bearer y>>')
"""A placeholder form whose literals hold a URL separator, a quote, a curl user flag and header and parameter names."""


def tricky(kind: str, n: int) -> str:
    return TRICKY_FORM.render(kind, n)


def test_nothing_anchors_inside_a_placeholder_of_a_tricky_form() -> None:
    text = f'{tricky("token", 1)} {tricky("api key", 2)}x {tricky("password", 3)}'

    assert found(text, TRICKY_FORM) == []
    assert assigned(text, TRICKY_FORM) == []


def test_components_never_enter_a_placeholder_of_a_tricky_form() -> None:
    text = f'a{tricky("token", 1)}b NAME={tricky("password", 2)};x=1'
    view = TextView(text, TRICKY_FORM)
    inside = {position for start, end in view.placeholders for position in range(start, end)}

    for start, end in token_components(view):
        assert not inside & set(range(start, end))


@pytest.mark.parametrize(
    'tail',
    [
        ' Authorization: Bearer ',
        ' X-Api-Key: ',
        ' ;password=',
        ' --password=',
        ' NAME=',
        ' curl -u ',
        ' curl ',
        ' curl -u bob:',
    ],
)
def test_nothing_anchors_on_a_placeholder_that_ends_like_a_name(tail: str) -> None:
    form = PlaceholderFormat('<<{kind} {n}' + tail)
    text = f'{form.render("token", 1)}-u alice:Xy7!pw'

    assert found(text, form) == []
    assert assigned(text, form) == []

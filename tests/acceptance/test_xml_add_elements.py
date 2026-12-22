"""Acceptance tests of the `key="NAME" value="VALUE"` attribute pair of an XML element, through the public API."""

import random
from collections.abc import Iterable
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

NAME = 'ClearText' + 'Password'
VALUE = synth.random_string(random.Random(20261222), synth.ALNUM, 20)
REPLACED = '[redacted password 1]'
URL = 'https://login.example.com/oauth2/token'
CREDENTIALS_BLOCK = '\n'.join(
    [
        '<packageSourceCredentials>',
        '  <example_feed>',
        '    <add key="Username" value="dev" />',
        f'    <add key="{NAME}" value="{VALUE}" />',
        '  </example_feed>',
        '</packageSourceCredentials>',
    ]
)


def redacted_twice(redactor: Redactor, text: str) -> str:
    """Redact a text, check that a second pass changes nothing, and return the first output.

    Returns:
        The redacted text.
    """
    first = redactor.redact(text)
    assert redactor.redact(first) == first
    return first


def stand_in(*flagged: str) -> Redactor:
    """Return the default rules after a stand-in model that flags each string given, vetoed by the allowlist.

    Returns:
        The redactor.
    """
    model = FakeStage('model', values=dict.fromkeys(flagged, Kind.SECRET))
    return Redactor([veto(widen(model), by=Allowlist()), *default_rules()])


def name_to_value_end(text: str) -> Iterable[Span]:
    """Report the text from the setting name to the end of its value, as a model finding over both.

    Yields:
        The one finding, when the text holds the name and a value after it.
    """
    start = text.find(NAME)
    end = text.find('"', text.find('value="') + len('value="'))
    if start >= 0 and end > start:
        yield Span(start, end, Kind.SECRET)


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (CREDENTIALS_BLOCK, CREDENTIALS_BLOCK.replace(VALUE, REPLACED)),
        (f'<add key="{NAME}" value="{VALUE}" />', f'<add key="{NAME}" value="{REPLACED}" />'),
        (f"<add key='{NAME}' value='{VALUE}' />", f"<add key='{NAME}' value='{REPLACED}' />"),
        (
            f'<appSettings>\n  <add key="{NAME}" value="{VALUE}" />\n</appSettings>',
            f'<appSettings>\n  <add key="{NAME}" value="{REPLACED}" />\n</appSettings>',
        ),
    ],
)
def test_the_rules_replace_the_value_of_a_secret_naming_pair_and_nothing_else(text: str, expected: str) -> None:
    assert redacted_twice(Redactor(default_rules()), text) == expected


@pytest.mark.parametrize(
    'text',
    [
        f'<add key="{NAME}" value="" />',
        f'<add key="{NAME}" value="changeme" />',
        f'<add key="{NAME}" value="{REPLACED}" />',
        f'<add value="{VALUE}" key="{NAME}" />',
    ],
)
def test_the_rules_leave_a_pair_with_no_secret_value_and_the_reversed_order_as_written(text: str) -> None:
    assert redacted_twice(Redactor(default_rules()), text) == text


@pytest.mark.parametrize(
    'text',
    [
        f'<add key="{NAME}" value="" />',
        f'<add key="{NAME}" value="{REPLACED}" />',
        f'<add key="{NAME}" value="feed" />',
    ],
)
def test_a_model_finding_on_the_setting_name_is_cut(text: str) -> None:
    assert redacted_twice(stand_in(NAME), text) == text


def test_a_model_finding_on_the_name_beside_a_random_value_is_cut_and_the_value_replaced() -> None:
    text = f'<add key="{NAME}" value="{VALUE}" />'

    assert redacted_twice(stand_in(NAME), text) == f'<add key="{NAME}" value="{REPLACED}" />'


@pytest.mark.parametrize(
    ('text', 'flagged'),
    [
        ('<add key="Username" value="dev" />', 'Username'),
        (f'<add value="" key="{NAME}" />', NAME),
        (f'<add key="Movies:Service{NAME}" value="" />', f'Movies:Service{NAME}'),
    ],
)
def test_a_model_finding_on_a_name_the_allowlist_leaves_unmarked_stays(text: str, flagged: str) -> None:
    output = redacted_twice(stand_in(flagged), text)

    assert flagged not in output
    assert '[redacted ' in output


def test_a_model_finding_over_the_name_and_the_value_keeps_the_name_and_replaces_the_value() -> None:
    text = f'<add key="{NAME}" value="{VALUE}" />'
    model = FakeStage('model', find=name_to_value_end)
    redactor = Redactor([veto(widen(model), by=Allowlist()), *default_rules()])

    output = redacted_twice(redactor, text)

    assert output.startswith(f'<add key="{NAME}')
    assert VALUE not in output
    assert '[redacted ' in output


def test_a_model_finding_on_a_url_under_a_secret_naming_setting_name_stays() -> None:
    text = f'<add key="TokenEndpoint" value="{URL}" />'

    output = redacted_twice(stand_in(URL), text)

    assert URL not in output
    assert '[redacted ' in output


def test_a_model_finding_on_a_url_under_a_plain_setting_name_is_cut() -> None:
    text = f'<add key="ApplicationUrl" value="{URL}" />'

    assert redacted_twice(stand_in(URL), text) == text


@pytest.mark.model
@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'<add key="{NAME}" value="" />', f'<add key="{NAME}" value="" />'),
        (f'<add key="{NAME}" value="{REPLACED}" />', f'<add key="{NAME}" value="{REPLACED}" />'),
        (f'<add key="{NAME}" value="{VALUE}" />', f'<add key="{NAME}" value="{REPLACED}" />'),
    ],
)
def test_the_default_pipeline_keeps_the_setting_name_and_replaces_only_the_password(
    text: str, expected: str, model_dir: Path
) -> None:
    with Redactor.default(model_dir) as redactor:
        first = redactor.redact(text)
        again = redactor.redact(first)

    assert first == expected
    assert again == expected

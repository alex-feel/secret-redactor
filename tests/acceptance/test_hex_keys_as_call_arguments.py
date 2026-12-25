"""Acceptance tests of a hex key passed as a quoted call argument under a secret name, through the public API."""

import random
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.stages.code_values import UUID

HEX32 = synth.make_hex(random.Random(20261222), 32)
HEX40 = synth.make_hex(random.Random(20261223), 40)
HEX64 = synth.make_hex(random.Random(20261224), 64)
ZEROS = '0' * 32

KEY_LINES = [
    (f'secret = bytes.fromhex("{HEX64}")', HEX64),
    (f'secret = os.environ.get("API_SECRET", "{HEX64}")', HEX64),
    (f'password = encrypt("{HEX32}")', HEX32),
    (f'DB_PASSWORD = f("{HEX32}")', HEX32),
]
KEPT_LINES = [
    (f'commit = fetch("{HEX40}")', HEX40),
    (f'password = encrypt("{ZEROS}")', ZEROS),
    (f'token = fetch(build="{HEX40}")\nhttps://ci.example.com/builds/{HEX40}', HEX40),
]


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


@pytest.mark.parametrize(('text', 'key'), KEY_LINES)
def test_a_model_finding_on_a_hex_key_passed_to_a_call_under_a_secret_name_stands(text: str, key: str) -> None:
    assert key not in redacted_twice(stand_in(key), text)


@pytest.mark.parametrize(('text', 'value'), KEPT_LINES)
def test_a_model_finding_on_a_hex_argument_the_rule_does_not_reach_is_cut(text: str, value: str) -> None:
    output = redacted_twice(stand_in(value), text)

    assert output.count(value) == text.count(value)


def test_a_commit_id_passed_to_a_call_under_a_secret_name_is_replaced_when_the_model_flags_it() -> None:
    assert HEX40 not in redacted_twice(stand_in(HEX40), f'token = repo.commit("{HEX40}")')


def test_every_free_copy_of_a_flagged_argument_is_replaced() -> None:
    text = f'password = encrypt("{HEX32}")\nsee {HEX32}'

    assert HEX32 not in redacted_twice(stand_in(HEX32), text)


@pytest.mark.parametrize(
    ('text', 'value'),
    [*KEY_LINES, (f'token = repo.commit("{HEX40}")', HEX40)],
)
def test_the_rules_alone_replace_the_argument(text: str, value: str) -> None:
    """The last case is the cost: a harmless commit id passed this way under `token =` is replaced too."""
    assert value not in redacted_twice(Redactor(default_rules()), text)


@pytest.mark.parametrize(('text', 'value'), KEPT_LINES)
def test_the_rules_alone_leave_the_argument_as_written(text: str, value: str) -> None:
    output = redacted_twice(Redactor(default_rules()), text)

    assert output.count(value) == text.count(value)


@pytest.mark.parametrize(
    ('text', 'redacted'),
    [
        (f'secret = bytes.fromhex("{HEX64}")', 'secret = bytes.fromhex("[redacted secret 1]")'),
        (f'DB_PASSWORD = f("{HEX32}")', 'DB_PASSWORD = f("[redacted password 1]")'),
    ],
)
def test_the_rules_alone_replace_the_argument_and_keep_the_call(text: str, redacted: str) -> None:
    assert redacted_twice(Redactor(default_rules()), text) == redacted


def test_a_model_finding_on_an_argument_the_rule_reports_stands() -> None:
    text = f'password = encrypt("{HEX32}.'

    assert redacted_twice(stand_in(HEX32), text) == 'password = encrypt("[redacted password 1]'


def test_a_model_finding_over_a_uuid_argument_the_rule_reports_stands_whole_with_its_quotes() -> None:
    text = f'password = encrypt("{UUID}")'

    assert redacted_twice(stand_in(f'"{UUID}"'), text) == 'password = encrypt([redacted password 1])'


@pytest.mark.model
def test_the_default_pipeline_replaces_a_hex_key_passed_to_a_decoder(model_dir: Path) -> None:
    text = f'secret = bytes.fromhex("{HEX64}")'

    with Redactor.default(model_dir) as redactor:
        first = redactor.redact(text)
        again = redactor.redact(first)

    assert HEX64 not in first
    assert again == first

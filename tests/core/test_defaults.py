"""Tests of `default_steps`: the model widened and vetoed by the allowlist, then the built-in rules.

A fake stage stands in for the model, so these tests need no model files.
"""

import random
from collections.abc import Collection
from typing import ClassVar

import pytest

from benchmark import synth
from secret_redactor import DEFAULT_PLACEHOLDER
from secret_redactor import ConfigurationError
from secret_redactor import Kind
from secret_redactor import PlaceholderFormat
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import Stage
from secret_redactor import _defaults
from secret_redactor import default_steps
from secret_redactor.stages import Allowlist
from secret_redactor.stages import NamingWords
from secret_redactor.stages import PasswordShapes
from secret_redactor.stages import default_rules
from secret_redactor.stages._client_ports import DEFAULT_CLIENT_PORTS
from secret_redactor.stages._endpoint_suffixes import DEFAULT_ENDPOINT_SUFFIXES
from secret_redactor.stages._link_phrases import DEFAULT_LINK_PHRASES
from secret_redactor.stages._mark_kind_words import DEFAULT_MARK_KIND_WORDS
from secret_redactor.stages._password_option_clients import DEFAULT_PASSWORD_OPTION_CLIENTS
from secret_redactor.stages._resource_names import DEFAULT_RESOURCE_WORDS
from secret_redactor.stages._url_examples import DEFAULT_URL_EXAMPLE_WORDS
from secret_redactor.stages._url_examples import DEFAULT_URL_TEMPLATE_PASSWORDS
from secret_redactor.stages._url_examples import DEFAULT_URL_TEMPLATE_USERS
from tests.helpers import FakeStage

FORM = PlaceholderFormat('<<{kind}:{n}>>')
GERMAN = NamingWords(kinds={'password': ['kennwort']}, connectors=['lautet'], identifiers={'password': ['kennwort']})
RULE_NAMES = (
    'private-keys',
    'token-shapes',
    'url-credentials',
    'auth-headers',
    'key-values',
    'keywords',
    'entropy',
    'lone-passwords',
)


def model_reporting(*values: str) -> FakeStage:
    return FakeStage('model', values=dict.fromkeys(values, Kind.SECRET))


def test_a_value_only_the_model_reports_is_replaced_as_a_secret() -> None:
    text = 'send x7Kp2qZr to the front desk'
    redactor = Redactor(default_steps(model_reporting('x7Kp2qZr')))

    redaction = redactor.redact_with_findings(text)

    assert redaction.text == 'send [redacted secret 1] to the front desk'
    assert [finding.stages for finding in redaction.findings] == [('model',)]


def test_a_model_finding_on_part_of_a_token_grows_to_the_whole_token() -> None:
    text = 'send x7Kp!q2Zr to the front desk'

    redacted = Redactor(default_steps(model_reporting('7Kp!q2'))).redact(text)

    assert redacted == 'send [redacted secret 1] to the front desk'


@pytest.mark.parametrize(
    'harmless',
    ['123e4567-e89b-12d3-a456-426614174000', '9fceb02d0ae598e95dc970b74767f19372d61af8', 'https://docs.example.com/setup'],
)
def test_the_allowlist_cuts_harmless_shapes_out_of_the_model_findings(harmless: str) -> None:
    text = f'see {harmless} for the details'
    model = model_reporting(harmless)

    assert Redactor([model]).redact(text) != text
    assert Redactor(default_steps(model)).redact(text) == text


def test_the_model_step_comes_first_and_the_rules_follow_in_their_default_order() -> None:
    text = 'export DB_PASSWORD=hunter2hunter2'

    [finding] = Redactor(default_steps(model_reporting('hunter2hunter2'))).find(text)

    assert finding.kind == Kind.PASSWORD
    assert finding.stages == ('model', 'key-values')
    rules = [step for step in default_steps(model_reporting())[1:] if isinstance(step, Stage)]
    assert [stage.name for stage in rules] == list(RULE_NAMES)


def test_a_rule_finding_stands_where_the_model_finds_nothing() -> None:
    redacted = Redactor(default_steps(model_reporting())).redact('export DB_PASSWORD=hunter2hunter2')

    assert redacted == 'export DB_PASSWORD=[redacted password 1]'


def test_each_call_builds_new_rule_and_allowlist_stages_around_the_same_model() -> None:
    model = model_reporting()
    first, second = default_steps(model), default_steps(model)

    assert len(first) == len(second) == 1 + len(RULE_NAMES)
    assert all(a is not b for a, b in zip(first, second, strict=True))


def test_the_steps_close_no_stage() -> None:
    model = model_reporting('x7Kp2qZr')

    with Redactor(default_steps(model)) as redactor:
        redactor.redact('send x7Kp2qZr to the front desk')

    assert model.close_count == 0


def test_the_placeholder_form_reaches_every_stage_the_steps_build() -> None:
    model = model_reporting('x7Kp2qZr')
    text = 'send x7Kp2qZr to <<secret:4>> and DB_PASSWORD=hunter2hunter2'

    redacted = Redactor(default_steps(model, placeholder=FORM), placeholder=FORM).redact(text)

    assert redacted == 'send <<secret:5>> to <<secret:4>> and DB_PASSWORD=<<password:1>>'


def test_steps_built_for_another_placeholder_form_are_refused() -> None:
    with pytest.raises(ConfigurationError, match='placeholder form'):
        Redactor(default_steps(model_reporting(), placeholder=FORM))
    with pytest.raises(ConfigurationError, match='placeholder form'):
        Redactor(default_steps(model_reporting()), placeholder=FORM)


def test_steps_built_for_another_field_name_letter_count_need_the_redactor_set_alike() -> None:
    steps = default_steps(model_reporting(), min_field_name_letters=3)

    Redactor(steps, min_field_name_letters=3)
    with pytest.raises(ConfigurationError, match='another letter count'):
        Redactor(default_steps(model_reporting(), min_field_name_letters=3))


def test_the_model_findings_never_reach_a_placeholder() -> None:
    text = 'a [redacted token 1] b'
    model = FakeStage('model', find=lambda read: [Span(0, len(read), Kind.SECRET)])

    redaction = Redactor(default_steps(model)).redact_with_findings(text)

    assert '[redacted token 1]' in redaction.text
    assert all(finding.end <= 2 or finding.start >= 20 for finding in redaction.findings)


class RecordingAllowlist(Allowlist):
    """An `Allowlist` that records every instance built, so a test can read what the steps gave it."""

    built: ClassVar[list[Allowlist]] = []

    def __init__(
        self,
        *,
        naming_words: NamingWords | None = None,
        client_ports: Collection[str] = DEFAULT_CLIENT_PORTS,
        endpoint_suffixes: Collection[str] = DEFAULT_ENDPOINT_SUFFIXES,
        link_phrases: Collection[str] = DEFAULT_LINK_PHRASES,
        mark_kind_words: Collection[str] = DEFAULT_MARK_KIND_WORDS,
        password_option_clients: Collection[str] = DEFAULT_PASSWORD_OPTION_CLIENTS,
        url_example_words: Collection[str] = DEFAULT_URL_EXAMPLE_WORDS,
        url_template_passwords: Collection[str] = DEFAULT_URL_TEMPLATE_PASSWORDS,
        url_template_users: Collection[str] = DEFAULT_URL_TEMPLATE_USERS,
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
        resource_words: Collection[str] = DEFAULT_RESOURCE_WORDS,
    ) -> None:
        super().__init__(
            naming_words=naming_words,
            client_ports=client_ports,
            endpoint_suffixes=endpoint_suffixes,
            link_phrases=link_phrases,
            mark_kind_words=mark_kind_words,
            password_option_clients=password_option_clients,
            url_example_words=url_example_words,
            url_template_passwords=url_template_passwords,
            url_template_users=url_template_users,
            placeholder=placeholder,
            resource_words=resource_words,
        )
        RecordingAllowlist.built.append(self)


@pytest.fixture
def allowlists(monkeypatch: pytest.MonkeyPatch) -> list[Allowlist]:
    monkeypatch.setattr(RecordingAllowlist, 'built', [])
    monkeypatch.setattr(_defaults, 'Allowlist', RecordingAllowlist)
    return RecordingAllowlist.built


def test_naming_words_given_to_the_steps_reach_the_allowlist_and_every_rule_that_reads_them(
    allowlists: list[Allowlist],
) -> None:
    rng = random.Random(20261210)
    named, harmless = synth.make_hex(rng, 40), synth.make_hex(rng, 40)
    text = f'das neue Kennwort lautet {named} und Commit {harmless}'
    words = NamingWords.builtin().merged(GERMAN)

    steps = default_steps(model_reporting(named, harmless), naming_words=words)
    findings = Redactor(steps).find(text)

    assert [(text[finding.start : finding.end], finding.kind, finding.stages) for finding in findings] == [
        (named, Kind.PASSWORD, ('model', 'keywords')),
    ]
    [allowlist] = allowlists
    assert allowlist.naming_words is words
    rules = [step for step in steps[1:] if isinstance(step, Stage)]
    assert [stage.name for stage in rules] == list(RULE_NAMES)
    assert [stage.name for stage in rules if getattr(stage, 'naming_words', None) is words] == [
        'key-values',
        'keywords',
        'entropy',
        'lone-passwords',
    ]


def test_without_naming_words_the_steps_read_only_the_built_in_words(allowlists: list[Allowlist]) -> None:
    rng = random.Random(20261210)
    named = synth.make_hex(rng, 40)
    text = f'das neue Kennwort lautet {named}'

    assert Redactor(default_steps(model_reporting(named))).redact(text) == text
    [allowlist] = allowlists
    assert allowlist.naming_words == NamingWords.builtin()


def test_password_shapes_is_not_among_the_default_steps() -> None:
    steps = default_steps(model_reporting())

    assert not any(isinstance(step, PasswordShapes) for step in steps)
    assert not any(isinstance(stage, PasswordShapes) for stage in default_rules())

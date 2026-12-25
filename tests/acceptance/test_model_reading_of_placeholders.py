"""A model reads a placeholder already in the text as a stand-in word, outside the placeholder's own token.

The default steps and a pipeline composed by hand with the public `StandIn` wrapper have the model
read a text that holds placeholders as written and with a stand-in word in their place. A fake stage
stands in for the model, so these tests need no model files.
"""

import secret_redactor
from secret_redactor import ConfigurationError
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import StandIn
from secret_redactor import confirm
from secret_redactor import default_steps
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

HOST = 'db1.example.com'


def reporting(value: str, *, when: str) -> FakeStage:
    """Build a fake stage that reports `value` only when the text it reads holds `when`.

    Returns:
        The fake stage, named `model`.
    """

    def find(text: str) -> list[Span]:
        if when not in text or value not in text:
            return []
        start = text.index(value)
        return [Span(start, start + len(value), Kind.SECRET)]

    return FakeStage('model', find=find)


def reporting_unless(value: str, *, absent: str) -> FakeStage:
    """Build a fake stage that reports `value` only when the text it reads does not hold `absent`.

    Returns:
        The fake stage, named `model`.
    """

    def find(text: str) -> list[Span]:
        if absent in text or value not in text:
            return []
        start = text.index(value)
        return [Span(start, start + len(value), Kind.SECRET)]

    return FakeStage('model', find=find)


def test_a_harmless_value_beside_an_arriving_placeholder_survives_the_default_steps() -> None:
    text = f'DB_PASSWORD=[redacted password 1] DB_HOST={HOST}'

    assert Redactor(default_steps(reporting(HOST, when='redacted password'))).redact(text) == text


def test_a_pipeline_composed_by_hand_with_the_wrapper_reads_placeholders_as_the_default_steps_do() -> None:
    text = f'DB_PASSWORD=[redacted password 1] DB_HOST={HOST}'
    model = reporting(HOST, when='redacted password')

    composed = Redactor([veto(widen(StandIn(model)), by=Allowlist()), *default_rules()]).redact(text)

    assert composed == text
    assert composed == Redactor(default_steps(reporting(HOST, when='redacted password'))).redact(text)


def test_a_new_secret_glued_to_an_arriving_placeholder_is_still_replaced() -> None:
    value = 'Zq81' + 'kLmw0'
    text = f'x=[redacted password 1]{value} tail'

    redacted = Redactor(default_steps(reporting_unless(value, absent='REDACTED'))).redact(text)

    assert value not in redacted
    assert redacted.startswith('x=[redacted password 1]')


def test_one_wrapper_serves_a_veto_and_a_confirmation_and_never_stands_beside_its_bare_stage() -> None:
    base, second = FakeStage('model'), FakeStage('second')
    model = StandIn(base)

    Redactor([veto(widen(model), by=Allowlist()), confirm(second, by=model), *default_rules()])
    try:
        Redactor([veto(widen(StandIn(base)), by=Allowlist()), confirm(second, by=base)])
    except ConfigurationError as error:
        assert 'share the name' in str(error)
    else:
        raise AssertionError('a wrapper beside its bare stage was accepted')


def test_the_confirmation_reads_the_wrapper_outside_the_tokens_a_placeholder_borders() -> None:
    value = 'ab12' + 'cd34ef'
    text = f'note [redacted password 1] here {value} then'

    def findings(base: FakeStage) -> list[tuple[str, ...]]:
        second = FakeStage('second', values={value: Kind.SECRET})
        model = StandIn(base)
        redactor = Redactor([veto(widen(model), by=Allowlist()), confirm(second, by=model)])
        return [finding.stages for finding in redactor.find(text)]

    assert findings(reporting(value, when='REDACTED')) == [('model', 'second')]
    assert findings(reporting_unless(value, absent='REDACTED')) == []


def test_the_wrapper_is_public() -> None:
    assert 'StandIn' in secret_redactor.__all__

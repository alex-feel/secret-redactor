"""Tests of the redactor: numbering, input checks, async twins and the lifetime of owned stages."""

from typing import Any
from typing import cast

import pytest

from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._redactor import Redactor
from secret_redactor._types import Finding
from secret_redactor._types import Kind
from secret_redactor._types import Redaction
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.errors import RedactorClosedError
from tests.helpers import FakeStage
from tests.helpers import FormattedFakeStage

PASSWORD = 'hunter-two-9x'


def test_numbers_count_per_kind_in_order_of_first_occurrence() -> None:
    stage = FakeStage('s', values={'pw-one-1': Kind.PASSWORD, 'tk-one-1': Kind.TOKEN, 'pw-two-2': Kind.PASSWORD})
    text = 'pw-two-2 tk-one-1 pw-one-1 pw-two-2'

    assert Redactor([stage]).redact(text) == (
        '[redacted password 1] [redacted token 1] [redacted password 2] [redacted password 1]'
    )


def test_a_copy_before_the_found_occurrence_numbers_the_value_from_its_first_occurrence() -> None:
    text = f'earlier {PASSWORD}, then tk-one-1, then password: {PASSWORD}'
    stage = FakeStage('s', spans=[Span(text.rindex(PASSWORD), len(text), Kind.PASSWORD)], values={'tk-one-1': Kind.TOKEN})

    redaction = Redactor([stage]).redact_with_findings(text)

    assert redaction.text == 'earlier [redacted password 1], then [redacted token 1], then password: [redacted password 1]'
    assert [f.stages for f in redaction.findings] == [(), ('s',), ('s',)]


def test_numbering_continues_per_kind_after_the_highest_existing_number() -> None:
    stage = FakeStage('s', values={PASSWORD: Kind.PASSWORD, 'acme-1-zz': 'acme key'})
    text = f'[redacted password 7] [redacted password 3] [redacted acme key 2] {PASSWORD} acme-1-zz'

    assert Redactor([stage]).redact(text).endswith('[redacted password 8] [redacted acme key 3]')


def test_a_finding_on_part_of_a_value_found_whole_elsewhere_gets_its_own_number() -> None:
    text = 'full hunter-two-9x and part hunter-two'
    stage = FakeStage('s', spans=[Span(5, 18, Kind.PASSWORD), Span(28, 38, Kind.PASSWORD)])

    assert Redactor([stage]).redact(text) == 'full [redacted password 1] and part [redacted password 2]'


def test_a_custom_placeholder_form_is_written_and_protected() -> None:
    form = PlaceholderFormat('<<{kind} #{n}>>')
    stage = FormattedFakeStage('s', form, values={PASSWORD: Kind.PASSWORD})

    assert Redactor([stage], placeholder=form).redact(f'<<password #4>> {PASSWORD}') == '<<password #4>> <<password #5>>'


def test_building_from_an_empty_generator_of_steps_is_refused() -> None:
    stage = FakeStage('s', values={PASSWORD: Kind.PASSWORD})

    with pytest.raises(ConfigurationError, match='at least one step'):
        Redactor(cast(Any, (step for step in [stage] if False)))


def test_a_redactor_built_from_a_generator_of_steps_redacts() -> None:
    stage = FakeStage('s', values={PASSWORD: Kind.PASSWORD})

    assert Redactor(cast(Any, (step for step in [stage]))).redact(f'password is {PASSWORD}') == (
        'password is [redacted password 1]'
    )


def test_the_empty_text_returns_at_once_without_running_a_stage() -> None:
    stage = FakeStage('s', values={'x': Kind.PASSWORD})

    assert Redactor([stage]).redact_with_findings('') == Redaction('', ())
    assert stage.calls == []


@pytest.mark.parametrize('value', [b'bytes', None, 42, ['text']])
def test_a_value_that_is_not_a_str_is_rejected(value: object) -> None:
    stage = FakeStage('s')

    with pytest.raises(TypeError, match='must be a str'):
        Redactor([stage]).redact(cast(Any, value))
    assert stage.calls == []


async def test_async_twins_return_what_the_sync_methods_return() -> None:
    redactor = Redactor([FakeStage('s', values={PASSWORD: Kind.PASSWORD})])
    text = f'pw {PASSWORD}'

    assert await redactor.aredact(text) == redactor.redact(text)
    assert await redactor.afind(text) == redactor.find(text)
    assert await redactor.aredact_with_findings(text) == redactor.redact_with_findings(text)


def test_find_reports_offsets_kinds_stages_and_placeholders() -> None:
    redactor = Redactor([FakeStage('s', values={PASSWORD: Kind.PASSWORD})])

    assert redactor.find(f'pw {PASSWORD}') == (Finding(3, 3 + len(PASSWORD), 'password', ('s',), '[redacted password 1]'),)
    assert type(redactor.find(f'pw {PASSWORD}')[0].kind) is str


def test_close_closes_owned_stages_once_and_leaves_the_callers_stages_open() -> None:
    owned = FakeStage('owned')
    callers = FakeStage('callers')
    redactor = Redactor([owned, callers])
    redactor._take_ownership(owned)

    redactor.close()
    redactor.close()

    assert owned.close_count == 1
    assert callers.close_count == 0


def test_a_with_block_closes_the_redactor() -> None:
    owned = FakeStage('owned')
    with Redactor([owned]) as redactor:
        redactor._take_ownership(owned)
        assert redactor.redact('text') == 'text'

    assert owned.close_count == 1
    with pytest.raises(RedactorClosedError):
        redactor.redact('text')


async def test_every_call_after_close_raises() -> None:
    redactor = Redactor([FakeStage('s')])
    redactor.close()

    for text in ('', 'text'):
        for call in (redactor.redact, redactor.find, redactor.redact_with_findings):
            with pytest.raises(RedactorClosedError):
                call(text)
        for acall in (redactor.aredact, redactor.afind, redactor.aredact_with_findings):
            with pytest.raises(RedactorClosedError):
                await acall(text)

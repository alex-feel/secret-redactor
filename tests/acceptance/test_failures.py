"""Acceptance test that a failing stage fails the whole call and returns nothing."""

import asyncio
import threading
from collections.abc import Callable
from collections.abc import Coroutine
from typing import Any

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import StageError
from tests.helpers import FakeStage

TEXT = 'the password is hunter-two-9x'


def failing_stages() -> list[FakeStage]:
    return [
        FakeStage('raising', error=RuntimeError('model crashed')),
        FakeStage('out-of-range', spans=[Span(5, 500, Kind.PASSWORD)]),
        FakeStage('empty-span', spans=[Span(4, 4, Kind.PASSWORD)]),
    ]


def sync_calls(redactor: Redactor) -> list[Callable[[str], object]]:
    return [redactor.redact, redactor.find, redactor.redact_with_findings]


def async_calls(redactor: Redactor) -> list[Callable[[str], Coroutine[Any, Any, object]]]:
    return [redactor.aredact, redactor.afind, redactor.aredact_with_findings]


async def test_failed_stage_fails_the_call() -> None:
    for broken in failing_stages():
        healthy = FakeStage('healthy', values={'hunter-two-9x': Kind.PASSWORD})
        redactor = Redactor([healthy, broken])
        for call in sync_calls(redactor):
            with pytest.raises(StageError) as raised:
                call(TEXT)
            assert raised.value.stage == broken.name
            assert 'hunter' not in str(raised.value)
        for acall in async_calls(redactor):
            with pytest.raises(StageError) as araised:
                await acall(TEXT)
            assert araised.value.stage == broken.name


def test_raising_stage_error_names_the_original_as_its_cause() -> None:
    original = RuntimeError('model crashed on hunter-two-9x')
    redactor = Redactor([FakeStage('raising', error=original)])

    with pytest.raises(StageError) as raised:
        redactor.redact(TEXT)

    assert raised.value.__cause__ is original
    assert 'RuntimeError' in str(raised.value)
    assert 'hunter' not in str(raised.value)


def test_interrupts_pass_through_untouched() -> None:
    redactor = Redactor([FakeStage('interrupted', error=KeyboardInterrupt())])

    with pytest.raises(KeyboardInterrupt):
        redactor.redact(TEXT)


async def test_cancelled_call_returns_nothing() -> None:
    for position in range(len(async_calls(Redactor([FakeStage('probe')])))):
        started = threading.Event()
        release = threading.Event()

        def blocking(_text: str, started: threading.Event = started, release: threading.Event = release) -> list[Span]:
            started.set()
            release.wait()
            return []

        stage = FakeStage('slow', values={'hunter-two-9x': Kind.PASSWORD}, find=blocking)
        acall = async_calls(Redactor([stage]))[position]
        task = asyncio.create_task(acall(TEXT))
        try:
            assert await asyncio.to_thread(started.wait, 10)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert task.cancelled()
        finally:
            release.set()
        assert stage.calls == [TEXT]

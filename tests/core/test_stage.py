"""Tests of the stage protocol that third-party stages implement without a base class."""

import re
from collections.abc import Iterator

from secret_redactor._stage import Stage
from secret_redactor._stage import SupportsClose
from secret_redactor._types import Kind
from secret_redactor._types import Span


class LetterRuns:
    """A stage written the way a third party writes one: a name and a detect method, nothing inherited."""

    name = 'letter-runs'
    _pattern = re.compile(r'[a-z]{4,}')

    def detect(self, text: str) -> list[Span]:
        return [Span(m.start(), m.end(), Kind.SECRET) for m in self._pattern.finditer(text)]


class GeneratorStage:
    """A stage that yields its spans lazily and holds a resource it releases on close."""

    def __init__(self) -> None:
        self.name = 'generator'
        self.closed = False

    def detect(self, text: str, /) -> Iterator[Span]:
        if text:
            yield Span(0, 1, 'custom kind')

    def close(self) -> None:
        self.closed = True


class NamelessDetector:
    def detect(self, text: str) -> list[Span]:
        return [Span(0, len(text), Kind.TOKEN)]


class NamedWithoutDetect:
    name = 'no-detect'


def run_stage(stage: Stage, text: str) -> list[Span]:
    return list(stage.detect(text))


def close_resource(resource: SupportsClose) -> None:
    resource.close()


def test_a_class_with_a_name_and_detect_is_a_stage() -> None:
    assert isinstance(LetterRuns(), Stage)
    assert isinstance(GeneratorStage(), Stage)


def test_a_stage_needs_both_a_name_and_detect() -> None:
    assert not isinstance(NamelessDetector(), Stage)
    assert not isinstance(NamedWithoutDetect(), Stage)


def test_a_stage_is_used_through_the_protocol() -> None:
    assert run_stage(LetterRuns(), 'ab cdef') == [Span(3, 7, Kind.SECRET)]
    assert run_stage(GeneratorStage(), 'x') == [Span(0, 1, 'custom kind')]


def test_a_stage_holding_resources_supports_close() -> None:
    stage = GeneratorStage()

    assert isinstance(stage, SupportsClose)
    close_resource(stage)
    assert stage.closed


def test_a_stage_without_close_does_not_support_close() -> None:
    assert not isinstance(LetterRuns(), SupportsClose)

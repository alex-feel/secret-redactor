"""The redactor: the entry object that runs a pipeline of steps and replaces what it finds.

Build a redactor once and call it many times. It is immutable after construction and keeps the state
of each call local, so one redactor may serve any number of threads and tasks whenever its stages may.
"""

import asyncio
import os
from collections.abc import Sequence
from typing import Self

from secret_redactor._combine import Combination
from secret_redactor._combine import Pipeline
from secret_redactor._combine import Step
from secret_redactor._defaults import default_steps
from secret_redactor._occurrences import DEFAULT_MIN_REPEAT_LENGTH
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._stage import SupportsClose
from secret_redactor._types import Finding
from secret_redactor._types import Redaction
from secret_redactor.errors import RedactorClosedError
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages.newmean import NewmeanStage


def _replace(text: str, combination: Combination, placeholder: PlaceholderFormat) -> Redaction:
    """Number the regions of one call and write their placeholders into the text.

    A value is the exact text of a region. Each value gets one number per kind, in order of its first
    occurrence, continuing after the highest number of that kind already in the text.

    Returns:
        The redacted text and its findings.
    """
    numbers = dict(combination.numbers)
    placeholders: dict[str, str] = {}
    findings: list[Finding] = []
    parts: list[str] = []
    position = 0
    for region in combination.regions:
        value = text[region.start : region.end]
        rendered = placeholders.get(value)
        if rendered is None:
            numbers[region.kind] = numbers.get(region.kind, 0) + 1
            rendered = placeholders[value] = placeholder.render(region.kind, numbers[region.kind])
        findings.append(Finding(region.start, region.end, region.kind, region.stages, rendered))
        parts.extend((text[position : region.start], rendered))
        position = region.end
    parts.append(text[position:])
    return Redaction(''.join(parts), tuple(findings))


class Redactor:
    """Finds secrets in text through a pipeline of steps and replaces each with a numbered placeholder.

    Every stage sees the original text. A failing stage fails the whole call with `StageError`, and no
    call returns anything before every stage returned and every span was checked.
    """

    __slots__ = ('_closed', '_owned', '_pipeline', '_placeholder')

    def __init__(
        self,
        steps: Sequence[Step],
        *,
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
        min_repeat_length: int = DEFAULT_MIN_REPEAT_LENGTH,
    ) -> None:
        """Build a redactor.

        Building raises `ConfigurationError` when the steps are empty or malformed, two different
        stages share a name, one stage both finds and vetoes, a veto-only stage finds, a stage
        recognizes another placeholder form, a stage's `min_repeat_length` attribute is lower than
        the redactor's, or `min_repeat_length` is below 1.

        Args:
            steps: The pipeline: stages, and steps built with `veto`, `confirm` and `widen`, whose
                findings are united.
            placeholder: The form of the placeholders the redactor writes and protects.
            min_repeat_length: The shortest found value whose other free occurrences are replaced too.
                A `Keywords` stage among the steps takes the same value, as
                `default_rules(min_repeat_length=...)` gives it.
        """
        self._pipeline = Pipeline(steps, placeholder=placeholder, min_repeat_length=min_repeat_length)
        self._placeholder = placeholder
        self._owned: list[SupportsClose] = []
        self._closed = False

    @classmethod
    def default(
        cls,
        model_dir: str | os.PathLike[str],
        *,
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
        sensitivity: float = 0.0,
        naming_words: NamingWords | None = None,
    ) -> Self:
        """Build the default redactor: the default model stage followed by the built-in rule stages.

        The redactor runs `default_steps` around a `NewmeanStage` that it builds from the files in
        `model_dir`, and it closes that stage when it closes. Nothing is downloaded: fetch the files
        once with `fetch_model` or `python -m secret_redactor fetch-model DIR`.

        Args:
            model_dir: A directory holding the pinned model files, as `fetch_model` writes them.
            placeholder: The form of the placeholders the redactor writes and protects.
            sensitivity: The model's threshold setting, passed to `NewmeanStage` unchanged.
            naming_words: The naming words, passed to `default_steps` unchanged; the built-in English
                and Russian words when omitted.

        Returns:
            A redactor that owns its model stage.
        """
        model = NewmeanStage(model_dir, sensitivity=sensitivity)
        steps = default_steps(model, placeholder=placeholder, naming_words=naming_words)
        redactor = cls(steps, placeholder=placeholder)
        redactor._take_ownership(model)
        return redactor

    def _take_ownership(self, stage: SupportsClose) -> None:
        """Make the redactor close a stage it was built with when the redactor closes."""
        self._owned.append(stage)

    def redact_with_findings(self, text: str) -> Redaction:
        """Replace the secrets in a text and report what was replaced.

        Args:
            text: The text to redact.

        Returns:
            The redacted text and the findings, sorted by start, with offsets into `text`.

        Raises:
            RedactorClosedError: When the redactor is closed.
            TypeError: When `text` is not a `str`.
        """
        if self._closed:
            raise RedactorClosedError('the redactor is closed')
        if not isinstance(text, str):
            raise TypeError(f'the text to redact must be a str, not {type(text).__name__}')
        if not text:
            return Redaction('', ())
        return _replace(text, self._pipeline.combine(text), self._placeholder)

    def redact(self, text: str) -> str:
        """Replace the secrets in a text.

        Args:
            text: The text to redact.

        Returns:
            The redacted text.
        """
        return self.redact_with_findings(text).text

    def find(self, text: str) -> tuple[Finding, ...]:
        """Report the secrets in a text without changing it.

        Args:
            text: The text to search.

        Returns:
            The findings, sorted by start, each with the placeholder `redact` would write for it.
        """
        return self.redact_with_findings(text).findings

    async def aredact_with_findings(self, text: str) -> Redaction:
        """Run `redact_with_findings` in a worker thread.

        Args:
            text: The text to redact.

        Returns:
            The redacted text and the findings.
        """
        return await asyncio.to_thread(self.redact_with_findings, text)

    async def aredact(self, text: str) -> str:
        """Run `redact` in a worker thread.

        Args:
            text: The text to redact.

        Returns:
            The redacted text.
        """
        return await asyncio.to_thread(self.redact, text)

    async def afind(self, text: str) -> tuple[Finding, ...]:
        """Run `find` in a worker thread.

        Args:
            text: The text to search.

        Returns:
            The findings.
        """
        return await asyncio.to_thread(self.find, text)

    def close(self) -> None:
        """Close the redactor and the stages it owns; calling it again does nothing.

        Stages the caller passed in stay open: they are the caller's to close.
        """
        self._closed = True
        owned, self._owned = self._owned, []
        for stage in owned:
            stage.close()

    def __enter__(self) -> Self:
        """Enter a `with` block.

        Returns:
            The redactor itself.
        """
        return self

    def __exit__(self, *exc: object) -> None:
        """Close the redactor when the `with` block ends."""
        self.close()

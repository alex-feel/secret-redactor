"""Configurable stand-ins for stages, so pipeline tests need no rule or model, and the invariants every redaction keeps."""

import re
import string
import threading
from collections.abc import Callable
from collections.abc import Iterable
from collections.abc import Mapping
from collections.abc import Sequence

from secret_redactor._occurrences import after_option_letter
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Redaction
from secret_redactor._types import Span
from secret_redactor.stages._assignments import removes_next_assignment
from secret_redactor.stages._closed_tokens import skip_semicolons
from secret_redactor.stages._marks import changes_open_brackets
from secret_redactor.stages._own_names import under_own_name

_TOKEN_STOP = re.compile(r'[\s`"\']')
"""A character that ends a token: whitespace, a backtick or a quote."""

_OPTION_OPENERS = '"\'`([{'
"""The characters besides whitespace that may stand right before the `-` of a one-letter option."""


def _leaves_left_side_free(read: str) -> bool:
    """Tell whether a text a run may have read before an occurrence leaves the occurrence's left side free.

    Args:
        read: The text read before the occurrence.

    Returns:
        Whether the text is empty, ends in a character that is no letter or digit, or ends in a `-` and
        one ASCII letter, a one-letter option, whose `-` starts the text or follows whitespace or one
        of the openers.
    """
    if not read or not read[-1].isalnum():
        return True
    if len(read) < 2 or read[-2] != '-' or read[-1] not in string.ascii_letters:
        return False
    return len(read) == 2 or read[-3].isspace() or read[-3] in _OPTION_OPENERS


def check_redaction(
    text: str, redaction: Redaction, *, min_repeat_length: int = 4, placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER
) -> None:
    """Assert the invariants every redaction keeps, whatever its stages returned.

    The findings lie inside the text, are sorted and never overlap, and replacing each one with its
    placeholder gives the redacted text. No finding overlaps a placeholder already in the text. Each
    kind's new numbers run from one past the highest existing number, in order of first occurrence.
    Two findings share a placeholder exactly when they replace the same text. Every occurrence of a
    found value of at least `min_repeat_length` characters that no letter or digit touches, but the
    letter of a one-letter option such as the `-p` of `-pVALUE`, overlaps a finding or an existing
    placeholder, unless some occurrence of the same text that lies inside a finding stands under its
    own name (`under_own_name`), as in `password=password`, and the occurrence does not stand right
    after a one-letter option; and a copy, a finding no stage made, is such an occurrence of a value some stage found,
    either a finding's whole text or a part of it, shorter than it, that starts and ends with a letter
    or digit.

    A copy is judged on the text of the run that made it, and a further run within a call reads the
    redactor's own output. A call made a further run exactly when a finding holds a `;` of the input
    that `skip_semicolons` finds, a finding holds a `(`, `[` or `{` and its closer in unequal numbers
    with an `=` after it on its line (`changes_open_brackets`), or a finding starts inside the next
    assignment a list comma
    was set aside for (`removes_next_assignment`), since its first run then replaced one. The left side of an occurrence
    is judged on each text a run may have read before it: the input before it and, in such a call, for
    each finding that ends at the occurrence's start or one or two characters before it, that finding's
    placeholder followed by the input characters between its end and the occurrence. Such a text leaves
    the left side free when it is empty, ends in a character that is no letter or digit, or ends in a
    one-letter option: a `-` and one ASCII letter, the `-` starting the text or following whitespace,
    a quote, a backtick, `(`, `[` or `{`. The right side is judged on the characters a run may
    have read after the occurrence: the input character there and, in such a call, where another
    finding starts exactly at the occurrence's end, the first character of that finding's placeholder.
    A copy has at least one text that leaves its left side free, and on its right side, where it has
    such a character, at least one that is no letter or digit; an occurrence that no finding and no
    placeholder covers has at least one text that does not leave its left side free, or on its right
    side at least one character that is a letter or digit. In a call of one run, and for an occurrence
    no finding adjoins, both read as the input alone.

    Args:
        text: The input text.
        redaction: What the redactor returned for it.
        min_repeat_length: The redactor's setting.
        placeholder: The redactor's placeholder form.
    """
    findings = redaction.findings
    position = 0
    parts: list[str] = []
    for finding in findings:
        assert position <= finding.start < finding.end <= len(text)
        parts.extend((text[position : finding.start], finding.placeholder))
        position = finding.end
    parts.append(text[position:])
    assert ''.join(parts) == redaction.text
    existing = list(placeholder.finditer(text))
    taken = [(f.start, f.end) for f in findings] + [(start, end) for start, end, _, _ in existing]
    for finding in findings:
        assert all(finding.end <= start or finding.start >= end for start, end, _, _ in existing)
    highest: dict[str, int] = {}
    for _, _, kind, number in existing:
        highest[kind] = max(highest.get(kind, 0), number)
    placeholders: dict[str, str] = {}
    values: dict[str, str] = {}
    for finding in findings:
        value = text[finding.start : finding.end]
        assert placeholders.setdefault(value, finding.placeholder) == finding.placeholder
        assert values.setdefault(finding.placeholder, value) == value
    numbers: dict[str, list[int]] = {}
    for written in placeholders.values():
        [(_, _, kind, number)] = placeholder.finditer(written)
        numbers.setdefault(kind, []).append(number)
    for kind, run in numbers.items():
        first = highest.get(kind, 0) + 1
        assert run == list(range(first, first + len(run)))
    semicolons = skip_semicolons(text, [(start, end) for start, end, _, _ in existing])
    spans = [(f.start, f.end) for f in findings]
    further = (
        any(f.start <= offset < f.end for f in findings for offset in semicolons)
        or changes_open_brackets(text, spans)
        or removes_next_assignment(text, spans)
    )
    ending = {finding.end: finding.placeholder for finding in findings} if further else {}
    starting = {finding.start: finding.placeholder[0] for finding in findings} if further else {}

    def before(at: int) -> list[str]:
        nearby = range(max(at - 2, 0), at + 1)
        return [text[:at], *(ending[end] + text[end:at] for end in nearby if end in ending)]

    def after(end: int) -> list[str]:
        seen = [text[end]] if end < len(text) else []
        return [*seen, starting[end]] if end in starting else seen

    for value in placeholders:
        if len(value) < min_repeat_length:
            continue
        starts: list[int] = []
        at = text.find(value)
        while at >= 0:
            starts.append(at)
            at = text.find(value, at + 1)
        named = any(
            under_own_name(text, at, at + len(value))
            for at in starts
            if any(f.start <= at and at + len(value) <= f.end for f in findings)
        )
        for at in starts:
            end = at + len(value)
            left_glued = not all(_leaves_left_side_free(read) for read in before(at))
            glued = left_glued or any(character.isalnum() for character in after(end))
            free = named and not after_option_letter(text, at)
            assert glued or free or any(start < end and at < stop for start, stop in taken)
    found_values = {text[f.start : f.end] for f in findings if f.stages}
    for copy in (f for f in findings if not f.stages):
        copied = text[copy.start : copy.end]
        assert copied in found_values or (
            copied[0].isalnum()
            and copied[-1].isalnum()
            and any(len(copied) < len(value) and copied in value for value in found_values)
        )
        assert copy.end - copy.start >= min_repeat_length
        assert any(_leaves_left_side_free(read) for read in before(copy.start))
        side = after(copy.end)
        assert not side or not all(character.isalnum() for character in side)


class FakeStage:
    """A stage whose findings the test sets.

    It reports every occurrence of each configured value with the value's kind, every fixed span, and
    whatever the optional function returns, in that order. It records each text it is given and how
    often it was closed.

    Attributes:
        name: The stage name.
        veto_only: Whether the stage may serve only as the `by=` of a veto.
        calls: The texts `detect` was called with, in call order.
        close_count: How many times `close` was called.
    """

    def __init__(
        self,
        name: str,
        *,
        values: Mapping[str, str] | None = None,
        spans: Sequence[Span] = (),
        find: Callable[[str], Iterable[Span]] | None = None,
        error: BaseException | None = None,
        veto_only: bool = False,
    ) -> None:
        """Configure the stage.

        Args:
            name: The stage name.
            values: Exact strings to report wherever they occur, each with its kind.
            spans: Spans to report as given, whatever the text.
            find: A function whose spans are reported too.
            error: An exception `detect` raises instead of returning.
            veto_only: The value of the `veto_only` attribute.
        """
        self.name = name
        self.veto_only = veto_only
        self.calls: list[str] = []
        self.close_count = 0
        self._values = dict(values or {})
        self._spans = tuple(spans)
        self._find = find
        self._error = error
        self._lock = threading.Lock()

    def detect(self, text: str, /) -> list[Span]:
        """Report the configured findings.

        Args:
            text: The text to search.

        Returns:
            The configured spans; the configured error is raised instead when one is set.
        """
        with self._lock:
            self.calls.append(text)
        if self._error is not None:
            raise self._error
        found = [
            Span(match.start(), match.end(), kind)
            for value, kind in self._values.items()
            for match in re.finditer(re.escape(value), text)
        ]
        found.extend(self._spans)
        if self._find is not None:
            found.extend(self._find(text))
        return found

    def close(self) -> None:
        """Count the call."""
        self.close_count += 1


class FormattedFakeStage(FakeStage):
    """A fake stage that declares the placeholder form it recognizes, as the built-in rule stages do.

    Attributes:
        placeholder: The placeholder form the stage recognizes.
    """

    def __init__(self, name: str, placeholder: PlaceholderFormat, *, values: Mapping[str, str] | None = None) -> None:
        """Configure the stage.

        Args:
            name: The stage name.
            placeholder: The placeholder form the stage recognizes.
            values: Exact strings to report wherever they occur, each with its kind.
        """
        super().__init__(name, values=values)
        self.placeholder = placeholder


class CountingFakeStage(FakeStage):
    """A fake stage that declares the shortest copy of a found value it counts, as the built-in `Keywords` does.

    Attributes:
        min_repeat_length: The shortest copy the stage counts.
    """

    def __init__(self, name: str, min_repeat_length: int) -> None:
        """Configure the stage.

        Args:
            name: The stage name.
            min_repeat_length: The shortest copy the stage counts.
        """
        super().__init__(name)
        self.min_repeat_length = min_repeat_length


def tails_behind_placeholders(placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER) -> FakeStage:
    """Make a model stand-in that flags the run of token characters behind every placeholder.

    A model reads context, and after a first pass it may flag what stands glued behind a placeholder,
    as the host and path of a URL whose password was replaced.

    Args:
        placeholder: The placeholder form whose placeholders the stand-in finds.

    Returns:
        A stage named `model` that reports, for each placeholder, the text from its end to the next
        whitespace, backtick, quote or placeholder, when that text is not empty.
    """

    def flag(text: str) -> list[Span]:
        found = list(placeholder.finditer(text))
        starts = [start for start, _, _, _ in found]
        spans: list[Span] = []
        for _, end, _, _ in found:
            stop = _TOKEN_STOP.search(text, end)
            limit = min([len(text) if stop is None else stop.start(), *(start for start in starts if start >= end)])
            if end < limit:
                spans.append(Span(end, limit, 'secret'))
        return spans

    return FakeStage('model', find=flag)

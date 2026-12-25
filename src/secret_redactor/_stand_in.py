"""The wrapper that has a stage read a stand-in word where a placeholder stands in the text."""

from bisect import bisect_right
from collections.abc import Iterable
from collections.abc import Sequence

from secret_redactor._combine import _cut
from secret_redactor._combine import _has_alnum
from secret_redactor._combine import _span_problem
from secret_redactor._intervals import Interval
from secret_redactor._intervals import intersect
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._stage import Stage
from secret_redactor._types import Span
from secret_redactor.errors import StageError

STAND_IN = 'REDACTED'
"""The word a wrapped stage reads in place of each placeholder."""


class _View:
    """The text with every placeholder replaced by a stand-in, and the way back to the text's offsets."""

    __slots__ = ('_segments', '_starts', 'text')

    def __init__(self, text: str, placeholders: Sequence[Interval], stand_in: str) -> None:
        parts: list[str] = []
        segments: list[tuple[int, int, int, int, bool]] = []
        position = 0
        length = 0
        for start, end in placeholders:
            for piece, origin, origin_end, replaced in (
                (text[position:start], position, start, False),
                (stand_in, start, end, True),
            ):
                if piece:
                    segments.append((length, length + len(piece), origin, origin_end, replaced))
                    parts.append(piece)
                    length += len(piece)
            position = end
        if position < len(text):
            segments.append((length, length + len(text) - position, position, len(text), False))
            parts.append(text[position:])
        self.text = ''.join(parts)
        self._segments = segments
        self._starts = [segment[0] for segment in segments]

    def back(self, span: Span) -> Span:
        """Map a valid span on the view back onto the text.

        Returns:
            The span over the same characters of the text; a stand-in it touches maps onto the whole
            placeholder, and a stand-in it only borders is not taken.
        """
        first = self._segments[bisect_right(self._starts, span.start) - 1]
        last = self._segments[bisect_right(self._starts, span.end - 1) - 1]
        start = first[2] if first[4] else first[2] + span.start - first[0]
        end = last[3] if last[4] else last[2] + span.end - last[0]
        return Span(start, end, span.kind)


def _marked(text: str, placeholders: Sequence[Interval]) -> list[Interval]:
    """Return the characters of the tokens a placeholder borders, the placeholders left out.

    A token is a maximal run of characters each of which lies inside a placeholder or is no
    whitespace by `str.isspace`, so a placeholder never ends a token.

    Returns:
        The marked characters as intervals sorted by start that neither overlap nor touch.
    """
    marked: list[Interval] = []
    index = 0
    position = 0
    while position < len(text):
        at_placeholder = index < len(placeholders) and placeholders[index][0] == position
        if not at_placeholder and text[position].isspace():
            position += 1
            continue
        bordered = False
        runs: list[Interval] = []
        run_start = position
        while position < len(text):
            if index < len(placeholders) and placeholders[index][0] == position:
                bordered = True
                if run_start < position:
                    runs.append((run_start, position))
                position = placeholders[index][1]
                index += 1
                run_start = position
            elif text[position].isspace():
                break
            else:
                position += 1
        if run_start < position:
            runs.append((run_start, position))
        if bordered:
            marked.extend(runs)
    return marked


def _clip(text: str, span: Span, marked: Sequence[Interval], *, inside: bool) -> list[Span]:
    """Return the parts of a span inside the marked characters, or outside them.

    A span the clipping does not cut is returned whole; of a cut span only the parts that hold a
    letter or a digit are returned, a placeholder's characters counted.

    Returns:
        The parts, each with the span's kind.
    """
    interval = (span.start, span.end)
    if inside:
        parts = intersect(interval, marked)
        if parts != [interval]:
            parts = [(start, end) for start, end in parts if _has_alnum(text, start, end)]
    else:
        parts = _cut(text, interval, marked)
    return [Span(start, end, span.kind) for start, end in parts]


class StandIn:
    """Wrap a stage so that it reads `STAND_IN` where a placeholder of the given form stands.

    A text without a placeholder of the form goes to the wrapped stage once, as written, and its spans
    come back unchanged. A text with placeholders goes to the wrapped stage twice: as written, and with
    each placeholder replaced by the stand-in word, every other character unchanged and in order.

    A token here is a maximal run of characters each of which lies inside a placeholder or is no
    whitespace, so a placeholder never ends a token. Inside a token that a placeholder borders, the
    spans of the reading as written are kept, clipped to the token's characters outside the
    placeholders; everywhere else the spans of the stand-in reading are kept, each mapped back onto the
    text and clipped to the characters outside those tokens. In the stand-in reading the characters
    around a stand-in keep their offsets, and a span that starts or ends inside a stand-in covers the
    whole placeholder there, which the redactor never reports. Where the clipping cuts a span, a part
    left over that holds no letter and no digit is dropped, as in the redactor's own cut against the
    placeholders. A span that is invalid for the text the wrapped stage read raises `StageError`; an
    exception the wrapped stage raises propagates unchanged.

    The wrapper takes the wrapped stage's name, so a pipeline holds either the wrapper or the bare
    stage, never both. It never closes the wrapped stage, which stays its owner's to close, and keeps no
    state between calls. The stand-in word is read by the wrapped stage alone; it is no inert value of
    the rule stages, whose code and pages use the word stand-in for a value written in place of a
    secret.

    Attributes:
        name: The name of the wrapped stage.
        placeholder: The placeholder form read as the stand-in word.
    """

    __slots__ = ('_stage', 'name', 'placeholder')

    def __init__(self, stage: Stage, *, placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER) -> None:
        """Wrap a stage.

        Args:
            stage: The stage to wrap, such as a model stage.
            placeholder: The placeholder form to read the stand-in word in place of; it must be the
                redactor's. The default form when omitted.
        """
        self._stage = stage
        self.name = stage.name
        self.placeholder = placeholder

    def __repr__(self) -> str:
        return f'StandIn({self._stage!r})'

    def detect(self, text: str, /) -> list[Span]:
        """Find the secrets in a text, reading it as written and with the stand-in where a placeholder stands.

        A span of either reading that is invalid for the text that reading was given raises
        `StageError`.

        Args:
            text: The exact text to search.

        Returns:
            The kept spans, as offsets into `text`.
        """
        placeholders = [(start, end) for start, end, _, _ in self.placeholder.finditer(text)]
        written = self._checked(self._stage.detect(text), len(text))
        if not placeholders:
            return written
        view = _View(text, placeholders, STAND_IN)
        stood = [view.back(span) for span in self._checked(self._stage.detect(view.text), len(view.text))]
        marked = _marked(text, placeholders)
        kept = [part for span in written for part in _clip(text, span, marked, inside=True)]
        kept += [part for span in stood for part in _clip(text, span, marked, inside=False)]
        return kept

    def _checked(self, spans: Iterable[Span], length: int) -> list[Span]:
        """Check the spans the wrapped stage returned for a text of the given length.

        Returns:
            The spans as a list.

        Raises:
            StageError: When a span is invalid for that text.
        """
        checked = list(spans)
        for span in checked:
            problem = _span_problem(span, length)
            if problem is not None:
                raise StageError(self.name, problem)
        return checked

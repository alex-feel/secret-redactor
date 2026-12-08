"""The decoder that turns a token-classification model's output into spans of text.

The model stages built on ONNX Runtime and on transformers share it. It follows the decoding
algorithm of the reference decoder that the publisher of the newmean-ai models ships with them: a
long text is cut into overlapping windows, each token takes the tag the model gives it in the window
where it sits farthest from the window's edge, and the tags are read as BIO spans over the
tokenizer's character offsets. This module depends on numpy only, and the core package never
imports it.
"""

from collections.abc import Callable
from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import dataclass

import numpy as np
import numpy.typing as npt

from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError

type ModelRun = Callable[[npt.NDArray[np.int64], npt.NDArray[np.int64]], npt.NDArray[np.float32]]
"""Runs the model on a batch: `input_ids` and `attention_mask` of shape (windows, tokens) in, logits
of shape (windows, tokens, tags) out."""

_BATCH = 8
"""The number of windows sent to the model in one run; it changes the speed, never the result."""

_OUTSIDE = 'O'


@dataclass(frozen=True, slots=True)
class SpecialIds:
    """The ids of the special tokens that frame and pad each window.

    Attributes:
        bos: The token that opens a window.
        eos: The token that closes a window.
        pad: The token that fills a short window up to the batch's length.
    """

    bos: int
    eos: int
    pad: int


@dataclass(slots=True)
class _Open:
    label: str
    start: int
    end: int


class TokenClassificationDecoder:
    """Decodes a token-classification model's tags into spans of the kinds the labels map to.

    The decoder holds no state between calls, so one decoder may serve any number of threads.
    """

    def __init__(
        self, tags: Sequence[str], labels: Mapping[str, str], *, window: int, stride: int, special: SpecialIds
    ) -> None:
        """Set up the decoder for one model.

        Args:
            tags: The model's tags by output index, such as `O`, `B-SECRET` and `I-SECRET`.
            labels: Maps a model label, the tag without its `B-` or `I-` prefix, to the kind its spans
                get. A label left out is dropped, so the mapping is also the label filter.
            window: The most tokens the model reads at once, the two framing tokens included.
            stride: The number of tokens consecutive windows share.
            special: The ids of the framing and padding tokens.

        Raises:
            ConfigurationError: The stride is negative, or the window is too short to advance past
                the stride and its two framing tokens.
        """
        if stride < 0 or window - 2 - stride < 1:
            raise ConfigurationError(
                f'window must exceed stride + 2 and stride must not be negative; got window {window}, stride {stride}'
            )
        self._tags = tuple(tags)
        self._labels = dict(labels)
        self._window = window
        self._stride = stride
        self._special = special

    def decode(self, text: str, ids: Sequence[int], offsets: Sequence[tuple[int, int]], run: ModelRun) -> list[Span]:
        """Find the spans the model tags in text.

        Args:
            text: The text the tokens come from.
            ids: The token ids of text, encoded without special tokens.
            offsets: The code-point offsets of each token into text.
            run: Runs the model on one batch of windows.

        Returns:
            The spans of mapped labels, in text order, with same-label spans that only whitespace
            separates merged into one.
        """
        if not ids:
            return []
        tags = self._token_tags(ids, run)
        spans = _bio_spans(text, tags, offsets)
        return [Span(span.start, span.end, self._labels[span.label]) for span in spans if span.label in self._labels]

    def _starts(self, count: int) -> list[int]:
        """Return where each window starts; a text that fits in one window gets one window, at 0.

        Returns:
            The token index each window starts at.
        """
        return list(range(0, max(1, count - self._stride), self._window - 2 - self._stride))

    def _token_tags(self, ids: Sequence[int], run: ModelRun) -> list[str]:
        body = self._window - 2
        windows = [list(ids[start : start + body]) for start in self._starts(len(ids))]
        best_distance = [-1] * len(ids)
        best_tag = [0] * len(ids)
        for first in range(0, len(windows), _BATCH):
            batch = windows[first : first + _BATCH]
            predicted = run(*self._batch_arrays(batch)).argmax(axis=-1).tolist()
            for row, chunk in enumerate(batch):
                start = (first + row) * (body - self._stride)
                length = len(chunk) + 2
                for position in range(1, length - 1):
                    distance = min(position, length - 1 - position)
                    token = start + position - 1
                    if distance > best_distance[token]:
                        best_distance[token] = distance
                        best_tag[token] = predicted[row][position]
        return [self._tags[index] for index in best_tag]

    def _batch_arrays(self, batch: list[list[int]]) -> tuple[npt.NDArray[np.int64], npt.NDArray[np.int64]]:
        width = max(len(chunk) for chunk in batch) + 2
        input_ids = np.full((len(batch), width), self._special.pad, dtype=np.int64)
        attention_mask = np.zeros((len(batch), width), dtype=np.int64)
        for row, chunk in enumerate(batch):
            framed = [self._special.bos, *chunk, self._special.eos]
            input_ids[row, : len(framed)] = framed
            attention_mask[row, : len(framed)] = 1
        return input_ids, attention_mask


def _bio_spans(text: str, tags: Sequence[str], offsets: Sequence[tuple[int, int]]) -> list[_Open]:
    spans: list[_Open] = []
    current: _Open | None = None
    for tag, (start, end) in zip(tags, offsets, strict=True):
        if start == end:
            continue
        if tag == _OUTSIDE:
            current = None
            continue
        begins = tag.startswith('B-')
        label = tag[2:] if begins or tag.startswith('I-') else tag
        if current is not None and current.label == label and not begins:
            current.end = end
            continue
        current = _Open(label, start, end)
        previous = spans[-1] if spans else None
        if previous is not None and previous.label == label and not text[previous.end : start].strip():
            previous.end = end
            current = previous
            continue
        spans.append(current)
    return spans

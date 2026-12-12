"""Tests of the shared token-classification decoder, driven by a fake model run.

numpy comes with the extras, so this module imports it, and the decoder that needs it, only inside
its tests; the core test run, which installs no extra, still collects the module and deselects it.
"""

from __future__ import annotations

from collections.abc import Callable
from collections.abc import Sequence
from typing import TYPE_CHECKING

import pytest

from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError

if TYPE_CHECKING:
    import numpy as np
    import numpy.typing as npt

    from secret_redactor.stages._token_classification import TokenClassificationDecoder

pytestmark = pytest.mark.onnx

TAGS = ('O', 'B-SECRET', 'I-SECRET', 'B-PERSON', 'I-PERSON', 'B-OTHER', 'I-OTHER')
LABELS = {'SECRET': Kind.SECRET, 'PERSON': 'person'}
BOS, EOS, PAD = 900, 901, 902

type TagOf = Callable[[int, int], str]
"""Gives the tag the fake model puts on a token: called with the window's start and the token's index."""


class FakeRun:
    """Stands in for one model run: one-hot logits from a tag table, with every batch recorded."""

    def __init__(self, tag_of: TagOf) -> None:
        self.tag_of = tag_of
        self.batches: list[tuple[npt.NDArray[np.int64], npt.NDArray[np.int64]]] = []

    def __call__(self, input_ids: npt.NDArray[np.int64], attention_mask: npt.NDArray[np.int64]) -> npt.NDArray[np.float32]:
        import numpy as np

        self.batches.append((input_ids.copy(), attention_mask.copy()))
        logits = np.zeros((*input_ids.shape, len(TAGS)), dtype=np.float32)
        rows: list[list[int]] = input_ids.tolist()
        for row, ids in enumerate(rows):
            start = ids[1]
            for column, token in enumerate(ids):
                if token < BOS:
                    logits[row, column, TAGS.index(self.tag_of(start, token))] = 1.0
        return logits


def decoder(window: int = 8, stride: int = 2) -> TokenClassificationDecoder:
    from secret_redactor.stages._token_classification import SpecialIds
    from secret_redactor.stages._token_classification import TokenClassificationDecoder

    return TokenClassificationDecoder(TAGS, LABELS, window=window, stride=stride, special=SpecialIds(BOS, EOS, PAD))


def words(text: str) -> tuple[list[int], list[tuple[int, int]]]:
    """Tokenize text into one token per space-separated word; each id is the word's index.

    Returns:
        The token ids and the character offsets of the words.
    """
    offsets: list[tuple[int, int]] = []
    position = 0
    for word in text.split(' '):
        offsets.append((position, position + len(word)))
        position += len(word) + 1
    return list(range(len(offsets))), offsets


def tagged(tags: Sequence[str]) -> TagOf:
    return lambda _start, token: tags[token]


def test_bio_tags_become_spans_of_mapped_kinds() -> None:
    text = 'call Ann Lee with pass abc def now'
    ids, offsets = words(text)
    run = FakeRun(tagged(['O', 'B-PERSON', 'I-PERSON', 'O', 'O', 'B-SECRET', 'I-SECRET', 'O']))

    spans = decoder(window=64, stride=8).decode(text, ids, offsets, run)

    assert spans == [Span(5, 12, 'person'), Span(23, 30, Kind.SECRET)]
    assert [text[span.start : span.end] for span in spans] == ['Ann Lee', 'abc def']


def test_unmapped_labels_are_dropped() -> None:
    text = 'one two three'
    ids, offsets = words(text)
    run = FakeRun(tagged(['B-OTHER', 'O', 'B-SECRET']))

    assert decoder().decode(text, ids, offsets, run) == [Span(8, 13, Kind.SECRET)]


def test_an_orphan_inside_tag_opens_a_span() -> None:
    text = 'aa bb cc'
    ids, offsets = words(text)
    run = FakeRun(tagged(['O', 'I-SECRET', 'O']))

    assert decoder().decode(text, ids, offsets, run) == [Span(3, 5, Kind.SECRET)]


def test_a_different_label_closes_the_span_and_opens_another() -> None:
    text = 'aa,bb'
    ids = [0, 1]
    offsets = [(0, 3), (3, 5)]
    run = FakeRun(tagged(['I-SECRET', 'I-PERSON']))

    assert decoder().decode(text, ids, offsets, run) == [Span(0, 3, Kind.SECRET), Span(3, 5, 'person')]


def test_same_label_spans_separated_only_by_whitespace_merge() -> None:
    text = 'aa bb\t cc, dd'
    ids = [0, 1, 2, 3]
    offsets = [(0, 2), (3, 5), (7, 9), (11, 13)]
    run = FakeRun(tagged(['B-SECRET', 'B-SECRET', 'B-SECRET', 'B-SECRET']))

    assert decoder().decode(text, ids, offsets, run) == [Span(0, 9, Kind.SECRET), Span(11, 13, Kind.SECRET)]


def test_a_begin_tag_right_after_a_span_of_its_label_merges_with_it() -> None:
    text = 'abcd'
    ids = [0, 1]
    offsets = [(0, 2), (2, 4)]
    run = FakeRun(tagged(['B-SECRET', 'B-SECRET']))

    assert decoder().decode(text, ids, offsets, run) == [Span(0, 4, Kind.SECRET)]


def test_an_outside_tag_ends_a_span_before_a_same_label_neighbor_across_text() -> None:
    text = 'aa x bb'
    ids = [0, 1, 2]
    offsets = [(0, 2), (3, 4), (5, 7)]
    run = FakeRun(tagged(['B-SECRET', 'O', 'I-SECRET']))

    assert decoder().decode(text, ids, offsets, run) == [Span(0, 2, Kind.SECRET), Span(5, 7, Kind.SECRET)]


def test_zero_width_tokens_are_skipped() -> None:
    text = 'aa-bb'
    ids = [0, 1, 2]
    offsets = [(0, 2), (2, 2), (3, 5)]
    run = FakeRun(tagged(['B-SECRET', 'O', 'I-SECRET']))

    assert decoder().decode(text, ids, offsets, run) == [Span(0, 5, Kind.SECRET)]


def test_offsets_slice_text_with_cyrillic_and_emoji() -> None:
    text = 'пароль \U0001f44d\U0001f3fd Ab3$xy9 конец'
    ids = [0, 1, 2, 3]
    offsets = [(0, 6), (7, 9), (10, 17), (18, 23)]
    run = FakeRun(tagged(['O', 'O', 'B-SECRET', 'O']))

    (span,) = decoder().decode(text, ids, offsets, run)

    assert text[span.start : span.end] == 'Ab3$xy9'


def test_no_tokens_means_no_run_and_no_spans() -> None:
    run = FakeRun(tagged([]))

    assert decoder().decode('   ', [], [], run) == []
    assert run.batches == []


def test_a_short_text_runs_as_one_window_framed_by_the_special_tokens() -> None:
    text = 'a b c'
    ids, offsets = words(text)
    run = FakeRun(tagged(['O', 'O', 'O']))

    decoder(window=8, stride=2).decode(text, ids, offsets, run)

    ((input_ids, mask),) = run.batches
    assert input_ids.tolist() == [[BOS, 0, 1, 2, EOS]]
    assert mask.tolist() == [[1, 1, 1, 1, 1]]
    assert input_ids.dtype.name == 'int64'
    assert mask.dtype.name == 'int64'


def test_a_text_that_fills_one_window_exactly_runs_once() -> None:
    ids = list(range(6))
    offsets = [(index * 2, index * 2 + 1) for index in range(6)]
    run = FakeRun(lambda _start, _token: 'O')

    decoder(window=8, stride=2).decode('a ' * 6, ids, offsets, run)

    ((input_ids, _),) = run.batches
    assert input_ids.tolist() == [[BOS, 0, 1, 2, 3, 4, 5, EOS]]


def test_long_texts_are_cut_into_overlapping_windows() -> None:
    count = 13
    ids = list(range(count))
    offsets = [(index * 2, index * 2 + 1) for index in range(count)]
    run = FakeRun(lambda _start, _token: 'O')

    decoder(window=8, stride=2).decode('a ' * count, ids, offsets, run)

    ((input_ids, mask),) = run.batches
    pad, bos, eos = PAD, BOS, EOS
    assert input_ids.tolist() == [
        [bos, 0, 1, 2, 3, 4, 5, eos],
        [bos, 4, 5, 6, 7, 8, 9, eos],
        [bos, 8, 9, 10, 11, 12, eos, pad],
    ]
    assert mask.tolist() == [[1] * 8, [1] * 8, [1] * 7 + [0]]


def test_window_starts_stop_once_the_last_stride_is_covered() -> None:
    count = 14
    ids = list(range(count))
    offsets = [(index * 2, index * 2 + 1) for index in range(count)]
    run = FakeRun(lambda _start, _token: 'O')

    decoder(window=8, stride=2).decode('a ' * count, ids, offsets, run)

    ((input_ids, _),) = run.batches
    assert [row[1] for row in input_ids.tolist()] == [0, 4, 8]
    assert input_ids.tolist()[-1][1:-1] == [8, 9, 10, 11, 12, 13]


def test_windows_run_in_batches_of_eight() -> None:
    count = 40
    ids = list(range(count))
    offsets = [(index * 2, index * 2 + 1) for index in range(count)]
    run = FakeRun(lambda _start, _token: 'O')

    decoder(window=6, stride=1).decode('a ' * count, ids, offsets, run)

    assert [len(input_ids) for input_ids, _ in run.batches] == [8, 5]
    starts = [int(row[1]) for input_ids, _ in run.batches for row in input_ids]
    assert starts == list(range(0, 39, 3))


def test_each_token_takes_the_tag_of_the_window_where_it_sits_farthest_from_the_edge() -> None:
    count = 10
    ids = list(range(count))
    offsets = [(index * 2, index * 2 + 1) for index in range(count)]

    def tag_of(start: int, token: int) -> str:
        return 'B-SECRET' if start == 4 and token in {4, 5, 9} else 'O'

    spans = decoder(window=8, stride=2).decode('a ' * count, ids, offsets, FakeRun(tag_of))

    assert spans == [Span(10, 11, Kind.SECRET), Span(18, 19, Kind.SECRET)]


def test_a_tie_in_edge_distance_goes_to_the_first_window() -> None:
    count = 9
    ids = list(range(count))
    offsets = [(index * 2, index * 2 + 1) for index in range(count)]

    def tag_of(start: int, token: int) -> str:
        if token in {4, 5}:
            return 'B-SECRET' if start == 0 else 'B-PERSON'
        return 'O'

    spans = decoder(window=8, stride=3).decode('a ' * count, ids, offsets, FakeRun(tag_of))

    assert spans == [Span(8, 9, Kind.SECRET), Span(10, 11, 'person')]


def test_logits_are_read_by_argmax_without_averaging() -> None:
    count = 10
    ids = list(range(count))
    offsets = [(index * 2, index * 2 + 1) for index in range(count)]
    near_the_edge = [0.1, 0.0, 0.0, 0.9, 0.0, 0.0, 0.0]
    farthest_from_the_edge = [0.4, 0.6, 0.0, 0.0, 0.0, 0.0, 0.0]

    def run(input_ids: npt.NDArray[np.int64], attention_mask: npt.NDArray[np.int64]) -> npt.NDArray[np.float32]:
        import numpy as np

        del attention_mask
        logits = np.zeros((*input_ids.shape, len(TAGS)), dtype=np.float32)
        rows: list[list[int]] = input_ids.tolist()
        for row, window in enumerate(rows):
            column = window.index(5)
            logits[row, column] = near_the_edge if window[1] == 0 else farthest_from_the_edge
        return logits

    spans = decoder(window=8, stride=2).decode('a ' * count, ids, offsets, run)

    assert spans == [Span(10, 11, Kind.SECRET)]


@pytest.mark.parametrize(('window', 'stride'), [(4, 2), (5, 3), (2, 0), (8, -1)])
def test_a_window_that_cannot_advance_is_a_configuration_error(window: int, stride: int) -> None:
    with pytest.raises(ConfigurationError, match='window'):
        decoder(window=window, stride=stride)


def test_the_smallest_window_that_advances_is_accepted() -> None:
    text = 'a b c'
    ids, offsets = words(text)
    run = FakeRun(tagged(['O', 'B-SECRET', 'O']))

    assert decoder(window=3, stride=0).decode(text, ids, offsets, run) == [Span(2, 3, Kind.SECRET)]
    assert [input_ids.tolist() for input_ids, _ in run.batches] == [[[BOS, 0, EOS], [BOS, 1, EOS], [BOS, 2, EOS]]]

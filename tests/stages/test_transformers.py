"""Tests of the transformers token-classification stage, over tiny BERT and RoBERTa models built in tmp_path.

The packages of the `transformers` extra are imported only inside the tests, so the core test run,
which installs no extra, still collects this module and deselects it by its marker.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from collections.abc import Iterator
from dataclasses import dataclass
from dataclasses import field
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from secret_redactor._stage import Stage
from secret_redactor._stage import SupportsClose
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.errors import ModelFilesError
from secret_redactor.errors import RedactorClosedError
from tests.transformers_model import vocabulary
from tests.transformers_model import write_random_model
from tests.transformers_model import write_roberta_model
from tests.transformers_model import write_tagging_model

if TYPE_CHECKING:
    import torch

    from secret_redactor.stages.transformers import TransformersTokenClassifier

pytestmark = pytest.mark.transformers

TAG_BY_WORD = {'Zq7xK2': 'B-SECRET', 'Wv': 'B-SECRET', '##9t': 'I-SECRET', 'Ann': 'B-PERSON', 'Lee': 'I-PERSON'}
WORDS = ('the', 'password', 'is', 'for', 'ok', 'now', 'пароль', '<s>', '</s>')
LABELS = {'SECRET': Kind.SECRET, 'PERSON': 'person'}
TEXT = 'the password is Zq7xK2 for Ann Lee ok'
TEXT_SPANS = [Span(16, 22, Kind.SECRET), Span(27, 34, 'person')]


def classifier() -> type[TransformersTokenClassifier]:
    from secret_redactor.stages.transformers import TransformersTokenClassifier

    return TransformersTokenClassifier


def tagging_model(
    directory: Path, *, positions: int = 64, model_max_length: int | None = None, bfloat16: bool = False
) -> Path:
    return write_tagging_model(
        directory, TAG_BY_WORD, words=WORDS, positions=positions, model_max_length=model_max_length, bfloat16=bfloat16
    )


def ids(*tokens: str) -> list[int]:
    vocab = vocabulary((*WORDS, *TAG_BY_WORD))
    return [vocab[token] for token in tokens]


def edit_json(path: Path, **changes: object) -> None:
    content = json.loads(path.read_text(encoding='utf-8'))
    content.update(changes)
    path.write_text(json.dumps(content), encoding='utf-8')


@dataclass
class Forwards:
    """What the model saw on each forward call, and how the next calls should behave."""

    widths: list[int] = field(default_factory=list)
    rows: list[list[int]] = field(default_factory=list)
    inference_mode: list[bool] = field(default_factory=list)
    training: list[bool] = field(default_factory=list)
    devices: list[tuple[str, str]] = field(default_factory=list)
    dtypes: list[str] = field(default_factory=list)
    most_at_once: int = 0
    running: int = 0
    pause: float = 0.0
    logits: Callable[[torch.Tensor], torch.Tensor] | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)


@dataclass(frozen=True)
class Output:
    """Stands in for the output of a forward call."""

    logits: torch.Tensor


@pytest.fixture
def forwards(monkeypatch: pytest.MonkeyPatch) -> Iterator[Forwards]:
    from transformers import BertForTokenClassification
    from transformers import RobertaForTokenClassification

    seen = Forwards()
    monkeypatch.setattr(BertForTokenClassification, 'forward', _recording(seen, BertForTokenClassification.forward))
    monkeypatch.setattr(RobertaForTokenClassification, 'forward', _recording(seen, RobertaForTokenClassification.forward))
    yield seen


def _recording(seen: Forwards, original: Callable[..., object]) -> Callable[..., object]:
    import torch

    def forward(self: torch.nn.Module, input_ids: torch.Tensor, attention_mask: torch.Tensor) -> object:
        with seen.lock:
            seen.running += 1
            seen.most_at_once = max(seen.most_at_once, seen.running)
            seen.widths.append(input_ids.shape[1])
            if input_ids.device.type != 'meta':
                seen.rows.extend(input_ids.tolist())
            seen.inference_mode.append(torch.is_inference_mode_enabled())
            seen.training.append(self.training)
            seen.devices.append((input_ids.device.type, next(self.parameters()).device.type))
            seen.dtypes.append(f'{input_ids.dtype}/{attention_mask.dtype}')
        time.sleep(seen.pause)
        try:
            if seen.logits is not None:
                return Output(seen.logits(input_ids))
            return original(self, input_ids=input_ids, attention_mask=attention_mask)
        finally:
            with seen.lock:
                seen.running -= 1

    return forward


def test_detect_maps_labels_to_kinds_with_offsets_into_the_text(tmp_path: Path) -> None:
    stage = classifier()(tagging_model(tmp_path), LABELS)

    spans = stage.detect(TEXT)

    assert spans == TEXT_SPANS
    assert [TEXT[span.start : span.end] for span in spans] == ['Zq7xK2', 'Ann Lee']


def test_a_word_split_into_pieces_becomes_one_span(tmp_path: Path) -> None:
    stage = classifier()(tagging_model(tmp_path), LABELS)

    assert stage.detect('the password is Wv9t ok') == [Span(16, 20, Kind.SECRET)]


def test_labels_left_out_of_the_mapping_are_dropped(tmp_path: Path) -> None:
    stage = classifier()(tagging_model(tmp_path), {'SECRET': Kind.PASSWORD})

    assert stage.detect(TEXT) == [Span(16, 22, Kind.PASSWORD)]


def test_offsets_count_code_points_after_cyrillic_and_emoji(tmp_path: Path) -> None:
    stage = classifier()(tagging_model(tmp_path), LABELS)
    text = 'пароль \U0001f44d\U0001f3fd is Zq7xK2'

    (span,) = stage.detect(text)

    assert text[span.start : span.end] == 'Zq7xK2'


def test_an_empty_text_finds_nothing_without_running_the_model(forwards: Forwards, tmp_path: Path) -> None:
    stage = classifier()(tagging_model(tmp_path), LABELS)

    assert stage.detect('') == []
    assert forwards.widths == []


def test_windows_are_framed_with_the_tokenizers_classification_tokens(forwards: Forwards, tmp_path: Path) -> None:
    stage = classifier()(tagging_model(tmp_path), LABELS, window=6, stride=1)

    stage.detect('the password is Zq7xK2 for Ann')

    assert forwards.rows[0] == ids('[CLS]', 'the', 'password', 'is', 'Zq7xK2', '[SEP]')
    assert forwards.rows[-1][-1] == ids('[PAD]')[0]


def test_without_classification_tokens_the_opening_and_closing_tokens_frame_the_windows(
    forwards: Forwards, tmp_path: Path
) -> None:
    directory = tagging_model(tmp_path)
    edit_json(directory / 'tokenizer_config.json', cls_token=None, sep_token=None, bos_token='<s>', eos_token='</s>')

    classifier()(directory, LABELS).detect('the password')

    assert forwards.rows == [ids('<s>', 'the', 'password', '</s>')]


@pytest.mark.parametrize(('missing', 'role'), [('pad_token', 'padding'), ('sep_token', 'closing'), ('cls_token', 'opening')])
def test_a_tokenizer_without_a_framing_or_padding_token_is_a_configuration_error(
    tmp_path: Path, missing: str, role: str
) -> None:
    directory = tagging_model(tmp_path)
    edit_json(directory / 'tokenizer_config.json', **{missing: None})

    with pytest.raises(ConfigurationError, match=f'^the tokenizer names no {role} token$'):
        classifier()(directory, LABELS)


def test_the_window_defaults_to_the_models_position_limit(forwards: Forwards, tmp_path: Path) -> None:
    stage = classifier()(tagging_model(tmp_path, positions=12), LABELS)
    text = ' '.join(['the'] * 40 + ['Zq7xK2'])

    assert stage.detect(text) == [Span(len(text) - 6, len(text), Kind.SECRET)]

    # 41 tokens in windows of 10 that share 12 // 4 = 3 tokens start at 0, 7, 14, 21, 28 and 35.
    assert forwards.widths == [12]
    assert len(forwards.rows) == 6


def test_the_window_defaults_to_the_tokenizers_length_limit_when_it_is_smaller(forwards: Forwards, tmp_path: Path) -> None:
    stage = classifier()(tagging_model(tmp_path, positions=64, model_max_length=10), LABELS)

    stage.detect(' '.join(['the'] * 30))

    # 30 tokens in windows of 8 that share 10 // 4 = 2 tokens start at 0, 6, 12, 18 and 24.
    assert forwards.widths == [10]
    assert len(forwards.rows) == 5


def test_the_window_of_a_model_numbering_positions_after_its_padding_index_defaults_to_the_positions_it_can_address(
    forwards: Forwards, tmp_path: Path
) -> None:
    # The padding id is 1, so positions start at 2 and 20 position embeddings address 18 tokens.
    stage = classifier()(write_roberta_model(tmp_path, ['the'], positions=20), LABELS)

    stage.detect(' '.join(['the'] * 40))

    # 40 tokens in windows of 16 that share 18 // 4 = 4 tokens start at 0, 12 and 24.
    assert forwards.widths == [18]
    assert len(forwards.rows) == 3


def test_a_text_longer_than_one_window_runs_through_a_model_numbering_positions_after_its_padding_index(
    tmp_path: Path,
) -> None:
    stage = classifier()(write_roberta_model(tmp_path, ['the', 'key'], positions=20), LABELS)

    spans = stage.detect(' '.join(['the', 'key'] * 30))

    assert all(isinstance(span, Span) for span in spans)


def test_a_tokenizer_limit_below_the_addressable_positions_sets_the_window(forwards: Forwards, tmp_path: Path) -> None:
    stage = classifier()(write_roberta_model(tmp_path, ['the'], positions=20, model_max_length=12), LABELS)

    stage.detect(' '.join(['the'] * 40))

    assert forwards.widths == [12]


def test_a_directory_without_a_tokenizer_configuration_gets_the_addressable_positions_as_its_window(
    forwards: Forwards, tmp_path: Path
) -> None:
    directory = write_roberta_model(tmp_path, ['the'], positions=20)
    (directory / 'tokenizer_config.json').unlink()

    classifier()(directory, LABELS).detect(' '.join(['the'] * 40))

    assert forwards.widths == [18]


def test_given_window_and_stride_override_the_defaults(forwards: Forwards, tmp_path: Path) -> None:
    stage = classifier()(tagging_model(tmp_path, positions=12), LABELS, window=7, stride=2)
    words = ['the', 'password', 'is', 'for', 'ok', 'now', 'Ann', 'Lee', 'Zq7xK2']

    stage.detect(' '.join(words))

    assert [row[1] for row in forwards.rows] == ids(words[0], words[3], words[6])
    assert forwards.widths[0] == 7


def test_secrets_in_every_window_of_a_long_text_are_found(tmp_path: Path) -> None:
    stage = classifier()(tagging_model(tmp_path, positions=10), LABELS)
    text = ' '.join((['the', 'password', 'is', 'Zq7xK2', 'for', 'Ann', 'Lee', 'ok', 'now'] * 6)[:-1])

    spans = stage.detect(text)

    assert [text[span.start : span.end] for span in spans] == ['Zq7xK2', 'Ann Lee'] * 6
    assert [span.kind for span in spans] == [Kind.SECRET, 'person'] * 6


def test_a_window_that_cannot_advance_is_a_configuration_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match='window'):
        classifier()(tagging_model(tmp_path), LABELS, window=10, stride=8)


def test_truncation_and_padding_set_in_the_tokenizer_file_never_cut_or_pad_the_text(
    forwards: Forwards, tmp_path: Path
) -> None:
    directory = tagging_model(tmp_path)
    edit_json(
        directory / 'tokenizer.json',
        truncation={'direction': 'Right', 'max_length': 3, 'strategy': 'LongestFirst', 'stride': 0},
        padding={
            'strategy': {'Fixed': 20},
            'direction': 'Right',
            'pad_to_multiple_of': None,
            'pad_id': 0,
            'pad_type_id': 0,
            'pad_token': '[PAD]',
        },
    )
    stage = classifier()(directory, LABELS)

    assert stage.detect(TEXT) == TEXT_SPANS
    assert forwards.widths == [len(TEXT.split()) + 2]


def test_weights_saved_in_half_precision_give_the_same_spans(tmp_path: Path) -> None:
    stage = classifier()(tagging_model(tmp_path, bfloat16=True), LABELS)

    assert stage.detect(TEXT) == TEXT_SPANS


def test_the_model_runs_in_inference_mode_and_eval_mode_on_64_bit_ids(forwards: Forwards, tmp_path: Path) -> None:
    stage = classifier()(tagging_model(tmp_path), LABELS)

    stage.detect(TEXT)

    assert forwards.inference_mode == [True]
    assert forwards.training == [False]
    assert forwards.dtypes == ['torch.int64/torch.int64']
    assert forwards.devices == [('cpu', 'cpu')]


def test_the_model_and_its_inputs_go_to_the_given_device(forwards: Forwards, tmp_path: Path) -> None:
    import torch

    forwards.logits = lambda input_ids: torch.zeros((*input_ids.shape, 5), device=input_ids.device)
    stage = classifier()(tagging_model(tmp_path), LABELS, device='meta')

    # A tensor on the meta device holds no data, so copying the scores back to the CPU fails.
    with pytest.raises(NotImplementedError):
        stage.detect(TEXT)
    assert forwards.devices == [('meta', 'meta')]


# `gpu` names no device type, and torch reaches no device 999 of any kind, whether or not the
# installed build supports CUDA.
@pytest.mark.parametrize('device', ['gpu', 'cuda:999'])
def test_a_device_pytorch_cannot_run_on_is_a_configuration_error_with_its_error_as_cause(tmp_path: Path, device: str) -> None:
    with pytest.raises(ConfigurationError, match=f"^PyTorch cannot run the model on the device '{device}': ") as raised:
        classifier()(tagging_model(tmp_path), LABELS, device=device)

    assert raised.value.__cause__ is not None
    assert str(raised.value.__cause__) in str(raised.value)


def test_forward_calls_from_several_threads_run_one_at_a_time(forwards: Forwards, tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    stage = classifier()(tagging_model(tmp_path), LABELS)
    forwards.pause = 0.05

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(stage.detect, [TEXT] * 8))

    assert results == [TEXT_SPANS] * 8
    assert len(forwards.widths) == 8
    assert forwards.most_at_once == 1


def test_two_threads_detecting_at_once_match_sequential_calls(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    words = [*WORDS, *TAG_BY_WORD]
    # With no `O` tag the random model tags every token, so every text yields spans to compare.
    model_dir = write_random_model(tmp_path, words, seed=7, tags=('B-SECRET', 'I-SECRET', 'B-PERSON', 'I-PERSON'))
    stage = classifier()(model_dir, {'SECRET': 'secret', 'PERSON': 'person'})
    texts = [' '.join(words[index:] + words[:index]) for index in range(len(words))]
    sequential = [stage.detect(text) for text in texts]

    with ThreadPoolExecutor(max_workers=2) as pool:
        forward = pool.submit(lambda: [stage.detect(text) for text in texts])
        backward = pool.submit(lambda: [stage.detect(text) for text in reversed(texts)])
        results = [forward.result(), list(reversed(backward.result()))]

    assert results == [sequential, sequential]
    assert all(sequential)


def test_the_stage_loads_and_detects_without_network_access(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import socket

    def refuse(self: socket.socket, address: object) -> None:
        del self, address
        raise AssertionError('the stage opened a network connection')

    monkeypatch.setattr(socket.socket, 'connect', refuse)
    directory = tagging_model(tmp_path)

    with classifier()(directory, LABELS) as stage:
        assert stage.detect(TEXT) == TEXT_SPANS


@pytest.mark.parametrize('model_dir', ['absent', 'bert-base-cased'])
def test_a_path_that_is_no_local_directory_is_a_model_files_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, model_dir: str
) -> None:
    monkeypatch.chdir(tmp_path)

    with pytest.raises(ModelFilesError, match=f'^the model directory {model_dir} does not exist$'):
        classifier()(model_dir, LABELS)


def test_a_directory_without_tokenizer_files_is_a_model_files_error(tmp_path: Path) -> None:
    directory = tagging_model(tmp_path)
    for name in ('tokenizer.json', 'tokenizer_config.json'):
        (directory / name).unlink()

    with pytest.raises(ModelFilesError, match=r'holds no tokenizer files$'):
        classifier()(directory, LABELS)


def write_vocabulary_file(directory: Path) -> None:
    vocab = vocabulary((*WORDS, *TAG_BY_WORD))
    (directory / 'vocab.txt').write_text(''.join(f'{token}\n' for token in vocab), encoding='utf-8')
    (directory / 'tokenizer.json').unlink()


def test_a_vocabulary_file_without_a_tokenizer_json_loads_as_a_fast_tokenizer(tmp_path: Path) -> None:
    directory = tagging_model(tmp_path)
    write_vocabulary_file(directory)

    assert classifier()(directory, LABELS).detect(TEXT) == TEXT_SPANS


def test_a_slow_tokenizer_is_a_configuration_error(tmp_path: Path) -> None:
    directory = tagging_model(tmp_path)
    write_vocabulary_file(directory)
    edit_json(directory / 'tokenizer_config.json', tokenizer_class='BertTokenizerLegacy')

    with pytest.raises(ConfigurationError, match='not a fast tokenizer'):
        classifier()(directory, LABELS)


@pytest.mark.parametrize(
    ('name', 'content', 'message'),
    [
        ('config.json', b'not json', '^transformers cannot load the tokenizer in '),
        ('tokenizer.json', b'{"model": "not a tokenizer"}', '^transformers cannot load the tokenizer in '),
        ('model.safetensors', b'not weights', '^transformers cannot load the model in '),
        ('config.json', b'{"id2label": {"0": "O"}}', '^transformers cannot load the model in '),
    ],
)
def test_files_transformers_cannot_load_are_a_model_files_error_with_its_error_as_cause(
    tmp_path: Path, name: str, content: bytes, message: str
) -> None:
    directory = tagging_model(tmp_path)
    (directory / name).write_bytes(content)

    with pytest.raises(ModelFilesError, match=message) as raised:
        classifier()(directory, LABELS)

    assert raised.value.__cause__ is not None
    assert str(raised.value.__cause__) in str(raised.value)


def test_an_id2label_with_a_gap_in_its_numbering_is_a_model_files_error(tmp_path: Path) -> None:
    directory = tagging_model(tmp_path)
    tags = {'0': 'O', '1': 'B-SECRET', '2': 'I-SECRET', '3': 'B-PERSON', '5': 'I-PERSON'}
    edit_json(directory / 'config.json', id2label=tags, label2id={tag: int(index) for index, tag in tags.items()})

    with pytest.raises(ModelFilesError, match=r'^the id2label of config\.json does not number its tags from 0 without gaps$'):
        classifier()(directory, LABELS)


def test_missing_weights_are_a_model_files_error(tmp_path: Path) -> None:
    directory = tagging_model(tmp_path)
    (directory / 'model.safetensors').unlink()

    with pytest.raises(ModelFilesError, match=r'^transformers cannot load the model in '):
        classifier()(directory, LABELS)


def test_is_a_closable_stage_with_a_name(tmp_path: Path) -> None:
    directory = tagging_model(tmp_path)
    stage = classifier()(directory, LABELS)

    assert stage.name == 'transformers'
    assert classifier()(directory, LABELS, name='second-model').name == 'second-model'
    assert isinstance(stage, Stage)
    assert isinstance(stage, SupportsClose)


def test_close_is_idempotent_and_later_calls_fail(forwards: Forwards, tmp_path: Path) -> None:
    stage = classifier()(tagging_model(tmp_path), LABELS, name='second-model')

    stage.close()
    stage.close()

    with pytest.raises(RedactorClosedError, match='second-model'):
        stage.detect(TEXT)
    with pytest.raises(RedactorClosedError):
        stage.detect('')
    assert forwards.widths == []


def test_context_manager_closes_the_stage(tmp_path: Path) -> None:
    with classifier()(tagging_model(tmp_path), LABELS) as stage:
        assert stage.detect(TEXT)

    with pytest.raises(RedactorClosedError):
        stage.detect(TEXT)

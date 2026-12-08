"""Tests of the ONNX Runtime token-classification stage, over a small tokenizer and a stand-in session.

The packages of the `onnx` extra are imported only inside the tests, so the core test run, which
installs no extra, still collects this module and deselects it by its marker.
"""

from __future__ import annotations

import hashlib
import json
import random
import shutil
import socket
from collections.abc import Iterable
from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING
from typing import ClassVar

import pytest

from benchmark import synth
from secret_redactor._stage import Stage
from secret_redactor._stage import SupportsClose
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.errors import ModelFilesError
from secret_redactor.errors import RedactorClosedError

if TYPE_CHECKING:
    import numpy as np
    import numpy.typing as npt

    from secret_redactor.stages.onnx import OnnxTokenClassifier

pytestmark = pytest.mark.onnx

SPECIALS = ('<s>', '<pad>', '</s>', '<unk>', '<cls>', '<sep>', '<fill>')
WORDS = ('the', 'password', 'is', 'Zq7xK2', 'for', 'Ann', 'Lee', 'ok', 'now')
TAGS = ('O', 'B-SECRET', 'I-SECRET', 'B-PERSON', 'I-PERSON')
TAG_BY_WORD = {'Zq7xK2': 'B-SECRET', 'Ann': 'B-PERSON', 'Lee': 'I-PERSON'}
VOCAB = {token: index for index, token in enumerate((*SPECIALS, *WORDS))}
LABELS = {'SECRET': Kind.SECRET, 'PERSON': 'person'}
TEXT = 'the password is Zq7xK2 for Ann Lee ok'
PADDED_LENGTH = 12
"""The fixed length the test tokenizer's own padding setting asks for, which the stage must ignore."""


@dataclass(frozen=True)
class Node:
    """Stands in for the input and output descriptions an inference session reports."""

    name: str


class FakeSession:
    """Stands in for an `onnxruntime.InferenceSession`: tags each word by a fixed table."""

    inputs: ClassVar[Sequence[str]] = ('input_ids', 'attention_mask')
    built: ClassVar[list[FakeSession]] = []

    def __init__(self, path: str, providers: list[str]) -> None:
        self.path = path
        self.providers = providers
        self.feeds: list[dict[str, npt.NDArray[np.int64]]] = []
        FakeSession.built.append(self)

    def get_inputs(self) -> list[Node]:
        return [Node(name) for name in self.inputs]

    def get_outputs(self) -> list[Node]:
        return [Node('logits')]

    def run(self, output_names: list[str], feed: dict[str, npt.NDArray[np.int64]]) -> list[npt.NDArray[np.float32]]:
        import numpy as np

        assert output_names == ['logits']
        self.feeds.append(feed)
        words = {index: token for token, index in VOCAB.items()}
        ids: list[list[int]] = feed['input_ids'].tolist()
        logits = np.zeros((len(ids), len(ids[0]), len(TAGS)), dtype=np.float32)
        for row, window in enumerate(ids):
            for column, token in enumerate(window):
                logits[row, column, TAGS.index(TAG_BY_WORD.get(words[token], 'O'))] = 1.0
        return [logits]


@pytest.fixture
def fake_session(monkeypatch: pytest.MonkeyPatch) -> type[FakeSession]:
    import onnxruntime

    FakeSession.built = []
    FakeSession.inputs = ('input_ids', 'attention_mask')
    monkeypatch.setattr(onnxruntime, 'InferenceSession', FakeSession)
    return FakeSession


def classifier() -> type[OnnxTokenClassifier]:
    from secret_redactor.stages.onnx import OnnxTokenClassifier

    return OnnxTokenClassifier


def write_tokenizer(path: Path, *, template: bool, padding: bool, truncation: int | None) -> None:
    from tokenizers import Tokenizer
    from tokenizers import models
    from tokenizers import pre_tokenizers
    from tokenizers import processors

    tokenizer = Tokenizer(models.WordLevel(VOCAB, unk_token='<unk>'))
    tokenizer.pre_tokenizer = pre_tokenizers.WhitespaceSplit()
    if template:
        tokenizer.post_processor = processors.TemplateProcessing(
            single='<cls> $A <sep>', special_tokens=[('<cls>', VOCAB['<cls>']), ('<sep>', VOCAB['<sep>'])]
        )
    if padding:
        tokenizer.enable_padding(pad_id=VOCAB['<fill>'], pad_token='<fill>', length=PADDED_LENGTH)
    if truncation is not None:
        tokenizer.enable_truncation(truncation)
    tokenizer.save(str(path))


def write_model_dir(
    directory: Path,
    *,
    config: Mapping[str, object] | None = None,
    model_file: str = 'model.onnx',
    template: bool = True,
    padding: bool = True,
    truncation: int | None = None,
) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    content = {'id2label': {str(index): tag for index, tag in enumerate(TAGS)}} if config is None else config
    (directory / 'config.json').write_text(json.dumps(content), encoding='utf-8')
    write_tokenizer(directory / 'tokenizer.json', template=template, padding=padding, truncation=truncation)
    (directory / model_file).parent.mkdir(parents=True, exist_ok=True)
    (directory / model_file).write_bytes(b'stand-in weights')
    return directory


def pin(directory: Path, name: str) -> tuple[int, str]:
    content = (directory / name).read_bytes()
    return len(content), hashlib.sha256(content).hexdigest()


def window_rows(session: FakeSession) -> list[list[int]]:
    return [row for feed in session.feeds for row in feed['input_ids'].tolist()]


def test_detect_maps_labels_to_kinds_with_offsets_into_the_text(fake_session: type[FakeSession], tmp_path: Path) -> None:
    stage = classifier()(write_model_dir(tmp_path), LABELS)

    spans = stage.detect(TEXT)

    assert spans == [Span(16, 22, Kind.SECRET), Span(27, 34, 'person')]
    assert [TEXT[span.start : span.end] for span in spans] == ['Zq7xK2', 'Ann Lee']
    (feed,) = fake_session.built[0].feeds
    assert sorted(feed) == ['attention_mask', 'input_ids']
    assert feed['input_ids'].dtype.name == 'int64'
    assert feed['attention_mask'].dtype.name == 'int64'


def test_padding_set_in_the_tokenizer_file_adds_no_tokens(fake_session: type[FakeSession], tmp_path: Path) -> None:
    stage = classifier()(write_model_dir(tmp_path), LABELS)

    stage.detect(TEXT)

    words = [VOCAB[word] for word in TEXT.split()]
    assert len(words) < PADDED_LENGTH
    assert window_rows(fake_session.built[0]) == [[VOCAB['<cls>'], *words, VOCAB['<sep>']]]


def test_labels_left_out_of_the_mapping_are_dropped(fake_session: type[FakeSession], tmp_path: Path) -> None:
    del fake_session
    stage = classifier()(write_model_dir(tmp_path), {'SECRET': Kind.PASSWORD})

    assert stage.detect(TEXT) == [Span(16, 22, Kind.PASSWORD)]


def test_offsets_count_code_points_after_cyrillic_and_emoji(fake_session: type[FakeSession], tmp_path: Path) -> None:
    del fake_session
    stage = classifier()(write_model_dir(tmp_path), LABELS)
    text = 'пароль \U0001f44d\U0001f3fd is Zq7xK2'

    (span,) = stage.detect(text)

    assert text[span.start : span.end] == 'Zq7xK2'


def test_an_empty_text_finds_nothing_without_running_the_model(fake_session: type[FakeSession], tmp_path: Path) -> None:
    stage = classifier()(write_model_dir(tmp_path), LABELS)

    assert stage.detect('') == []
    assert fake_session.built[0].feeds == []


def test_zero_token_type_ids_are_fed_when_the_model_declares_them(fake_session: type[FakeSession], tmp_path: Path) -> None:
    fake_session.inputs = ('input_ids', 'token_type_ids', 'attention_mask')
    stage = classifier()(write_model_dir(tmp_path), LABELS)

    stage.detect(TEXT)

    (feed,) = fake_session.built[0].feeds
    assert feed['token_type_ids'].dtype.name == 'int64'
    assert feed['token_type_ids'].shape == feed['input_ids'].shape
    assert not feed['token_type_ids'].any()


def test_special_tokens_come_from_the_tokenizer_template_and_padding(fake_session: type[FakeSession], tmp_path: Path) -> None:
    config = {'id2label': dict(enumerate(TAGS)), 'window': 6, 'stride': 1}
    stage = classifier()(write_model_dir(tmp_path, config=config), LABELS)

    stage.detect('the password is Zq7xK2 for Ann')

    rows = window_rows(fake_session.built[0])
    assert all(row[0] == VOCAB['<cls>'] for row in rows)
    assert rows[-1][-1] == VOCAB['<fill>']
    assert VOCAB['<sep>'] in rows[-1]


def test_given_special_tokens_override_the_tokenizer(fake_session: type[FakeSession], tmp_path: Path) -> None:
    directory = write_model_dir(tmp_path, template=False, padding=False)
    stage = classifier()(directory, LABELS, special_tokens=('<s>', '</s>', '<pad>'), window=6, stride=1)

    stage.detect('the password is Zq7xK2 for Ann')

    rows = window_rows(fake_session.built[0])
    assert rows[0] == [VOCAB['<s>'], *(VOCAB[word] for word in ('the', 'password', 'is', 'Zq7xK2')), VOCAB['</s>']]
    assert rows[-1][-1] == VOCAB['<pad>']


@pytest.mark.parametrize(('template', 'padding'), [(False, True), (True, False)])
def test_special_tokens_the_tokenizer_cannot_supply_are_a_configuration_error(
    fake_session: type[FakeSession], tmp_path: Path, template: bool, padding: bool
) -> None:
    del fake_session
    directory = write_model_dir(tmp_path, template=template, padding=padding)

    with pytest.raises(ConfigurationError, match='special_tokens'):
        classifier()(directory, LABELS)


def test_a_special_token_missing_from_the_vocabulary_is_a_configuration_error(
    fake_session: type[FakeSession], tmp_path: Path
) -> None:
    del fake_session
    directory = write_model_dir(tmp_path)

    with pytest.raises(ConfigurationError, match=r'special_tokens.*<bos>'):
        classifier()(directory, LABELS, special_tokens=('<bos>', '</s>', '<pad>'))


def test_window_and_stride_come_from_the_config(fake_session: type[FakeSession], tmp_path: Path) -> None:
    config = {'id2label': dict(enumerate(TAGS)), 'window': 6, 'stride': 1}
    stage = classifier()(write_model_dir(tmp_path, config=config), LABELS)
    text = ' '.join(WORDS)

    secret, person = text.index('Zq7xK2'), text.index('Ann Lee')
    assert stage.detect(text) == [Span(secret, secret + 6, Kind.SECRET), Span(person, person + 7, 'person')]

    assert [row[1:4] for row in window_rows(fake_session.built[0])] == [
        [VOCAB[word] for word in WORDS[start : start + 3]] for start in (0, 3, 6)
    ]


def test_given_window_and_stride_override_the_config(fake_session: type[FakeSession], tmp_path: Path) -> None:
    config = {'id2label': dict(enumerate(TAGS)), 'window': 6, 'stride': 1}
    stage = classifier()(write_model_dir(tmp_path, config=config), LABELS, window=7, stride=2)

    stage.detect(' '.join(WORDS))

    assert [row[1] for row in window_rows(fake_session.built[0])] == [VOCAB[WORDS[0]], VOCAB[WORDS[3]], VOCAB[WORDS[6]]]
    assert len(window_rows(fake_session.built[0])[0]) == 7


def test_without_settings_in_the_config_one_window_holds_up_to_254_tokens(
    fake_session: type[FakeSession], tmp_path: Path
) -> None:
    stage = classifier()(write_model_dir(tmp_path), LABELS)
    words = list(WORDS) * 30

    stage.detect(' '.join(words[:254]))
    stage.detect(' '.join(words))

    first, second = fake_session.built[0].feeds
    assert first['input_ids'].shape == (1, 256)
    assert second['input_ids'].shape == (2, 256)
    assert second['input_ids'].tolist()[1][1] == VOCAB[words[190]]


def test_a_window_that_cannot_advance_is_a_configuration_error(fake_session: type[FakeSession], tmp_path: Path) -> None:
    del fake_session
    with pytest.raises(ConfigurationError, match='window'):
        classifier()(write_model_dir(tmp_path), LABELS, window=10, stride=8)


def test_truncation_set_in_the_tokenizer_file_never_cuts_the_text(fake_session: type[FakeSession], tmp_path: Path) -> None:
    del fake_session
    stage = classifier()(write_model_dir(tmp_path, truncation=3), LABELS)

    assert stage.detect(TEXT) == [Span(16, 22, Kind.SECRET), Span(27, 34, 'person')]


def test_the_session_loads_the_named_model_file_with_the_given_providers(
    fake_session: type[FakeSession], tmp_path: Path
) -> None:
    directory = write_model_dir(tmp_path, model_file='onnx/weights.onnx')

    classifier()(directory, LABELS, model_file='onnx/weights.onnx', providers=('CPUExecutionProvider', 'Other'))

    (session,) = fake_session.built
    assert Path(session.path) == directory / 'onnx' / 'weights.onnx'
    assert session.providers == ['CPUExecutionProvider', 'Other']


def test_files_matching_their_pins_load(fake_session: type[FakeSession], tmp_path: Path) -> None:
    directory = write_model_dir(tmp_path)
    verify = {name: pin(directory, name) for name in ('config.json', 'tokenizer.json', 'model.onnx')}

    classifier()(directory, LABELS, verify=verify)

    assert len(fake_session.built) == 1


@pytest.mark.parametrize('change', ['larger', 'smaller', 'digest', 'missing'])
def test_a_file_not_matching_its_pin_is_a_model_files_error(
    fake_session: type[FakeSession], tmp_path: Path, change: str
) -> None:
    directory = write_model_dir(tmp_path)
    size, digest = pin(directory, 'tokenizer.json')
    pins = {
        'larger': (size + 1, digest),
        'smaller': (size - 1, digest),
        'digest': (size, hashlib.sha256(b'other').hexdigest()),
        'missing': (size, digest),
    }
    messages = {
        'larger': f'tokenizer.json is {size} bytes, not the pinned {size + 1}',
        'smaller': f'tokenizer.json is {size} bytes, not the pinned {size - 1}',
        'digest': 'tokenizer.json does not match its pinned SHA-256',
        'missing': 'the model directory holds no tokenizer.json',
    }
    if change == 'missing':
        (directory / 'tokenizer.json').unlink()

    with pytest.raises(ModelFilesError) as raised:
        classifier()(directory, LABELS, verify={'tokenizer.json': pins[change]})

    assert str(raised.value) == messages[change]
    assert fake_session.built == []


@pytest.mark.parametrize('name', ['config.json', 'tokenizer.json', 'model.onnx'])
def test_a_missing_model_file_is_a_model_files_error(fake_session: type[FakeSession], tmp_path: Path, name: str) -> None:
    del fake_session
    directory = write_model_dir(tmp_path)
    (directory / name).unlink()

    with pytest.raises(ModelFilesError, match=name.replace('.', r'\.')):
        classifier()(directory, LABELS)


@pytest.mark.parametrize(
    ('config', 'message'),
    [
        ({'window': 256}, 'config.json holds no id2label'),
        ({'id2label': {}}, 'config.json holds no id2label'),
        (
            {'id2label': {'0': 'O', '2': 'B-SECRET'}},
            'the id2label of config.json does not number its tags from 0 without gaps',
        ),
        ({'id2label': {'0': 'O'}, 'window': '256'}, 'the window of config.json is not a whole number'),
    ],
)
def test_a_config_the_stage_cannot_use_is_a_model_files_error(
    fake_session: type[FakeSession], tmp_path: Path, config: dict[str, object], message: str
) -> None:
    del fake_session
    directory = write_model_dir(tmp_path, config=config)

    with pytest.raises(ModelFilesError) as raised:
        classifier()(directory, LABELS)

    assert str(raised.value) == message


@pytest.mark.parametrize('missing', ['input_ids', 'attention_mask'])
def test_a_model_without_the_inputs_the_stage_feeds_is_a_model_files_error(
    fake_session: type[FakeSession], tmp_path: Path, missing: str
) -> None:
    fake_session.inputs = tuple(name for name in ('input_ids', 'attention_mask') if name != missing)

    with pytest.raises(ModelFilesError, match=missing):
        classifier()(write_model_dir(tmp_path), LABELS)


def test_a_file_that_is_no_onnx_model_is_a_model_files_error(tmp_path: Path) -> None:
    directory = write_model_dir(tmp_path)

    with pytest.raises(ModelFilesError, match=r'^ONNX Runtime cannot load model\.onnx: .*INVALID_PROTOBUF') as raised:
        classifier()(directory, LABELS)

    assert raised.value.__cause__ is not None


def test_a_tokenizer_file_the_tokenizers_package_cannot_read_is_a_model_files_error(
    fake_session: type[FakeSession], tmp_path: Path
) -> None:
    directory = write_model_dir(tmp_path)
    (directory / 'tokenizer.json').write_text('{"model": "not a tokenizer"}', encoding='utf-8')

    with pytest.raises(ModelFilesError, match=r'^the tokenizers package cannot read tokenizer\.json: ') as raised:
        classifier()(directory, LABELS)

    assert raised.value.__cause__ is not None
    assert fake_session.built == []


@pytest.mark.parametrize(
    ('content', 'message'),
    [
        (b'not json', 'config.json is not a JSON object'),
        (b'["O", "B-SECRET"]', 'config.json is not a JSON object'),
        (b'\xff\xfe{}', 'config.json is not a JSON object'),
        (b'{"id2label": {"a": "O"}}', 'the id2label of config.json does not number its tags from 0 without gaps'),
    ],
)
def test_a_config_file_that_is_no_json_object_with_numbered_tags_is_a_model_files_error(
    fake_session: type[FakeSession], tmp_path: Path, content: bytes, message: str
) -> None:
    directory = write_model_dir(tmp_path)
    (directory / 'config.json').write_bytes(content)

    with pytest.raises(ModelFilesError) as raised:
        classifier()(directory, LABELS)

    assert str(raised.value) == message
    assert fake_session.built == []


def test_is_a_closable_stage_with_a_name(fake_session: type[FakeSession], tmp_path: Path) -> None:
    del fake_session
    directory = write_model_dir(tmp_path)
    stage = classifier()(directory, LABELS)

    assert stage.name == 'onnx'
    assert classifier()(directory, LABELS, name='second-model').name == 'second-model'
    assert isinstance(stage, Stage)
    assert isinstance(stage, SupportsClose)


def test_close_is_idempotent_and_later_calls_fail(fake_session: type[FakeSession], tmp_path: Path) -> None:
    stage = classifier()(write_model_dir(tmp_path), LABELS, name='second-model')

    stage.close()
    stage.close()

    with pytest.raises(RedactorClosedError, match='second-model'):
        stage.detect(TEXT)
    with pytest.raises(RedactorClosedError):
        stage.detect('')
    assert fake_session.built[0].feeds == []


def test_context_manager_closes_the_stage(fake_session: type[FakeSession], tmp_path: Path) -> None:
    del fake_session
    with classifier()(write_model_dir(tmp_path), LABELS) as stage:
        assert stage.detect(TEXT)

    with pytest.raises(RedactorClosedError):
        stage.detect(TEXT)


def test_newmean_needs_its_pinned_files_and_names_the_fetch_command(tmp_path: Path) -> None:
    with pytest.raises(ModelFilesError) as raised:
        classifier().newmean(tmp_path / 'absent')

    assert str(raised.value).endswith('run: python -m secret_redactor fetch-model <dir>')


def password_texts(seed: int, count: int) -> list[tuple[str, str]]:
    rng = random.Random(seed)
    texts = []
    for _ in range(count):
        password = synth.random_string(rng, synth.ALNUM + '!#%', 16)
        texts.append((f'the staging password is {password}, rotate it', password))
    return texts


@pytest.mark.model
def test_newmean_loads_offline_and_finds_a_generated_password(model_dir: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(self: socket.socket, address: object) -> None:
        del self, address
        raise AssertionError('the stage opened a network connection')

    monkeypatch.setattr(socket.socket, 'connect', refuse)
    with classifier().newmean(model_dir) as stage:
        assert stage.name == 'newmean-onnx'
        for text, password in password_texts(41, 3):
            start = text.index(password)
            assert stage.detect(text) == [Span(start, start + len(password), Kind.SECRET)]


@pytest.mark.model
def test_newmean_leaves_personal_data_alone(model_dir: Path) -> None:
    with classifier().newmean(model_dir) as stage:
        assert stage.detect('Write to Maria Lopez at maria@example.com or call +1 555 0100.') == []


@pytest.mark.model
@pytest.mark.parametrize('altered', ['tokenizer.json', 'config.json', 'onnx/model_q4e.onnx'])
def test_newmean_rejects_an_altered_model_file(model_dir: Path, tmp_path: Path, altered: str) -> None:
    copy = tmp_path / 'model'
    shutil.copytree(model_dir, copy)
    target = copy / altered
    content = bytearray(target.read_bytes())
    content[len(content) // 2] ^= 0x01
    target.write_bytes(bytes(content))

    with pytest.raises(ModelFilesError) as raised:
        classifier().newmean(copy)

    assert str(raised.value).splitlines() == [
        f'{altered} does not match its pinned SHA-256',
        'run: python -m secret_redactor fetch-model <dir>',
    ]


@pytest.mark.model
def test_two_threads_detecting_at_once_match_sequential_calls(model_dir: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    texts = [text for text, _ in password_texts(43, 8)]
    with classifier().newmean(model_dir) as stage:
        sequential = [stage.detect(text) for text in texts]

        def detect_all(order: Iterable[int]) -> dict[int, list[Span]]:
            return {index: stage.detect(texts[index]) for index in order}

        with ThreadPoolExecutor(max_workers=2) as pool:
            forward = pool.submit(detect_all, range(len(texts)))
            backward = pool.submit(detect_all, reversed(range(len(texts))))
            results = [forward.result(), backward.result()]

    for result in results:
        assert [result[index] for index in range(len(texts))] == sequential
    assert all(spans for spans in sequential)

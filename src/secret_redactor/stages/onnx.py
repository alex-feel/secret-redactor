"""A stage that runs a token-classification model exported to ONNX, through ONNX Runtime.

It needs the `onnx` extra, which installs onnxruntime, tokenizers and numpy and no torch:
`pip install 'secret-redactor[onnx]'`. The core package never imports this module.
"""

import hashlib
import json
import os
from collections.abc import Mapping
from collections.abc import Sequence
from functools import partial
from pathlib import Path
from typing import Self

try:
    import numpy as np
    import numpy.typing as npt
    import onnxruntime
    from tokenizers import Tokenizer
except ImportError as error:
    raise ImportError("OnnxTokenClassifier needs the onnx extra: pip install 'secret-redactor[onnx]'") from error

from secret_redactor import _manifest
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.errors import ModelFilesError
from secret_redactor.errors import RedactorClosedError
from secret_redactor.stages._token_classification import SpecialIds
from secret_redactor.stages._token_classification import TokenClassificationDecoder

_DEFAULT_WINDOW = 256
_DEFAULT_STRIDE = 64
_REQUIRED_INPUTS = ('input_ids', 'attention_mask')
_TOKEN_TYPE_IDS = 'token_type_ids'
_NEWMEAN_MODEL_FILE = 'onnx/model_q4e.onnx'
_NEWMEAN_FILES = (_NEWMEAN_MODEL_FILE, 'tokenizer.json', 'config.json')
_NEWMEAN_SPECIAL_TOKENS = ('<s>', '</s>', '<pad>')
_FETCH_HINT = 'run: python -m secret_redactor fetch-model <dir>'


class OnnxTokenClassifier:
    """Finds secrets with a token-classification model run by ONNX Runtime.

    The directory holds the model as an ONNX file, its tokenizer as `tokenizer.json` and its
    configuration as `config.json`, whose `id2label` names the model's tags. The model reads the text
    in overlapping windows, and each token's tag becomes part of a span as the shared decoder
    describes. Everything is loaded when the stage is built, so a bad directory fails here rather than
    on the first call. One stage may be shared by any number of threads: ONNX Runtime lets several
    threads run one inference session at once, the tokenizer encodes under a read lock, and the stage
    changes neither after it is built.

    Attributes:
        name: The stage name, `onnx` unless another was given.
    """

    name: str

    def __init__(
        self,
        model_dir: str | os.PathLike[str],
        labels: Mapping[str, str],
        *,
        model_file: str = 'model.onnx',
        window: int | None = None,
        stride: int | None = None,
        special_tokens: tuple[str, str, str] | None = None,
        providers: Sequence[str] = ('CPUExecutionProvider',),
        verify: Mapping[str, tuple[int, str]] | None = None,
        name: str = 'onnx',
    ) -> None:
        """Load and check the model in model_dir.

        Args:
            model_dir: The directory that holds the model, its tokenizer and its configuration.
            labels: Maps a model label, the tag without its `B-` or `I-` prefix, to the kind its spans
                get, such as `{'PASSWORD': Kind.PASSWORD}`. Labels left out are dropped.
            model_file: The path of the ONNX file inside model_dir.
            window: The most tokens the model reads at once, the framing tokens included. When
                omitted, the `window` of `config.json` applies, else 256.
            stride: The number of tokens consecutive windows share. When omitted, the `stride` of
                `config.json` applies, else 64.
            special_tokens: The tokens that open, close and pad each window, as `(bos, eos, pad)`.
                When omitted, the opening and closing tokens come from the single-sequence template
                of the tokenizer's post-processor and the padding token from its padding settings.
            providers: The ONNX Runtime execution providers to run the model with, in order of
                preference.
            verify: Maps file paths inside model_dir to their expected size in bytes and SHA-256 as
                lowercase hex; each is checked before anything is loaded.
            name: The stage name.

        Raises:
            ModelFilesError: A file is missing, does not match its pin in verify, or does not hold
                what the stage needs, such as a configuration without `id2label` or a model without
                the `input_ids` and `attention_mask` inputs.
            ConfigurationError: The window cannot advance past the stride, or the special tokens are
                neither given nor found in the tokenizer.
        """
        directory = Path(model_dir)
        for path, (size, sha256) in (verify or {}).items():
            _verify(directory / path, path, size, sha256)
        config = _read_config(_existing(directory / 'config.json', 'config.json'))
        tokenizer = _read_tokenizer(_existing(directory / 'tokenizer.json', 'tokenizer.json'))
        tokens = special_tokens if special_tokens is not None else _template_tokens(tokenizer)
        if tokens is None:
            raise ConfigurationError(
                'special_tokens must be given: the tokenizer has no template framing a single sequence with '
                'special tokens, or no padding token'
            )
        bos, eos, pad = (tokenizer.token_to_id(token) for token in tokens)
        if bos is None or eos is None or pad is None:
            unknown = ', '.join(token for token in tokens if tokenizer.token_to_id(token) is None)
            raise ConfigurationError(f'special_tokens names {unknown}, which the tokenizer does not know')
        tokenizer.no_truncation()
        tokenizer.no_padding()
        self._decoder = TokenClassificationDecoder(
            _tags(config),
            labels,
            window=_setting(window, config, 'window', _DEFAULT_WINDOW),
            stride=_setting(stride, config, 'stride', _DEFAULT_STRIDE),
            special=SpecialIds(bos=bos, eos=eos, pad=pad),
        )
        self._session: onnxruntime.InferenceSession | None = _load_session(
            _existing(directory / model_file, model_file), model_file, providers
        )
        inputs = {node.name for node in self._session.get_inputs()}
        for required in _REQUIRED_INPUTS:
            if required not in inputs:
                raise ModelFilesError(f'{model_file} takes no {required} input')
        self._token_type_ids = _TOKEN_TYPE_IDS in inputs
        self._output = self._session.get_outputs()[0].name
        self._tokenizer = tokenizer
        self.name = name

    @classmethod
    def newmean(cls, model_dir: str | os.PathLike[str], *, name: str = 'newmean-onnx') -> Self:
        """Build the stage for the default model, newmean-ai/pii-large, from the files `fetch_model` writes.

        This runs the same weights as `NewmeanStage` without the newmean-pii package. It reports the
        model's `SECRET` label with the fallback kind `secret` and checks the weights, `tokenizer.json`
        and `config.json` against the pinned sizes and SHA-256 first.

        Args:
            model_dir: The directory `fetch_model` filled.
            name: The stage name.

        Returns:
            The stage.

        Raises:
            ModelFilesError: A pinned file is missing or does not match its pin.
        """
        pins = {file.path: (file.size, file.sha256) for file in _manifest.FILES if file.path in _NEWMEAN_FILES}
        try:
            return cls(
                model_dir,
                {'SECRET': Kind.SECRET},
                model_file=_NEWMEAN_MODEL_FILE,
                special_tokens=_NEWMEAN_SPECIAL_TOKENS,
                verify=pins,
                name=name,
            )
        except ModelFilesError as error:
            raise ModelFilesError(f'{error}\n{_FETCH_HINT}') from error

    def detect(self, text: str, /) -> list[Span]:
        """Find the secrets the model tags in text.

        Args:
            text: The text to search.

        Returns:
            One span per region the model tags with a mapped label, with code-point offsets.

        Raises:
            RedactorClosedError: The stage was closed.
        """
        session = self._session
        if session is None:
            raise RedactorClosedError(f'the {self.name} stage is closed')
        encoding = self._tokenizer.encode(text, add_special_tokens=False)
        return self._decoder.decode(text, encoding.ids, encoding.offsets, partial(self._run, session))

    def close(self) -> None:
        """Release the inference session. Calling it again does nothing."""
        self._session = None

    def __enter__(self) -> Self:
        """Return the stage, for use in a `with` block that closes it.

        Returns:
            The stage itself.
        """
        return self

    def __exit__(self, *exc: object) -> None:
        """Close the stage when the `with` block ends.

        Args:
            *exc: The exception details of the block, which are not used.
        """
        self.close()

    def _run(
        self,
        session: onnxruntime.InferenceSession,
        input_ids: npt.NDArray[np.int64],
        attention_mask: npt.NDArray[np.int64],
    ) -> npt.NDArray[np.float32]:
        feed = {'input_ids': input_ids, 'attention_mask': attention_mask}
        if self._token_type_ids:
            feed[_TOKEN_TYPE_IDS] = np.zeros_like(input_ids)
        return np.asarray(session.run([self._output], feed)[0], dtype=np.float32)


def _existing(path: Path, shown: str) -> Path:
    if not path.is_file():
        raise ModelFilesError(f'the model directory holds no {shown}')
    return path


def _verify(path: Path, shown: str, size: int, sha256: str) -> None:
    _existing(path, shown)
    if path.stat().st_size != size:
        raise ModelFilesError(f'{shown} is {path.stat().st_size} bytes, not the pinned {size}')
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    if digest != sha256:
        raise ModelFilesError(f'{shown} does not match its pinned SHA-256')


def _read_config(path: Path) -> dict[str, object]:
    try:
        config: object = json.loads(path.read_bytes())
    except ValueError as error:
        raise ModelFilesError('config.json is not a JSON object') from error
    if not isinstance(config, dict):
        raise ModelFilesError('config.json is not a JSON object')
    return config


def _read_tokenizer(path: Path) -> Tokenizer:
    # The tokenizers package reports every file it cannot read as a plain Exception.
    try:
        return Tokenizer.from_file(str(path))
    except Exception as error:
        raise ModelFilesError(f'the tokenizers package cannot read tokenizer.json: {error}') from error


def _load_session(path: Path, shown: str, providers: Sequence[str]) -> onnxruntime.InferenceSession:
    # ONNX Runtime's load errors derive directly from Exception and share no narrower base class.
    try:
        return onnxruntime.InferenceSession(str(path), providers=list(providers))
    except Exception as error:
        raise ModelFilesError(f'ONNX Runtime cannot load {shown}: {error}') from error


def _tags(config: Mapping[str, object]) -> list[str]:
    id2label = config.get('id2label')
    if not isinstance(id2label, dict) or not id2label:
        raise ModelFilesError('config.json holds no id2label')
    gaps = 'the id2label of config.json does not number its tags from 0 without gaps'
    try:
        by_index = {int(index): str(tag) for index, tag in id2label.items()}
    except ValueError as error:
        raise ModelFilesError(gaps) from error
    if sorted(by_index) != list(range(len(by_index))):
        raise ModelFilesError(gaps)
    return [by_index[index] for index in range(len(by_index))]


def _setting(given: int | None, config: Mapping[str, object], key: str, default: int) -> int:
    if given is not None:
        return given
    value = config.get(key, default)
    if not isinstance(value, int):
        raise ModelFilesError(f'the {key} of config.json is not a whole number')
    return value


def _template_tokens(tokenizer: Tokenizer) -> tuple[str, str, str] | None:
    """Read the framing tokens from the tokenizer's template and the padding token from its settings.

    Returns:
        The tokens as `(bos, eos, pad)`, or None when the tokenizer does not name all three.
    """
    description = json.loads(tokenizer.to_str())
    processor = description.get('post_processor') or {}
    single = processor.get('single') if processor.get('type') == 'TemplateProcessing' else None
    padding = tokenizer.padding
    if not single or 'SpecialToken' not in single[0] or 'SpecialToken' not in single[-1] or padding is None:
        return None
    return single[0]['SpecialToken']['id'], single[-1]['SpecialToken']['id'], padding['pad_token']

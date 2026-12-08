"""A stage that runs a token-classification model through the transformers library and PyTorch.

It needs the `transformers` extra, which installs transformers, torch, tokenizers and numpy:
`pip install 'secret-redactor[transformers]'`. The core package never imports this module.
"""

import os
import threading
from collections.abc import Callable
from collections.abc import Mapping
from functools import partial
from pathlib import Path
from typing import Self
from typing import cast

try:
    import numpy as np
    import numpy.typing as npt
    import torch
    from tokenizers import Tokenizer
    from transformers import AutoModelForTokenClassification
    from transformers import AutoTokenizer
    from transformers import PretrainedConfig
    from transformers import PreTrainedModel
    from transformers import PreTrainedTokenizerBase
    from transformers import PreTrainedTokenizerFast
except ImportError as error:
    raise ImportError(
        "TransformersTokenClassifier needs the transformers extra: pip install 'secret-redactor[transformers]'"
    ) from error

from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.errors import ModelFilesError
from secret_redactor.errors import RedactorClosedError
from secret_redactor.stages._token_classification import SpecialIds
from secret_redactor.stages._token_classification import TokenClassificationDecoder


class TransformersTokenClassifier:
    """Finds secrets with a token-classification model run by transformers on PyTorch.

    The directory holds a model saved the way transformers saves one: its configuration, whose
    `id2label` names the model's tags, its weights, and its tokenizer, which must be a fast tokenizer
    so that every token carries its character offsets. The model reads the text in overlapping
    windows, and each token's tag becomes part of a span as the shared decoder describes. Everything
    is loaded when the stage is built, so a bad directory fails here rather than on the first call.

    One stage may be shared by any number of threads. Tokenizing runs in parallel: the stage encodes
    through the tokenizers package, which encodes under a read lock, and changes no tokenizer setting
    after it is built. The model runs one call at a time under a lock, so the stage never relies on
    one PyTorch module running in several threads at once; PyTorch spreads each call over the
    machine's cores itself.

    Attributes:
        name: The stage name, `transformers` unless another was given.
    """

    name: str

    def __init__(
        self,
        model_dir: str | os.PathLike[str],
        labels: Mapping[str, str],
        *,
        window: int | None = None,
        stride: int | None = None,
        device: str = 'cpu',
        name: str = 'transformers',
    ) -> None:
        """Load and check the model in model_dir.

        Args:
            model_dir: The local directory that holds the model, its configuration and its tokenizer.
                The stage never downloads anything, so a Hugging Face Hub id does not work here.
            labels: Maps a model label, the tag without its `B-` or `I-` prefix, to the kind its spans
                get, such as `{'PASSWORD': Kind.PASSWORD}`. Labels left out are dropped.
            window: The most tokens the model reads at once, the framing tokens included. When
                omitted, the smaller of the tokenizer's `model_max_length` and the number of positions
                the model can address applies: the configuration's `max_position_embeddings`, less the
                positions up to the padding index for a model that numbers its tokens after it, as
                RoBERTa-family models do.
            stride: The number of tokens consecutive windows share. When omitted, a quarter of the
                window applies, rounded down.
            device: The PyTorch device the model runs on, such as `cpu` or `cuda`.
            name: The stage name.

        Raises:
            ModelFilesError: model_dir is not a directory, holds no tokenizer files, holds files
                transformers cannot load, or holds a configuration whose `id2label` does not number
                its tags from 0 without gaps; when transformers reported the problem, its error is
                the cause.
            ConfigurationError: The tokenizer is not a fast tokenizer, names no opening, closing or
                padding token, the window cannot advance past the stride, or PyTorch cannot run the
                model on device, in which case the PyTorch error is the cause.
        """
        directory = Path(model_dir)
        if not directory.is_dir():
            raise ModelFilesError(f'the model directory {directory} does not exist')
        tokenizer = _load_tokenizer(directory)
        if not isinstance(tokenizer, PreTrainedTokenizerFast):
            raise ConfigurationError(
                f'the tokenizer in {directory} is not a fast tokenizer, so it reports no character offsets; '
                'the directory needs a tokenizer.json'
            )
        model = _load_model(directory)
        size = window if window is not None else _default_window(tokenizer, model)
        self._decoder = TokenClassificationDecoder(
            _tags(model.config),
            labels,
            window=size,
            stride=stride if stride is not None else size // 4,
            special=_special_ids(tokenizer),
        )
        encoder: Tokenizer = tokenizer.backend_tokenizer
        encoder.no_truncation()
        encoder.no_padding()
        self._encoder = encoder
        self._device = _move(model, device)
        self._model: PreTrainedModel | None = model
        self._lock = threading.Lock()
        self.name = name

    def detect(self, text: str, /) -> list[Span]:
        """Find the secrets the model tags in text.

        Args:
            text: The text to search.

        Returns:
            One span per region the model tags with a mapped label, with code-point offsets.

        Raises:
            RedactorClosedError: The stage was closed.
        """
        model = self._model
        if model is None:
            raise RedactorClosedError(f'the {self.name} stage is closed')
        encoding = self._encoder.encode(text, add_special_tokens=False)
        return self._decoder.decode(text, encoding.ids, encoding.offsets, partial(self._run, model))

    def close(self) -> None:
        """Release the model. Calling it again does nothing."""
        self._model = None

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
        self, model: PreTrainedModel, input_ids: npt.NDArray[np.int64], attention_mask: npt.NDArray[np.int64]
    ) -> npt.NDArray[np.float32]:
        ids = torch.from_numpy(input_ids).to(self._device)
        mask = torch.from_numpy(attention_mask).to(self._device)
        with self._lock, torch.inference_mode():
            logits: torch.Tensor = model(input_ids=ids, attention_mask=mask).logits
        return np.asarray(logits.to(device='cpu', dtype=torch.float32).numpy(), dtype=np.float32)


def _load_tokenizer(directory: Path) -> PreTrainedTokenizerBase:
    # transformers reports an unreadable directory with errors of many unrelated types: OSError,
    # ValueError, KeyError, and the tokenizers and safetensors packages' own Exception subclasses.
    try:
        tokenizer = AutoTokenizer.from_pretrained(directory, local_files_only=True)
    except Exception as error:
        raise ModelFilesError(f'transformers cannot load the tokenizer in {directory}: {error}') from error
    # With no tokenizer file in the directory, transformers builds an empty tokenizer that reads every
    # word as unknown, so the model would see nothing.
    if tokenizer is None or not any((directory / file).is_file() for file in type(tokenizer).vocab_files_names.values()):
        raise ModelFilesError(f'the model directory {directory} holds no tokenizer files')
    return tokenizer


def _load_model(directory: Path) -> PreTrainedModel:
    # The configuration and weights files fail with the same many error types as the tokenizer.
    try:
        model: PreTrainedModel = AutoModelForTokenClassification.from_pretrained(directory, local_files_only=True)
    except Exception as error:
        raise ModelFilesError(f'transformers cannot load the model in {directory}: {error}') from error
    return model


def _move(model: PreTrainedModel, device: str) -> torch.device:
    # torch rejects an unknown device type with RuntimeError, and a device the installed build or the
    # machine lacks with RuntimeError or, for CUDA on a build without it, AssertionError.
    try:
        target = torch.device(device)
        # transformers annotates its `to` override as the unbound torch method, so type checkers
        # misread the call; `to` moves the module in place.
        cast(Callable[..., object], model.to)(target)
    except (RuntimeError, AssertionError) as error:
        raise ConfigurationError(f'PyTorch cannot run the model on the device {device!r}: {error}') from error
    return target


def _tags(config: PretrainedConfig) -> list[str]:
    by_index = {int(index): str(tag) for index, tag in (config.id2label or {}).items()}
    if sorted(by_index) != list(range(len(by_index))):
        raise ModelFilesError('the id2label of config.json does not number its tags from 0 without gaps')
    return [by_index[index] for index in range(len(by_index))]


def _default_window(tokenizer: PreTrainedTokenizerBase, model: PreTrainedModel) -> int:
    limit: int = tokenizer.model_max_length
    positions = getattr(model.config, 'max_position_embeddings', None)
    return min(limit, positions - _reserved_positions(model)) if isinstance(positions, int) else limit


def _reserved_positions(model: PreTrainedModel) -> int:
    # Models of the RoBERTa family number a window's tokens from padding_idx + 1, so the rows up to
    # padding_idx of their position embeddings are never reached by a token. Each of them builds its
    # position embedding table with that padding_idx, while BERT-style models, whose positions start
    # at 0, build it with none.
    embeddings = getattr(model.base_model, 'embeddings', None)
    padding = getattr(getattr(embeddings, 'position_embeddings', None), 'padding_idx', None)
    return padding + 1 if isinstance(padding, int) else 0


def _special_ids(tokenizer: PreTrainedTokenizerBase) -> SpecialIds:
    roles = {
        'opening': tokenizer.cls_token_id if tokenizer.cls_token_id is not None else tokenizer.bos_token_id,
        'closing': tokenizer.sep_token_id if tokenizer.sep_token_id is not None else tokenizer.eos_token_id,
        'padding': tokenizer.pad_token_id,
    }
    ids = {role: token for role, token in roles.items() if isinstance(token, int)}
    if len(ids) < len(roles):
        missing = ' or '.join(role for role in roles if role not in ids)
        raise ConfigurationError(f'the tokenizer names no {missing} token')
    return SpecialIds(bos=ids['opening'], eos=ids['closing'], pad=ids['padding'])

"""The configurations the benchmark measures: which pipeline each one runs.

`CHECKED` names the five configurations of the results table. `rules` runs the built-in rule stages of
`default_rules()` alone, and `model` the default model stage alone. `default` is the default pipeline of
`Redactor.default`: the model, widened to the token components it shares a character with, cleared of the
ordinary words of a sentence and vetoed by the `Allowlist`, followed by the rule stages. `default-onnx` runs
the same steps around the ONNX route of the default model, and `default-password-shapes` adds the opt-in
`PasswordShapes` stage after the default steps. The `transformers` configuration runs the default steps around
a token-classification model in a directory the caller names, with the caller's label mapping; it is not part
of the results table.
"""

from collections.abc import Callable
from collections.abc import Generator
from collections.abc import Mapping
from collections.abc import Sequence
from contextlib import ExitStack
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from secret_redactor import Redactor
from secret_redactor import Stage
from secret_redactor import Step
from secret_redactor import default_steps
from secret_redactor.stages import NewmeanStage
from secret_redactor.stages import PasswordShapes
from secret_redactor.stages import default_rules


class UsageError(ValueError):
    """A configuration cannot be built from the settings given."""


class ModelStage(Stage, Protocol):
    """A model stage that a configuration loads, runs and closes."""

    def close(self) -> None:
        """Release the model."""
        ...


def newmean_model(model_dir: Path) -> ModelStage:
    """Load the default model stage.

    Args:
        model_dir: The directory holding the pinned model files.

    Returns:
        The model stage.
    """
    return NewmeanStage(model_dir)


def onnx_model(model_dir: Path) -> ModelStage:
    """Load the default model through ONNX Runtime; it needs the `onnx` extra.

    Args:
        model_dir: The directory holding the pinned model files.

    Returns:
        The model stage.

    Raises:
        UsageError: When the `onnx` extra is not installed.
    """
    try:
        from secret_redactor.stages.onnx import OnnxTokenClassifier
    except ImportError as error:
        raise UsageError(str(error)) from error
    return OnnxTokenClassifier.newmean(model_dir)


def transformers_model(model_dir: Path, labels: Mapping[str, str]) -> ModelStage:
    """Load a token-classification model through transformers; it needs the `transformers` extra.

    Args:
        model_dir: The directory holding the model, its configuration and its tokenizer.
        labels: Maps each model label to the kind its spans get.

    Returns:
        The model stage.

    Raises:
        UsageError: When the `transformers` extra is not installed.
    """
    try:
        from secret_redactor.stages.transformers import TransformersTokenClassifier
    except ImportError as error:
        raise UsageError(str(error)) from error
    return TransformersTokenClassifier(model_dir, labels)


class Models:
    """Loads the model stages of one configuration and closes them when the configuration closes."""

    def __init__(self, stack: ExitStack, model_dir: Path | None, labels: Mapping[str, str]) -> None:
        """Keep what loading needs.

        Args:
            stack: The exit stack that every loaded stage's `close` is entered into.
            model_dir: The model directory, if one was given.
            labels: The label mapping of a transformers model.
        """
        self._stack = stack
        self._model_dir = model_dir
        self._labels = labels

    def _load(self, load: Callable[[Path], ModelStage]) -> Stage:
        if self._model_dir is None:
            raise UsageError('this configuration runs a model: pass --model-dir')
        model = load(self._model_dir)
        self._stack.callback(model.close)
        return model

    def newmean(self) -> Stage:
        """Load the default model stage.

        Returns:
            The stage.
        """
        return self._load(newmean_model)

    def onnx(self) -> Stage:
        """Load the ONNX route of the default model.

        Returns:
            The stage.
        """
        return self._load(onnx_model)

    def transformers(self) -> Stage:
        """Load the caller's transformers model.

        Returns:
            The stage.

        Raises:
            UsageError: When a model directory was given without a label mapping.
        """
        if self._model_dir is not None and not self._labels:
            raise UsageError('the transformers configuration maps model labels to kinds: pass --label LABEL=KIND')
        return self._load(lambda directory: transformers_model(directory, self._labels))


@dataclass(frozen=True, slots=True)
class Configuration:
    """A pipeline the benchmark can run.

    Attributes:
        name: The name the runner takes.
        description: What the pipeline runs, for the results table.
        needs_model: Whether the pipeline needs a model directory.
        steps: Builds the steps, loading the model stages it needs through the given `Models`.
    """

    name: str
    description: str
    needs_model: bool
    steps: Callable[[Models], list[Step]]


CONFIGURATIONS: dict[str, Configuration] = {
    config.name: config
    for config in (
        Configuration('rules', 'the built-in rule stages of `default_rules()` alone', False, lambda _: [*default_rules()]),
        Configuration('model', 'the default model stage alone', True, lambda models: [models.newmean()]),
        Configuration(
            'default',
            'the default pipeline: `default_steps` around the default model',
            True,
            lambda models: default_steps(models.newmean()),
        ),
        Configuration(
            'default-onnx',
            'the default steps around the ONNX route of the default model',
            True,
            lambda models: default_steps(models.onnx()),
        ),
        Configuration(
            'default-password-shapes',
            'the default steps followed by the opt-in `PasswordShapes` stage',
            True,
            lambda models: [*default_steps(models.newmean()), PasswordShapes()],
        ),
        Configuration(
            'transformers',
            'the default steps around a token-classification model the caller names, through transformers',
            True,
            lambda models: default_steps(models.transformers()),
        ),
    )
}
"""Every configuration the runner knows, by name."""

CHECKED = ('rules', 'model', 'default', 'default-onnx', 'default-password-shapes')
"""The configurations of the results table, in its order."""


@contextmanager
def open_redactor(name: str, model_dir: Path | None = None, labels: Mapping[str, str] | None = None) -> Generator[Redactor]:
    """Build the redactor of a configuration, and close every model stage it loaded on leaving.

    Args:
        name: The configuration's name.
        model_dir: The model directory, for a configuration that runs a model.
        labels: The label mapping of the `transformers` configuration.

    Yields:
        The redactor.

    Raises:
        UsageError: When the name is unknown, the configuration needs a model directory or labels
            that were not given, or it needs an extra that is not installed. A model stage that
            cannot load raises the library's `ModelFilesError` or `ConfigurationError` through it.
    """
    if name not in CONFIGURATIONS:
        raise UsageError(f'unknown configuration {name!r}; known: {", ".join(CONFIGURATIONS)}')
    with ExitStack() as stack:
        yield Redactor(CONFIGURATIONS[name].steps(Models(stack, model_dir, labels or {})))


def parse_labels(arguments: Sequence[str]) -> dict[str, str]:
    """Read `LABEL=KIND` arguments into a label mapping.

    Args:
        arguments: The arguments, each a model label, `=` and a kind.

    Returns:
        The mapping from model label to kind.

    Raises:
        UsageError: When an argument lacks the label, the `=` or the kind.
    """
    labels: dict[str, str] = {}
    for argument in arguments:
        label, separator, kind = argument.partition('=')
        if not (label and separator and kind):
            raise UsageError(f'a label argument has the form LABEL=KIND, not {argument!r}')
        labels[label] = kind
    return labels

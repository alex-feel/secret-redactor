"""The default model stage, which finds secrets with the newmean-ai/pii-large model through newmean-pii.

The stage asks the newmean-pii package for the `SECRET` label only and reports each span with the
fallback kind `secret`; no personal-data label the model knows can produce a finding. The package's
own regular-expression layer stays off, so deterministic detection belongs to this library's rule
stages. The model files are read from a local directory that `fetch_model` fills; the stage never
downloads anything.
"""

import os
from typing import Self

import newmean_pii

from secret_redactor import _manifest
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.errors import ModelFilesError
from secret_redactor.errors import RedactorClosedError

_SECRET_LABEL = 'SECRET'
_FETCH_HINT = 'run: python -m secret_redactor fetch-model <dir>'


class NewmeanStage:
    """Finds secrets with the default model, newmean-ai/pii-large, through the newmean-pii package.

    The model files are loaded and verified when the stage is built, so a bad model directory fails
    here rather than on the first call. One stage may be shared by any number of threads: newmean-pii
    documents its redactor as safe to share, and it releases the GIL while the model runs. The stage
    holds the loaded model until `close` is called, directly or by leaving a `with` block.

    Attributes:
        name: The stage name, `newmean`.
    """

    name = 'newmean'

    def __init__(self, model_dir: str | os.PathLike[str], *, sensitivity: float = 0.0) -> None:
        """Load and verify the model files in model_dir.

        Args:
            model_dir: A directory holding the pinned model files, as `fetch_model` writes them.
            sensitivity: The model's threshold setting, passed to newmean-pii unchanged: greater than 0
                finds more (fewer misses, more harmless text flagged), less than 0 finds less, with
                useful values from about -1 to 1.

        Raises:
            ModelFilesError: The installed newmean-pii loads another model version, or a model file is
                missing or does not match its pinned size and SHA-256.
            ConfigurationError: sensitivity is not a finite number.
        """
        if newmean_pii.MODEL_VERSION != _manifest.VERSION:
            raise ModelFilesError(
                f'the installed newmean-pii loads model version {newmean_pii.MODEL_VERSION}, '
                f'but this library pins version {_manifest.VERSION}'
            )
        try:
            self._model = newmean_pii.Redactor(
                'large', variant='q4e', labels=[_SECRET_LABEL], model_dir=model_dir, sensitivity=sensitivity
            )
        except newmean_pii.ModelFileError as error:
            raise ModelFilesError(f'{error}\n{_FETCH_HINT}') from error
        except ValueError as error:
            raise ConfigurationError(f'invalid sensitivity for the newmean stage: {error}') from error
        self._closed = False

    def detect(self, text: str, /) -> list[Span]:
        """Find the secrets the model reports in text.

        Args:
            text: The text to search.

        Returns:
            One span of kind `secret` per region the model labels a secret, with code-point offsets.

        Raises:
            RedactorClosedError: The stage was closed.
        """
        if self._closed:
            raise RedactorClosedError('the newmean stage is closed')
        return [Span(span.start, span.end, Kind.SECRET) for span in self._model.detect(text) if span.label == _SECRET_LABEL]

    def close(self) -> None:
        """Release the loaded model. Calling it again does nothing."""
        if self._closed:
            return
        self._closed = True
        self._model.close()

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

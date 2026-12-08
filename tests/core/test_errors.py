"""Tests of the error hierarchy the library raises."""

import pickle

import pytest

from secret_redactor.errors import ConfigurationError
from secret_redactor.errors import FetchError
from secret_redactor.errors import ModelFilesError
from secret_redactor.errors import RedactorClosedError
from secret_redactor.errors import SecretRedactorError
from secret_redactor.errors import StageError


@pytest.mark.parametrize('error_type', [ConfigurationError, StageError, ModelFilesError, FetchError, RedactorClosedError])
def test_every_error_is_a_secret_redactor_error(error_type: type[Exception]) -> None:
    assert issubclass(error_type, SecretRedactorError)


def test_secret_redactor_error_is_an_exception() -> None:
    assert issubclass(SecretRedactorError, Exception)


def test_configuration_error_is_a_value_error() -> None:
    assert issubclass(ConfigurationError, ValueError)


def test_redactor_closed_error_is_a_runtime_error() -> None:
    assert issubclass(RedactorClosedError, RuntimeError)


@pytest.mark.parametrize('error_type', [StageError, ModelFilesError, FetchError])
def test_runtime_failures_are_not_value_or_runtime_errors(error_type: type[Exception]) -> None:
    assert not issubclass(error_type, ValueError | RuntimeError)


def test_stage_error_names_the_stage() -> None:
    error = StageError(stage='acme-keys', problem='raised ValueError')

    assert error.stage == 'acme-keys'


def test_stage_error_message_names_the_stage_and_the_problem() -> None:
    error = StageError('acme-keys', 'raised ValueError')

    assert str(error) == "stage 'acme-keys' failed: raised ValueError"


def test_stage_error_keeps_the_exception_it_was_raised_from() -> None:
    original = ValueError('boom')

    with pytest.raises(StageError) as caught:
        try:
            raise original
        except ValueError as exc:
            raise StageError('acme-keys', f'raised {type(exc).__name__}') from exc

    assert caught.value.__cause__ is original
    assert str(caught.value) == "stage 'acme-keys' failed: raised ValueError"


def test_stage_error_survives_pickling() -> None:
    restored = pickle.loads(pickle.dumps(StageError('acme-keys', 'returned a span outside the text')))

    assert isinstance(restored, StageError)
    assert restored.stage == 'acme-keys'
    assert str(restored) == "stage 'acme-keys' failed: returned a span outside the text"

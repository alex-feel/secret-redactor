"""The exceptions the library raises.

Every exception derives from `SecretRedactorError`. No message the library writes quotes or slices the
text it was asked to redact.
"""


class SecretRedactorError(Exception):
    """Base class of every exception the library raises."""


class ConfigurationError(SecretRedactorError, ValueError):
    """A setting passed to the library is invalid, such as a placeholder form, a stage option or a download timeout."""


class StageError(SecretRedactorError):
    """A stage raised an exception, or returned invalid output, during a call.

    When the stage raised, the original exception is the `__cause__` of this one.

    Attributes:
        stage: The name of the stage that failed.
    """

    stage: str

    def __init__(self, stage: str, problem: str) -> None:
        """Describe a failure of one stage.

        Args:
            stage: The name of the stage that failed.
            problem: What went wrong, such as the type of the exception the stage raised. It never
                quotes the text the stage was given.
        """
        super().__init__(stage, problem)
        self.stage = stage
        self._problem = problem

    def __str__(self) -> str:
        """Return the message naming the stage and the problem.

        Returns:
            The message.
        """
        return f'stage {self.stage!r} failed: {self._problem}'


class ModelFilesError(SecretRedactorError):
    """A model directory is missing, incomplete, or does not match the pinned files."""


class FetchError(SecretRedactorError):
    """A model file could not be downloaded or did not verify."""


class RedactorClosedError(SecretRedactorError, RuntimeError):
    """A redactor was called after it was closed."""

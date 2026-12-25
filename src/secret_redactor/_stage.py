"""The protocol a stage implements, and the protocol of a stage that holds resources.

Adding a stage needs no change to the library: any class with a `name` and a `detect` method is a
stage, with no base class, registry or entry point.
"""

from collections.abc import Iterable
from typing import Protocol
from typing import runtime_checkable

from secret_redactor._types import Span


@runtime_checkable
class Stage(Protocol):
    """Finds secrets in text.

    `detect` receives the exact string of one run, the caller's text or, in a further run, the
    redactor's own output, and returns spans as code-point offsets into it, in any order, overlapping
    or not. A stage wrapped in `StandIn` also receives that string with a stand-in word in place of
    each placeholder, and maps nothing itself, because the wrapper maps its offsets back. A stage that
    normalizes the text it searches maps its offsets back to the string it was given. `detect` must be
    safe to call from several threads at once. A failure is an exception; an empty result means
    nothing was found, never that the stage could not look.

    Attributes:
        name: The name of the stage, unique among the stages of one pipeline.
    """

    name: str

    def detect(self, text: str, /) -> Iterable[Span]:
        """Find the secrets in a text.

        Args:
            text: The exact text to search.
        """
        ...


@runtime_checkable
class SupportsClose(Protocol):
    """A stage that holds resources, such as a loaded model, and releases them on `close`."""

    def close(self) -> None:
        """Release the resources the object holds."""
        ...

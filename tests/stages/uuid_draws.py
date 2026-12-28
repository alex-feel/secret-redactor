"""Made-up uuids drawn so that the line holding them is scored by the entropy rule.

A uuid alone scores under 4.0 bits per character, and a token that adds few new characters to it can stay under the
floor. So each line is filled from a generator seeded by its own template until the line's longest token scores 4.05
bits per character or more, above the entropy rule's floor. The rule scores its own candidate, which can be shorter
than the longest token, as the value of an assignment or a piece of a route is.
"""

import random
import uuid
from collections.abc import Callable

from secret_redactor.stages._value_shapes import shannon_entropy

FLOOR = 4.05
"""The bits per character the longest token of a drawn line reaches."""
DRAWS = 400
"""The most draws tried for one line."""


def _uuid(rng: random.Random) -> str:
    return str(uuid.UUID(int=rng.getrandbits(128)))


def draw(seed: str, accepted: Callable[[str, str], bool]) -> tuple[str, str]:
    """Draw two lowercase uuids from a generator seeded by `seed` until `accepted` takes them.

    Returns:
        The two uuids.

    Raises:
        AssertionError: When no draw is taken.
    """
    rng = random.Random(f'uuid-draws:{seed}')
    for _ in range(DRAWS):
        first, second = _uuid(rng), _uuid(rng)
        if accepted(first, second):
            return first, second
    raise AssertionError(f'no draw scores {FLOOR} bits per character for {seed!r}')


def pair(seed: str) -> tuple[str, str]:
    """Draw two lowercase uuids from a generator seeded by `seed`, with no floor.

    Returns:
        The two uuids.
    """
    rng = random.Random(f'uuid-draws:{seed}')
    return _uuid(rng), _uuid(rng)


def scores(text: str) -> bool:
    """Tell whether the longest token of a text reaches the floor of the draws.

    Returns:
        Whether it does.
    """
    return shannon_entropy(max(text.split(), key=len)) >= FLOOR


def scored(template: str) -> tuple[str, str, str]:
    """Fill the `{U}` and `{V}` of a template with drawn uuids so that its longest token reaches the floor.

    Returns:
        The line, then the two uuids.
    """
    first, second = draw(template, lambda u, v: scores(template.format(U=u, V=v, UU=u.upper())))
    return template.format(U=first, V=second, UU=first.upper()), first, second

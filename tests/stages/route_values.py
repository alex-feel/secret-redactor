"""Seeded made-up values that the tests of how the entropy stage reads an API route place inside a route.

Every value is drawn from one generator in a fixed order, so a test that places a value in a route
knows what the value gives standing alone; the tests assert that before they rely on it.
"""

import random
import uuid

from benchmark import synth
from secret_redactor.stages import builtin_token_shapes

SEED = 20261216
"""The fixed seed of every generated value here."""

_rng = random.Random(SEED)


def _slashed(lengths: tuple[tuple[int, int], ...]) -> str:
    return '/'.join(
        synth.random_string(_rng, synth.ALNUM, head) + '+' + synth.random_string(_rng, synth.ALNUM, tail)
        for head, tail in lengths
    )


def _token(shape_id: str) -> str:
    return synth.make_token(next(shape for shape in builtin_token_shapes() if shape.id == shape_id), _rng)


RANDOM_40 = synth.random_string(_rng, synth.ALNUM, 40)
"""A random value of letters and digits that the entropy stage finds standing alone."""
RANDOM_24 = synth.random_string(_rng, synth.ALNUM, 24)
"""A random value of letters and digits shorter than the stage's `min_length`."""
SLASHED_40 = _slashed(((7, 7), (4, 3), (7, 7)))
"""A random value of 40 characters in three parts joined by `/`, none of them identifier-like or long enough alone."""
UUID_VALUE = str(uuid.UUID(int=_rng.getrandbits(128)))
"""A uuid."""
HEX_40 = synth.make_hex(_rng, 40)
"""Forty hexadecimal digits, as a commit id is written."""
DASHED_HEX = '-'.join(synth.make_hex(_rng, 8) for _ in range(5))
"""Five groups of eight hexadecimal digits joined by `-`."""
DIGITS_40 = synth.random_string(_rng, synth.DIGITS, 40)
"""A run of forty digits."""
DASHED_KEY = '-'.join(synth.random_string(_rng, synth.UPPER + synth.DIGITS, 5) for _ in range(5))
"""A key of five groups of five uppercase letters and digits joined by `-`."""
RANDOM_28 = synth.random_string(_rng, synth.ALNUM, 28)
"""A random value of letters and digits for a query value under a name that names a secret."""
PART_A = synth.random_string(_rng, synth.ALNUM, 20)
"""The first of three random parts of 20 characters."""
PART_B = synth.random_string(_rng, synth.ALNUM, 20)
"""The second of three random parts of 20 characters."""
PART_C = synth.random_string(_rng, synth.ALNUM, 20)
"""The third of three random parts of 20 characters."""
GITHUB_TOKEN = _token('github-pat')
"""A made-up token of the GitHub personal access token shape."""
JWT = _token('jwt')
"""A made-up JSON Web Token."""
COST_VALUES = (UUID_VALUE, HEX_40, DASHED_HEX, DIGITS_40, DASHED_KEY)
"""The generated values the entropy stage leaves standing alone."""

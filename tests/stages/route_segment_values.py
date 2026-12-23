"""Seeded made-up values that the tests of a naming word written as the last segment of a route place in its query."""

import random
import string

from secret_redactor.stages import NamingWords

QUERY = 'limit=20&offset=40'
"""A paging query, whose values the keyword rule reads as one value after a naming word."""
QUERY_VALUE = '20&offset=40'
"""What the keyword rule reads in `QUERY` after a naming word that anchors a value there."""
_NAMING_FORMS = tuple(form.lower() for form in NamingWords.builtin().kinds)


def drawn(seed: int, length: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    """Draw a made-up value of letters and digits that holds a letter, a digit and no naming word.

    Returns:
        The first value the seeded generator gives that meets those conditions.
    """
    rng = random.Random(seed)
    while True:
        value = ''.join(rng.choice(alphabet) for _ in range(length))
        lowered = value.lower()
        if (
            any(character.isalpha() for character in value)
            and any(character.isdigit() for character in value)
            and not any(form in lowered for form in _NAMING_FORMS)
        ):
            return value


R14 = drawn(101, 14)
"""A random value of 14 letters and digits, as a password is written."""
R20 = drawn(103, 20)
"""A random value of 20 letters and digits."""
R24 = drawn(104, 24)
"""A random value of 24 letters and digits."""
R40 = drawn(105, 40)
"""A random value of 40 letters and digits, which the entropy stage reports standing alone."""
HEX32 = drawn(106, 32, '0123456789abcdef')
"""Thirty-two hexadecimal digits, as an id is written."""

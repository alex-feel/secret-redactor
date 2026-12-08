"""Recognizers of long values that look random but are no secret: digests, uuids and package file names.

The shapes are written to match a whole value, so a secret that merely contains such a shape is not
taken for one.
"""

import re

__all__ = ['DIGEST', 'PACKAGE_FILE', 'UUID', 'is_harmless']

DIGEST = re.compile(r'(?:[A-Za-z0-9._/:=-]*[@=])?sha(?:1|256|512):[0-9a-fA-F]+', re.ASCII)
"""A `sha1:`, `sha256:` or `sha512:` digest: alone, after an image name and `@`, as in `app@sha256:...`,
or after an option and `=`, as in the hash pin `--hash=sha256:...`."""

UUID = re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', re.ASCII)
"""A uuid in its usual 8-4-4-4-12 form."""

PACKAGE_FILE = re.compile(
    r'[A-Za-z0-9_.]+-[0-9][A-Za-z0-9_.+!]*'
    r'(?:(?:-[0-9][A-Za-z0-9_]*)?-[A-Za-z0-9_.]+-[A-Za-z0-9_.]+-[A-Za-z0-9_.]+\.whl'
    r'|\.(?:tar\.gz|tar\.bz2|tgz|zip))',
    re.ASCII,
)
"""A wheel file name (`name-version(-build)-python-abi-platform.whl`) or a source archive name."""

_SHAPES = (DIGEST, UUID, PACKAGE_FILE)


def is_harmless(text: str, start: int, end: int) -> bool:
    """Tell whether a value is a digest, a uuid or a package file name as a whole.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether one of the harmless shapes matches the whole value.
    """
    return any(shape.fullmatch(text, start, end) is not None for shape in _SHAPES)

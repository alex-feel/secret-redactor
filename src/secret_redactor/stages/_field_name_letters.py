"""The fewest ASCII letters a field name of a run joined by `&` holds for its field to be cut out of a finding."""

from secret_redactor.errors import ConfigurationError

__all__ = ['DEFAULT_MIN_FIELD_NAME_LETTERS', 'min_field_name_letters_setting']

DEFAULT_MIN_FIELD_NAME_LETTERS = 2
"""Two letters keep one-letter names such as `s` or `q`, whose meaning a reader cannot tell, out of the cut."""


def min_field_name_letters_setting(letters: int) -> int:
    """Check a field-name letter setting.

    The setting is an integer of 1 or more. A `bool` counts nothing and is refused, and so is a whole
    `float` such as `2.0`.

    Returns:
        The setting.

    Raises:
        ConfigurationError: When the setting is no integer of 1 or more: a `bool`, a value that is no `int`,
            such as `2.0`, `'2'` or `None`, or an `int` below 1.
    """
    if isinstance(letters, bool) or not isinstance(letters, int) or letters < 1:
        raise ConfigurationError('min_field_name_letters must be an integer of 1 or more')
    return letters

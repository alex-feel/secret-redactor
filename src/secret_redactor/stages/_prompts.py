"""Quoted prompts that a program prints before it reads a secret.

Code that reads a password or a token asks for it first, as `getpass.getpass("Password: ")` or
`input("Enter your API key: ")` do: the quoted text names what the program asks for and ends in a
colon and the blank the answer is typed after. Such a prompt stands right after a naming word or a
secret-named name, so the readers of a named value meet it, and it is no secret.
"""

import re

__all__ = ['is_prompt']

_PROMPT = re.compile(r'[^\W\d_](?:[^\W\d_]| (?=[^\W\d_]))*: ')
"""Words of letters joined by single blanks, a colon and one blank; letters of any alphabet."""
_QUOTES = '`"\''
"""The characters a prompt stands between: a double quote, a single quote and a backtick."""


def is_prompt(text: str, start: int, end: int) -> bool:
    """Tell whether a value is a quoted prompt: words of letters and blanks that end in a colon and a blank.

    The value must stand between two equal quotes or backticks, so `"Password: "` and
    `'Enter your API key: '` are prompts, while the same text unquoted, a prompt that holds a digit
    or a mark other than its colon, as `"Password for %s: "` does, and one that ends in a colon with
    no blank after it are none.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the value is such a prompt.
    """
    return (
        start > 0
        and end < len(text)
        and text[start - 1] in _QUOTES
        and text[end] == text[start - 1]
        and _PROMPT.fullmatch(text, start, end) is not None
    )

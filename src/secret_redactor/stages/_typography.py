"""The typographic marks the rule stages read as the plain marks they stand for.

Phones and office software write a curly quote, a guillemet, a curly apostrophe or the ellipsis
character where a person typed a plain quote, an apostrophe or three dots, so text people write
holds both forms. The marks ship as `data/typographic_marks.toml`, in four groups:

- quote marks, read as the plain quote they stand for wherever they stand (`plain_quotes`), so a
  value between them is read as a value between plain quotes and the quotes stay outside its
  placeholder;
- token quotes, an opening and a closing mark read as plain double quotes when they enclose one
  token on one line, as `«value»` does, while around several words they keep the reading of a
  quoted sentence that the sentence tail of `_marks` gives them;
- apostrophes, read as the apostrophe inside a word when a letter or a digit stands on both sides,
  where the word tests join letters across them (`APOSTROPHES`), and as the plain quote anywhere
  else, as the closer of a quote that a typographic single quote opened;
- sentence marks, read as the end of a sentence or a clause as a run of dots is (`SENTENCE_MARKS`).

Every rule stage but `LonePasswords` reads its text through `plain_quotes`, which keeps the length of
the text, so the offsets it reports are offsets into the text as written and the redacted text keeps
every mark. `LonePasswords` reports a value only where it fills its line or its code span, which a
value with a quote of either kind beside it never does, so it reads the quotes as written.
"""

import re
import tomllib
from importlib.resources import files

from secret_redactor.errors import ConfigurationError

__all__ = ['APOSTROPHES', 'SENTENCE_MARKS', 'plain_quotes']

_PLAIN_QUOTES = frozenset('"\'')


def _marks(table: dict[str, object], group: str) -> dict[str, str]:
    """Check one group of quote marks: single characters, each read as `"` or `'`.

    Returns:
        The group as a mapping from each mark to its plain quote.

    Raises:
        ConfigurationError: When an entry is not a single character mapped to a plain quote.
    """
    marks = table.get(group, {})
    if not isinstance(marks, dict) or any(
        not isinstance(mark, str) or len(mark) != 1 or plain not in _PLAIN_QUOTES for mark, plain in marks.items()
    ):
        raise ConfigurationError(f'typographic_marks.toml: {group} must map single characters to " or \'')
    return dict(marks)


def _sentence_marks(table: dict[str, object]) -> frozenset[str]:
    """Check the sentence marks: a list of single characters.

    Returns:
        The marks, as a frozen set.

    Raises:
        ConfigurationError: When an entry is not a single character.
    """
    marks = table.get('sentence_marks', [])
    if not isinstance(marks, list) or any(not isinstance(mark, str) or len(mark) != 1 for mark in marks):
        raise ConfigurationError('typographic_marks.toml: sentence_marks must list single characters')
    return frozenset(marks)


_TABLE = tomllib.loads((files('secret_redactor') / 'data' / 'typographic_marks.toml').read_text(encoding='utf-8'))
_QUOTES = _marks(_TABLE, 'quotes')
_APOSTROPHE_QUOTES = _marks(_TABLE, 'apostrophes')
_TOKEN_QUOTES = _TABLE.get('token_quotes', {})
if not isinstance(_TOKEN_QUOTES, dict) or any(
    not isinstance(mark, str) or not isinstance(closer, str) or len(mark) != 1 or len(closer) != 1
    for mark, closer in _TOKEN_QUOTES.items()
):
    raise ConfigurationError('typographic_marks.toml: token_quotes must map single characters to single characters')

APOSTROPHES: frozenset[str] = frozenset(_APOSTROPHE_QUOTES)
"""The marks that join letters as an apostrophe inside a word, as the curly apostrophe does."""
SENTENCE_MARKS: frozenset[str] = _sentence_marks(_TABLE)
"""The marks that end a sentence or a clause as a run of dots does, as `…` does."""

_TRANSLATION = str.maketrans(_QUOTES)
_LONE_APOSTROPHE = (
    re.compile('|'.join(rf'(?<![^\W_]){re.escape(mark)}|{re.escape(mark)}(?![^\W_])' for mark in sorted(APOSTROPHES)))
    if APOSTROPHES
    else None
)
"""An apostrophe mark without a letter or a digit on one of its sides, which reads as a plain quote."""
_TOKEN_QUOTED = (
    re.compile(
        '|'.join(
            rf'{re.escape(opener)}[^\s{re.escape(opener + closer)}]+{re.escape(closer)}'
            for opener, closer in sorted(_TOKEN_QUOTES.items())
        )
    )
    if _TOKEN_QUOTES
    else None
)
"""A pair of token quote marks around one token, whose two marks read as plain double quotes."""


def plain_quotes(text: str) -> str:
    """Return the text with each typographic quote written as the plain quote it stands for.

    A quote mark is written as its plain quote wherever it stands, and a pair of token quotes as
    plain double quotes when it encloses one token on one line. An apostrophe mark keeps its
    form between two letters or digits, where it is the apostrophe inside a word, and is written as
    its plain quote anywhere else, as the curly apostrophe that closes a value between single curly
    quotes is. Every other character stays,
    so the result has the length of the text and every offset into it is an offset into the text.

    Args:
        text: The text as written.

    Returns:
        The text the rule stages read.
    """
    if text.isascii():
        return text
    read = text.translate(_TRANSLATION)
    if _TOKEN_QUOTED is not None:
        read = _TOKEN_QUOTED.sub(lambda match: f'"{match.group()[1:-1]}"', read)
    if _LONE_APOSTROPHE is not None:
        read = _LONE_APOSTROPHE.sub(lambda match: _APOSTROPHE_QUOTES[match.group()], read)
    return read

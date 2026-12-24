"""Values that stand in for a secret rather than being one, read from the package data.

The inert values ship as `data/inert_values.toml`: whole words, patterns of a whole value, patterns
of filler written in place of a generated value, and the patterns of the stand-ins that may span
tokens because they may hold a character that ends a token. Filler is one ASCII letter or digit in
one case repeated sixteen times or more, alone or after at most three labels of one to ten letters
each ending in `_`, `.` or `-`, or a uuid of one repeated hexadecimal digit in one case;
`is_filler` tests a value against those forms alone. Four of the stand-ins may hold spaces: a name
in angle brackets such as `<your api key>`, a template reference in double braces such as
`{{ secrets.token }}`, a GitHub Actions expression such as `${{ secrets.GITHUB_TOKEN }}`, and a
shell command substitution, also with make's `$$` in front, that holds no parenthesis but those of
a nested `$(NAME)` reference, such as `$(gcloud auth print-access-token)`, which stands for the
command's output. A Python environment lookup such as
`os.environ['DB_PASSWORD']` may hold quotes in its key. `is_inert` tests a value against all of
them; `find_stand_ins` finds the stand-ins of the forms that may span tokens, so the readers of a
value can read such a stand-in whole before they test it. A match that holds no character that
ends a token, as `os.environ[NAME]` with an unquoted key or `<password>`, is one token, and the
readers take it as they take any value of one token (`TextView.stand_ins`).
"""

import re
import tomllib
from collections.abc import Iterator
from importlib.resources import files

__all__ = ['find_stand_ins', 'is_filler', 'is_inert']


def _alternation(patterns: list[str]) -> re.Pattern[str]:
    return re.compile('|'.join(f'(?:{pattern})' for pattern in patterns), re.IGNORECASE)


def _load() -> tuple[frozenset[str], int, re.Pattern[str], re.Pattern[str], re.Pattern[str], re.Pattern[str]]:
    source = (files('secret_redactor') / 'data' / 'inert_values.toml').read_text(encoding='utf-8')
    data = tomllib.loads(source)
    words = frozenset(str(word).casefold() for word in data['words'])
    filler = [str(pattern) for pattern in data['filler_patterns']]
    patterns = [*(str(pattern) for pattern in data['patterns']), *filler]
    hidden = [str(pattern) for pattern in data['spaced_patterns']]
    spaced = [*hidden, *(str(pattern) for pattern in data['substitution_patterns'])]
    return (
        words,
        max(len(word) for word in words),
        _alternation([*patterns, *spaced]),
        _alternation(spaced),
        _alternation(hidden),
        _alternation(filler),
    )


_WORDS, _LONGEST_WORD, _PATTERN, _SPACED_PATTERN, _HIDDEN_PATTERN, _FILLER_PATTERN = _load()
_HIDDEN_GROUPS = _HIDDEN_PATTERN.groups
"""The number of forms that hide their tokens from the candidate scan.

Each pattern holds one group, and only the one of the pattern that matched takes part. In
`_SPACED_PATTERN` the first `_HIDDEN_GROUPS` groups belong to the forms that hide their tokens, the
rest to the command substitution, whose tokens after the first are candidates; `_HIDDEN_PATTERN`
holds the first kind alone."""


def is_inert(text: str, start: int = 0, end: int | None = None) -> bool:
    """Tell whether a value stands in for a secret rather than being one.

    The inert values ship as package data in `data/inert_values.toml`: empty and masked values such
    as `***` and `xxxx`, a value masked in part, among letters, digits and `_ . - + / = :`, that
    holds a run of three or more `*` or a run of `x` with no letter beside it that is eight long or
    more or four long or more beside one of those marks, with at most 8 such characters on either
    side besides the digit or mark that touches a run of `x`, as `abcd****wxyz` or `7f3a...xxxx`,
    `...`, a name in angle brackets, shell and template references such as
    `${...}`, `$VAR`, `{{...}}` and the GitHub Actions expression `${{...}}`, a shell command
    substitution `$(...)` that holds no line break and no parenthesis but those of a nested
    reference `$(NAME)`, `%s` and `%(...)s`, `os.environ[...]`, a JSONPath field path in braces
    such as `{.data.token}` or `{.items[0].metadata.name}` that holds only letters, digits, `_`,
    `.`, `-`, `\\`, `[`, `]` and `*` after its `{.`, filler as `is_filler` reads it, such as
    `0000000000000000`, `test_0000000000000000` or `00000000-0000-0000-0000-000000000000`, each
    shell reference and command substitution also with make's `$$` in front, as in `$$NAME`,
    `$${NAME}` and `$$(...)`, a reference `$(NAME)`, `${NAME}` or `$NAME` followed by a path under
    it, also with make's `$$` in front, as in `$(CONFIG_DIR)/keys/app.pem`, a Windows reference
    `%NAME%`, one word in square brackets, letters of any alphabet joined by single `-`, `_` or
    `.`, such as `[REDACTED]` or `[MASKED]`, a name built on a placeholder word, of letters `a` to
    `z` (with the four letters outside ASCII that fold into them without regard to case: the long
    s U+017F, the Kelvin sign U+212A, the dotless i U+0131 and the capital I with a dot U+0130),
    digits, `_`, `.` and `-` alone, with or without a digit, as `YOUR_PASSWORD`, `your_api_key_123`
    or `example123`, where the word opens the value or follows `_`, `-` or `.`, `your` is followed
    by `_`, `-` or `.`, and `example`, `sample`, `dummy`, `fake` and `placeholder` end the value or
    meet a digit, `_`, `-` or `.`, and the words `changeme`, `null`, `none`, `true` and `false`, all without regard to case.
    A step symbol is inert too, compared in its letter case: one ASCII capital letter followed by
    one or two digits or by a lowercase `x`, as `P2`, `P12` or `Px`; one ASCII capital letter, one
    ASCII lowercase letter and one or two digits, as `Pw1` or `Pq12`; or two ASCII capital letters,
    as `PA` or `PB`. A name in angle brackets, a reference in double braces, with or without a `$`
    in front, and a command substitution may hold spaces, as in `<your api key>`, and the key of `os.environ[...]` may be
    quoted, as in `os.environ['DB_PASSWORD']`, but holds no whitespace.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value; the end of the text when omitted.

    Returns:
        Whether `text[start:end]` is an inert value.
    """
    stop = len(text) if end is None else end
    if stop - start <= _LONGEST_WORD and text[start:stop].casefold() in _WORDS:
        return True
    return _PATTERN.fullmatch(text, start, stop) is not None


def is_filler(text: str, start: int = 0, end: int | None = None) -> bool:
    """Tell whether a value is filler written in place of a generated value.

    Filler is one ASCII letter or digit in one case repeated sixteen times or more, alone or after
    at most three labels, each one to ten ASCII letters in any case followed by `_`, `.` or `-`, as
    in `0000000000000000` or `test_0000000000000000`, or a uuid of one repeated hexadecimal digit,
    `0` to `9` or `a` to `f`, in one case, as in `00000000-0000-0000-0000-000000000000` or
    `ffffffff-ffff-ffff-ffff-ffffffffffff`. A run of fifteen, a run that changes case, a label that
    holds a digit or another character, a letter outside ASCII and a uuid of two different
    characters are no filler. Every filler value is inert.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value; the end of the text when omitted.

    Returns:
        Whether `text[start:end]` is filler.
    """
    return _FILLER_PATTERN.fullmatch(text, start, len(text) if end is None else end) is not None


def find_stand_ins(text: str) -> Iterator[tuple[int, int, int, bool]]:
    """Find the stand-ins of the forms that may span tokens, each on one line.

    The forms are those of two kinds in the inert data: the `spaced_patterns`, a name in angle
    brackets, a reference in double braces, with or without a `$` in front, and a Python
    environment lookup, which hide their tokens from the candidate scan, and the
    `substitution_patterns`, a shell command substitution, with one `$` or make's `$$`, that holds
    no parenthesis but those of a nested `$(NAME)`, whose tokens
    after the first are candidates (`TextView.hiding_stand_in`). Each pattern
    holds one group, around what stands between the brackets, which tells where the closing bracket
    starts. Each line is searched by itself, left to right, and each stand-in closes at the first
    closing bracket its pattern allows. What a command substitution holds is searched again for the
    forms that hide their tokens, so a name in angle brackets inside a command, as in
    `$(curl -u admin:<your password> ...)`, is a stand-in there as it is outside one. No other
    stand-ins overlap: a stand-in of the first kind holds none, and two command substitutions never
    share a character.

    Args:
        text: The text to search.

    Yields:
        The start of each stand-in, the offset just past it, the offset where its closing bracket
        starts and whether it is a command substitution, by start, a command substitution before the
        stand-ins it holds.
    """
    line_start = 0
    while line_start <= len(text):
        line_end = text.find('\n', line_start)
        line_end = len(text) if line_end < 0 else line_end
        for match in _SPACED_PATTERN.finditer(text, line_start, line_end):
            group = _matched_group(match)
            substitution = group > _HIDDEN_GROUPS
            yield match.start(), match.end(), match.end(group), substitution
            if substitution:
                for inner in _HIDDEN_PATTERN.finditer(text, match.start(group), match.end(group)):
                    yield inner.start(), inner.end(), inner.end(_matched_group(inner)), False
        line_start = line_end + 1


def _matched_group(match: re.Match[str]) -> int:
    return next(group for group in range(1, match.re.groups + 1) if match.start(group) >= 0)

"""Values that stand in for a secret rather than being one, read from the package data.

The inert values ship as `data/inert_values.toml`: whole words, patterns of a whole value, patterns
of filler written in place of a generated value, and the patterns of the stand-ins that may span
tokens because they may hold a character that ends a token; the words a kind in another redaction
tool's mark may be made of come from the setting `mark_kind_words` (`InertValues`). Two forms are
read in code, because each is inert only where it stands: a positional format field such as `{0}`
(`_is_positional_field`), not as the value of a parameter of a connection string, and a braced name
such as `{password}` (`_is_braced_name`), inside such a parameter only when it holds the parameter's
name or sits inside it. Filler is one
ASCII letter or digit in one case repeated sixteen times or more, alone or after at most three
labels of one to ten letters each ending in `_`, `.` or `-`, or a uuid of one repeated hexadecimal
digit in one case; `is_filler` tests a value against those forms alone. Five of the stand-ins may
hold spaces: a name in angle brackets such as `<your api key>`, a template reference in double
braces such as `{{ secrets.token }}`, a GitHub Actions expression such as
`${{ secrets.GITHUB_TOKEN }}`, a shell command substitution, also with make's `$$` in front, that
holds no parenthesis but those of a nested `$(NAME)` reference, such as
`$(gcloud auth print-access-token)`, which stands for the command's output, and an ERB tag that
reads an environment variable, such as `<%= ENV['DB_PASSWORD'] %>`, which may hold quotes as well.
A Python environment lookup such as `os.environ['DB_PASSWORD']` may hold quotes in its key.
`InertValues.is_inert` tests a value against all of them; `find_stand_ins` finds the stand-ins of
the forms that may span tokens, so the readers of a value can read such a stand-in whole before
they test it. A match that holds no character that
ends a token, as `os.environ[NAME]` with an unquoted key or `<password>`, is one token, and the
readers take it as they take any value of one token (`TextView.stand_ins`).
"""

import re
import tomllib
from collections.abc import Iterator
from functools import cache
from importlib.resources import files

from secret_redactor.stages._mark_kind_words import DEFAULT_MARK_KIND_WORDS

__all__ = ['DEFAULT_INERT_VALUES', 'InertValues', 'find_stand_ins', 'inert_values', 'is_filler']


def _alternation(patterns: list[str]) -> re.Pattern[str]:
    return re.compile('|'.join(f'(?:{pattern})' for pattern in patterns), re.IGNORECASE)


def _load() -> tuple[frozenset[str], int, list[str], list[str], re.Pattern[str], re.Pattern[str], re.Pattern[str]]:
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
        patterns,
        spaced,
        _alternation(spaced),
        _alternation(hidden),
        _alternation(filler),
    )


_WORDS, _LONGEST_WORD, _PATTERNS, _SPACED, _SPACED_PATTERN, _HIDDEN_PATTERN, _FILLER_PATTERN = _load()
_HIDDEN_GROUPS = _HIDDEN_PATTERN.groups
"""The number of forms that hide their tokens from the candidate scan.

Each pattern holds one group, and only the one of the pattern that matched takes part. In
`_SPACED_PATTERN` the first `_HIDDEN_GROUPS` groups belong to the forms that hide their tokens, the
rest to the command substitution, whose tokens after the first are candidates; `_HIDDEN_PATTERN`
holds the first kind alone."""


def _mark_pattern(words: frozenset[str]) -> str:
    """Return the pattern of another tool's redaction mark whose kind is made of the given words.

    A kind is one to four of the words, joined by single `-`, `_`, `.` or `:`; the mark is `[REDACTED:`
    kind `]`, `<REDACTED:` kind `>`, or a run of two or more `*`, `REDACTED`, optionally `:` and a
    kind, and a run of two or more `*`. With no words, only the mark without a kind is left. The words
    are ordered longest first, then alphabetically, so the pattern text is the same for equal sets.

    Returns:
        The pattern, to be compiled without regard to case.
    """
    if not words:
        return r'\*{2,}redacted\*{2,}'
    word = '(?:' + '|'.join(re.escape(each) for each in sorted(words, key=lambda each: (-len(each), each))) + ')'
    kind = f'{word}(?:[-_.:]{word}){{0,3}}'
    return rf'\[redacted:{kind}\]|<redacted:{kind}>|\*{{2,}}redacted(?::{kind})?\*{{2,}}'


_POSITIONAL_FIELD = re.compile(r'\{(?:\d{1,2})?(?:,\s*-?\d+)?(?::[^{}\s]*)?\}')
"""A positional format field of one or two digits or none, with an optional width and format part."""


def _is_positional_field(text: str, start: int, stop: int) -> bool:
    """Tell whether a value is a positional format field that is not a connection-string parameter.

    A field such as `{0}`, `{1:s}`, `{0,-12}` or `{}` is inert unless it is the value of a parameter
    of a `;`-separated connection string: a `;` and a name that opens with a character other than
    whitespace stand before the `=` that ends right at the value, or a `;` follows its closing brace.
    The name holds no `;`, `=` or line break, so the scan back stops at the nearest of those.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        stop: The offset just past the value.

    Returns:
        Whether `text[start:stop]` is such a field outside a connection-string parameter.
    """
    if _POSITIONAL_FIELD.fullmatch(text, start, stop) is None:
        return False
    if text.startswith(';', stop):
        return False
    if start < 1 or text[start - 1] != '=':
        return True
    index = start - 2
    while index >= 0 and text[index] not in ';=\n':
        index -= 1
    named = 0 <= index < start - 2 and text[index] == ';' and not text[index + 1].isspace()
    return not named


_CODE_MARKS = ',;)]}.:'
"""The marks glued after a value that `InertValues.is_inert_before_marks` sets aside."""
_CODE_MARK = f'[{re.escape(_CODE_MARKS)}]'
_TO_THE_END = re.compile(r'(\]\*)?\\Z\)')
"""The end of a lookahead that reads to the end of the value, after a run of one class or not."""
_PATH_TAIL = r'/[\w.-](?:[\w.-]|/(?=[\w.-]))*/?'
"""The segments of a path under a reference, as the data file writes them."""


def _before_marks(patterns: list[str]) -> re.Pattern[str]:
    """Compile the inert patterns followed by one or more code marks, matched over a whole value.

    A pattern that reads to the end of the value with `\\Z` reads to the end of its inert part there,
    so only code marks may follow that point. A lookahead that reads a run of one character class to
    the end, as the placeholder name's `(?=[a-z0-9_.-]*\\Z)` does, takes the longest run without giving
    any of it back: the value is such a run followed by code marks exactly when its longest run of the
    class is followed by code marks alone, and the lookahead then fails at once on a long run that
    other characters follow. The segments of a path under a reference may end on any of their
    periods, so a lookahead first asks that the longest path there is followed by code marks alone;
    without it, a long run of periods inside the path that other characters follow would be given
    back one period at a time, each time reading the run again. Both keep the test linear.

    Returns:
        The pattern, compiled without regard to case.
    """
    end = f'(?={_CODE_MARK}*+\\Z))'

    def to_the_end(match: re.Match[str]) -> str:
        return (']*+' if match.group(1) else '') + end

    guard = f'(?={_PATH_TAIL.replace(")*/?", ")*+/?")}{_CODE_MARK}*+\\Z)'
    body = _TO_THE_END.sub(to_the_end, '|'.join(f'(?:{pattern})' for pattern in patterns))
    return re.compile(f'(?:{body.replace(_PATH_TAIL, guard + _PATH_TAIL)}){_CODE_MARK}+', re.IGNORECASE)


_BRACED_NAME = re.compile(r'\{([^\W\d]\w*)(?:![rsa])?\}')
"""A single-braced name, such as `{password}` or `{api_key!r}`, as `str.format` and an f-string write a field."""


def _squeezed(name: str) -> str:
    return ''.join(character for character in name.casefold() if character.isalnum())


def _is_braced_name(text: str, start: int, stop: int) -> bool:
    """Tell whether a value is a single-braced name that stands in for a value.

    Outside a parameter of a `;`-separated connection string such a name is a template field. Inside
    one, where the drivers read braces as the quotes of a real value, as in `Pwd={Summer};`, it is
    one only when the name in braces holds the parameter's name or sits inside it, letters and digits
    compared without case, as in `Password={db_password};`; a name with no letter and no digit, as
    an empty one, is no name. A parameter is one that a `;` opens, its name running from that `;` to
    the `=` right before the value, or one that a `;` closes right after the value. The name of a
    parameter that only a `;` closes is read between the nearest `;` or line break before the value
    and the value: it ends at the last `=` there and starts after the `=` before that one, and with
    no `=` there it is all that stands between them. So a name holds nothing of an earlier
    parameter, assignment or line. The scan back for the opening `;` stops at the nearest `;`, `=`
    or line break.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        stop: The offset just past the value.

    Returns:
        Whether `text[start:stop]` is such a name.
    """
    match = _BRACED_NAME.fullmatch(text, start, stop)
    if match is None:
        return False
    opening = -1
    if start >= 1 and text[start - 1] == '=':
        index = start - 2
        while index >= 0 and text[index] not in ';=\n':
            index -= 1
        if index >= 0 and text[index] == ';':
            opening = index
    if opening < 0 and not text.startswith(';', stop):
        return True
    if opening >= 0:
        name = text[opening + 1 : start - 1]
    else:
        begin = text.rfind(';', 0, start) + 1
        begin = max(begin, text.rfind('\n', begin, start) + 1)
        parts = text[begin:start].rsplit('=', 2)
        name = parts[-2] if len(parts) > 1 else parts[0]
    parameter = _squeezed(name)
    field = _squeezed(match.group(1))
    return bool(parameter) and bool(field) and (parameter in field or field in parameter)


class InertValues:
    """The inert-value test, with the mark kinds of one `mark_kind_words` setting."""

    __slots__ = ('_before_marks', '_pattern')

    def __init__(self, mark_kind_words: frozenset[str]) -> None:
        """Compile the test.

        Args:
            mark_kind_words: The checked mark kind words (`mark_kind_words_setting`).
        """
        patterns = [*_PATTERNS, _mark_pattern(mark_kind_words), *_SPACED]
        self._pattern = _alternation(patterns)
        self._before_marks = _before_marks(patterns)

    def is_inert(self, text: str, start: int = 0, end: int | None = None) -> bool:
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
        meet a digit, `_`, `-` or `.`, a PowerShell reference with a scope or a variable drive, as
        `$env:DB_PASSWORD` or `$script:ApiKey`, a cmd reference read with delayed expansion, as
        `!DB_PASSWORD!`, an Azure Resource Manager template expression, as
        `[parameters('adminPassword')]` or `[variables('dbPassword')]`, a Symfony environment variable
        parameter, as `%env(DB_PASSWORD)%`, a Grafana configuration variable, as `$__env{DB_PASSWORD}`,
        `$__file{...}` or `$__vault{...}`, an ERB tag that reads an environment variable and holds
        nothing else, as `<%= ENV['DB_PASSWORD'] %>`, a build-time token between `@` signs that is a
        dotted name of lowercase words or a name in capitals, as `@db.password@` or `@API_KEY@`,
        compared in its letter case, an environment or cache reference `$ENV{NAME}` or
        `$CACHE{NAME}`, an interpolation of one name, as `#{password}`, `#{Octopus.Action.Password}`
        or `#{NAME}#`, a positional format field of one or two digits or none, with an optional width
        and format part, as `{0}`, `{1:s}`, `{0,-12}` or `{}`, unless it is the value of a parameter
        of a `;`-separated connection string, as in `Pwd={1};`, a name in single braces, as `str.format`
        and an f-string write a field, with an optional conversion, as `{password}` or `{api_key!r}`,
        except as the value of such a parameter, where it is inert only when, letters and digits
        compared without case, it holds the parameter's name or sits inside it, as in
        `Password={db_password};`, while `Pwd={Summer};` is a value, another redaction tool's mark, as
        `[REDACTED:password]`, `<redacted:api-key>` or `***REDACTED:token***`, whose kind is one to four
        words of `mark_kind_words` joined by single `-`, `_`, `.` or `:`, and `REDACTED` alone between
        runs of two or more `*`, and the words `changeme`, `null`, `none`, `true`, `false` and
        `redacted`, all without regard to case.
        A step symbol is inert too, compared in its letter case: one ASCII capital letter followed by
        one or two digits or by a lowercase `x`, as `P2`, `P12` or `Px`; one ASCII capital letter, one
        ASCII lowercase letter and one or two digits, as `Pw1` or `Pq12`; or two ASCII capital letters,
        as `PA` or `PB`. A name in angle brackets, a reference in double braces, with or without a `$`
        in front, and a command substitution may hold spaces, as in `<your api key>`, the key of
        `os.environ[...]` may be quoted, as in `os.environ['DB_PASSWORD']`, but holds no whitespace,
        and an ERB tag may hold both, as in `<%= ENV.fetch("DB_PASSWORD", nil) %>`.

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
        return (
            self._pattern.fullmatch(text, start, stop) is not None
            or _is_positional_field(text, start, stop)
            or _is_braced_name(text, start, stop)
        )

    def is_inert_before_marks(self, text: str, start: int, end: int) -> bool:
        """Tell whether a value that ends in a run of code marks is inert once a tail of that run is set aside.

        The marks are `,`, `;`, `)`, `]`, `}`, `.` and `:`. The value is inert this way exactly when
        some cut after its first character has only those marks between it and the end of the value
        and the value up to the cut is inert by `is_inert`, read where it stands, so a stand-in keeps
        its own closer, as `${NAME}` does in `${NAME},`, a value of marks alone is never cut to
        nothing, a positional field right before a `;` stays a value, and a braced name right before
        a `;` is read as the value of the parameter that `;` closes. The cuts are not tried one by
        one: the words are compared on the few cuts short enough, the patterns are matched once with
        the marks after them, and the positional field and the braced name have one cut, after the
        closing brace, so the time stays linear in the length of the value.

        Args:
            text: The text holding the value.
            start: The offset of the value's first character.
            end: The offset just past the value.

        Returns:
            Whether `text[start:end]` is inert without a tail of the run of code marks it ends in.
        """
        run = end
        while run > start and text[run - 1] in _CODE_MARKS:
            run -= 1
        first = max(run, start + 1)
        if first >= end:
            return False
        if any(text[start:cut].casefold() in _WORDS for cut in range(first, min(end - 1, start + _LONGEST_WORD) + 1)):
            return True
        if self._before_marks.fullmatch(text, start, end) is not None:
            return True
        cut = text.find('}', start, end) + 1
        return first <= cut < end and (_is_positional_field(text, start, cut) or _is_braced_name(text, start, cut))


@cache
def inert_values(mark_kind_words: frozenset[str]) -> InertValues:
    """Return the inert-value test of a set of mark kind words, one shared object per distinct set.

    Returns:
        The test, compiled once for each distinct set.
    """
    return InertValues(mark_kind_words)


DEFAULT_INERT_VALUES = inert_values(DEFAULT_MARK_KIND_WORDS)
"""The inert-value test with the built-in mark kind words."""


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
    brackets, a reference in double braces, with or without a `$` in front, a Python environment
    lookup and an ERB tag that reads an environment variable, which hide their tokens from the
    candidate scan, and the `substitution_patterns`, a shell command substitution, with one `$` or
    make's `$$`, that holds no parenthesis but those of a nested `$(NAME)`, whose tokens after the
    first are candidates (`TextView.hiding_stand_in`). Each pattern holds one group, around what
    stands between the brackets, which tells where the closing bracket starts. Each line is searched
    by itself, left to right, and each stand-in closes at the first closing bracket its pattern
    allows. What a command substitution holds is searched again for the forms that hide their
    tokens, so a name in angle brackets inside a command, as in `$(curl -u admin:<your password> ...)`,
    is a stand-in there as it is outside one. No other stand-ins overlap: a stand-in of the first
    kind holds none, and two command substitutions never share a character.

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

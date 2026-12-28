"""The stage that finds a password standing alone, as a credential is handed over in chat or tracker text.

A password handed over with its login is often written with no naming word on its own line: the login
on one line and the password on the next, each alone or in a code span, under a sentence that names
the credentials. `LonePasswords` reports a value of the password shape (`PasswordShapes`) only where
it stands so, which leaves out the paths, routes, calls and markup that share the shape in running
text and code.
"""

import re
from bisect import bisect_right
from collections.abc import Collection

from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages._closed_tokens import ClosedTokens
from secret_redactor.stages._escaped_quotes import reads_escaped_quotes
from secret_redactor.stages._mark_kind_words import DEFAULT_MARK_KIND_WORDS
from secret_redactor.stages._mark_kind_words import mark_kind_words_setting
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._password_shape import mixes_the_classes
from secret_redactor.stages._password_shape import password_spans
from secret_redactor.stages._text import TextView
from secret_redactor.stages._typography import plain_quotes

__all__ = ['LonePasswords']

_STRUCTURAL = frozenset('/\\()[]{}<>')
"""The marks that paths, routes, calls, indexes, types and markup are written with."""

_ACCOUNT_WORDS = (
    'account',
    'accounts',
    'username',
    'user name',
    'sign in',
    'sign-in',
    'log in',
    'log-in',
    'аккаунт',
    'учётная запись',
    'учетная запись',
)
"""Words that name an account besides the pair words and password forms of the naming words."""

_SENTENCE_MARKS = frozenset('.,;:!?')
"""The marks that end a sentence, which may stand glued to a mail address."""

_EMAIL = re.compile(r'[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,}', re.ASCII)
_LOGIN = re.compile(r'[A-Za-z0-9][A-Za-z0-9._@+-]{1,63}', re.ASCII)


class LonePasswords:
    """Finds a value of the password shape that stands alone beside an account, as a handed-over password does.

    The value is one that a `PasswordShapes` stage given this stage's `naming_words`, `min_length`
    and `placeholder` reports. A bare value that fills its line, with no whitespace and no
    backtick in it, is tested as the content of a code span, so a mark at its end stays part of it.
    A value that holds one of `/ \\ ( ) [ ] { } < >` is never reported, and neither is a value that
    is a mail address, alone or followed by one of the sentence marks `.`, `,`, `;`, `:`, `!` and
    `?`.

    The value stands alone: it is the whole content of a code span of single backticks, wherever the
    span stands on its line, or it is alone on its line, bare or as the content of one such span, on a
    line that does not open with three backticks. A value in quotes, or with a quote beside it, never
    fills its span or its line.

    An account stands nearby: the nearest non-blank line above or below is an email address alone,
    bare or as the whole content of one code span, or a login as the whole content of one code span;
    or an account word stands on one of the `reach` lines above the value's line, blank lines
    counted, or on the value's line before the value. The account words are the pair words and the
    password forms of the naming words and `account`, `accounts`, `username`, `user name`, `sign in`,
    `sign-in`, `log in`, `log-in`, `аккаунт`, `учётная запись` and `учетная запись`, matched in any
    case and as whole words. A line that holds a placeholder is no account line, the lines next to a
    value whose line holds a placeholder are not read as account lines, and no account word is read
    in a placeholder, in a token a placeholder borders, or before a placeholder that stands between
    the start of the reach and the value.

    Attributes:
        name: The stage name, `lone-passwords`.
        reach: How many lines above the value's line an account word may stand on.
        mark_kind_words: The words a kind in another redaction tool's mark may be made of, as a frozenset
            of lowercase words.
        placeholder: The placeholder form whose placeholders are hard delimiters.
        naming_words: The naming words whose pair words and password forms are account words.
    """

    name = 'lone-passwords'

    def __init__(
        self,
        *,
        reach: int = 3,
        naming_words: NamingWords | None = None,
        min_length: int = 8,
        mark_kind_words: Collection[str] = DEFAULT_MARK_KIND_WORDS,
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
    ) -> None:
        """Configure the stage.

        Args:
            reach: How many lines above the value's line an account word may stand on, blank lines
                counted.
            naming_words: The naming words whose pair words and password forms are account words,
                also given to `PasswordShapes`; the built-in English and Russian words when omitted.
                Give the stage the words the other rule stages get.
            min_length: The shortest password reported, as `PasswordShapes` reads it.
            mark_kind_words: The words a kind in another redaction tool's mark may be made of, as in
                `[REDACTED:password]`, compared without regard to case; it must be the redactor's
                `mark_kind_words`, and a redactor refuses other ones.
            placeholder: The placeholder form the redactor uses.

        Raises:
            ConfigurationError: When `reach` or `min_length` is below 1, or `mark_kind_words` is a
                single string or a value that cannot be iterated, or holds an entry that is not a word
                of ASCII letters and digits.
        """
        if reach < 1:
            raise ConfigurationError('reach must be at least 1')
        if min_length < 1:
            raise ConfigurationError('min_length must be at least 1')
        self.reach = reach
        self.placeholder = placeholder
        self.mark_kind_words = mark_kind_words_setting(mark_kind_words)
        self.naming_words = words = NamingWords.builtin() if naming_words is None else naming_words
        self._min_length = min_length
        forms = [*words.pairs, *(form for form, kind in words.kinds.items() if kind == 'password'), *_ACCOUNT_WORDS]
        alternatives = '|'.join(re.escape(form) for form in sorted(forms, key=len, reverse=True))
        self._account_word = re.compile(r'(?<!\w)(?:' + alternatives + r')(?!\w)', re.IGNORECASE)
        self._account_word_start = re.compile(r'(?<!\w)(?:' + alternatives + ')', re.IGNORECASE)

    @reads_escaped_quotes
    def detect(self, text: str, /) -> list[Span]:
        """Find the lone passwords in a text.

        The text is read with its typographic quotes as plain ones (`plain_quotes`).

        The lines are read first, and the text is scanned for candidates only when one of them may
        hold a lone password (`_may_hold_a_finding`).

        Args:
            text: The text to search.

        Returns:
            One `password` span per lone password, left to right.
        """
        text = plain_quotes(text)
        lines = _Lines(text)
        if not self._may_hold_a_finding(text, lines):
            return []
        view = TextView(text, self.placeholder, mark_kind_words=self.mark_kind_words)
        closed = ClosedTokens(view)
        found = {(span.start, span.end) for span in password_spans(view, self.naming_words, self._min_length, closed)}
        found |= self._whole_line_values(lines, closed)
        return [
            Span(start, end, Kind.PASSWORD)
            for start, end in sorted(found)
            if _STRUCTURAL.isdisjoint(text[start:end])
            and not _is_mail_address(text, start, end)
            and self._lone(view, closed, lines, start, end)
        ]

    def _may_hold_a_finding(self, text: str, lines: '_Lines') -> bool:
        """Tell whether a line of the text meets what the line of every lone password meets.

        A lone password has the shape and holds no backtick, so it is the stripped text of its line or
        the stripped text between two backticks of it, and that text passes `_may_have_shape`. Its
        account is read here without the placeholders, which only take one away: the nearest
        non-blank line above or below is an account line, or an account word starts on one of the
        `reach` lines above or on the line itself. A text with no such line holds no lone password.

        Returns:
            Whether some line meets both, the shape tested first.
        """
        for index in range(lines.count):
            line = lines.text(index)
            parts = (line, *line.split('`')[1:-1])
            if not any(self._may_have_shape(part.strip()) for part in parts):
                continue
            neighbors = (lines.nearest_nonblank(index, -1), lines.nearest_nonblank(index, 1))
            if any(neighbor is not None and _account_line(lines.text(neighbor)) for neighbor in neighbors):
                return True
            floor = lines.start(max(0, index - self.reach))
            if self._account_word_start.search(text, floor, lines.end(index)) is not None:
                return True
        return False

    def _whole_line_values(self, lines: '_Lines', closed: ClosedTokens) -> set[tuple[int, int]]:
        """Return the bare values that fill a line, read as a code span reads them.

        `PasswordShapes` leaves out one trailing sentence mark before whitespace, so `Abcd1234!` alone
        on its line is tested there as `Abcd1234`, while in a code span the backtick keeps the mark.
        A bare value that fills its line is no sentence: it is tested as the content of a code span,
        through the same candidates (assignments, connection strings, stand-ins), and kept only when
        the whole value is the finding. A line that cannot hold the shape is skipped first.

        Returns:
            The start and end of each such value.
        """
        found = set()
        for index in range(lines.count):
            line = lines.text(index)
            value = line.strip()
            if '`' in value or any(character.isspace() for character in value) or not self._may_have_shape(value):
                continue
            start = lines.start(index) + line.find(value)
            end = start + len(value)
            spans = password_spans(
                TextView(f'`{value}`', self.placeholder, mark_kind_words=self.mark_kind_words),
                self.naming_words,
                self._min_length,
            )
            if any((span.start, span.end) == (1, len(value) + 1) for span in spans) and closed.is_open(start, end):
                found.add((start, end))
        return found

    def _may_have_shape(self, value: str) -> bool:
        """Tell whether a value has what every `PasswordShapes` finding has.

        Returns:
            Whether it has `min_length` characters, all ASCII, with the four character classes.
        """
        return len(value) >= self._min_length and mixes_the_classes(value)

    def _lone(self, view: TextView, closed: ClosedTokens, lines: '_Lines', start: int, end: int) -> bool:
        text = view.text
        index = lines.index(start)
        placed = _whole_code_span(text, start, end) or _alone_on_line(lines.text(index), text[start:end])
        return placed and self._account_near(view, closed, lines, index, start)

    def _account_near(self, view: TextView, closed: ClosedTokens, lines: '_Lines', index: int, start: int) -> bool:
        """Tell whether an account line stands next to the value's line or an account word stands within reach.

        Returns:
            Whether the value has an account nearby.
        """
        if not _holds_placeholder(view, lines, index):
            for step in (-1, 1):
                neighbor = lines.nearest_nonblank(index, step)
                if (
                    neighbor is not None
                    and not _holds_placeholder(view, lines, neighbor)
                    and _account_line(lines.text(neighbor))
                ):
                    return True
        floor = lines.start(max(0, index - self.reach))
        before = bisect_right(view.placeholders, (start, start)) - 1
        if before >= 0:
            floor = max(floor, view.placeholders[before][1])
        words = self._account_word.finditer(view.text, floor, start)
        return any(closed.is_open(match.start(), match.end()) for match in words)


class _Lines:
    """The lines of a text with their offsets; a line ends at `\\n` and at no other character."""

    def __init__(self, text: str) -> None:
        self._text = text
        self._starts = [0, *(match.end() for match in re.finditer('\n', text))]

    @property
    def count(self) -> int:
        return len(self._starts)

    def index(self, offset: int) -> int:
        return bisect_right(self._starts, offset) - 1

    def start(self, index: int) -> int:
        return self._starts[index]

    def end(self, index: int) -> int:
        return self._starts[index + 1] - 1 if index + 1 < len(self._starts) else len(self._text)

    def text(self, index: int) -> str:
        return self._text[self._starts[index] : self.end(index)]

    def nearest_nonblank(self, index: int, step: int) -> int | None:
        """Find the nearest non-blank line before (`step` -1) or after (`step` 1) a line, stopping at the first.

        Returns:
            Its index, or `None` when every line in that direction is blank.
        """
        current = index + step
        while 0 <= current < len(self._starts):
            if self.text(current).strip():
                return current
            current += step
        return None


def _holds_placeholder(view: TextView, lines: _Lines, index: int) -> bool:
    return view.overlaps_placeholder(lines.start(index), lines.end(index))


def _is_mail_address(text: str, start: int, end: int) -> bool:
    """Tell whether a value is a mail address, alone or followed by one sentence mark.

    Returns:
        Whether `_EMAIL` matches the whole value, or all of it but a last character that ends a sentence.
    """
    if _EMAIL.fullmatch(text, start, end):
        return True
    return end - start > 1 and text[end - 1] in _SENTENCE_MARKS and _EMAIL.fullmatch(text, start, end - 1) is not None


def _unspanned(line: str) -> str:
    body = line.strip()
    if len(body) > 2 and body[0] == body[-1] == '`' and body.count('`') == 2:
        return body[1:-1].strip()
    return body


def _whole_code_span(text: str, start: int, end: int) -> bool:
    if start < 1 or end >= len(text) or text[start - 1] != '`' or text[end] != '`':
        return False
    return (start < 2 or text[start - 2] != '`') and (end + 1 >= len(text) or text[end + 1] != '`')


def _alone_on_line(line: str, value: str) -> bool:
    return not line.lstrip().startswith('```') and _unspanned(line) == value


def _account_line(line: str) -> bool:
    body = _unspanned(line)
    if _EMAIL.fullmatch(body):
        return True
    stripped = line.strip()
    spanned = len(stripped) > 2 and stripped[0] == stripped[-1] == '`' and stripped.count('`') == 2
    return spanned and _LOGIN.fullmatch(body) is not None and any(character.isalpha() for character in body)

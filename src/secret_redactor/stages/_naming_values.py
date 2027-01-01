"""The search for the value people write after a naming word or a pair word, wherever it stands.

`NamingValues` finds every value the `Keywords` rule reads after a naming word, such as `password`
or `пароль`, and after a pair word, such as `creds`, together with the word it anchored at. It
applies no rule about placeholders beyond treating them as hard delimiters: a word inside a
placeholder anchors nothing, the search for a value stops at the first placeholder, and a value
never runs into one. `Keywords` reads with the stop at the end of a credential value that holds the
naming word, reads nothing after a naming word that is the last segment of a route before a query
field, and then leaves out what touches a placeholder or stands in a token that a placeholder
closes, while the allowlist reads without that stop and also after such a route segment and keeps
every value out of what it marks, so the allowlist keeps unmarked every value `Keywords` reads and
more.
"""

import re
from bisect import bisect_left
from collections.abc import Iterable
from dataclasses import dataclass

from secret_redactor._intervals import Interval
from secret_redactor._intervals import intersect
from secret_redactor._types import Kind
from secret_redactor.stages._assignments import assigned_value
from secret_redactor.stages._assignments import glued_name
from secret_redactor.stages._assignments import option_inner_name
from secret_redactor.stages._credential_values import CredentialValues
from secret_redactor.stages._field_pairs import field_pairs
from secret_redactor.stages._harmless import image_reference
from secret_redactor.stages._harmless import pinned_hash_values
from secret_redactor.stages._inert_tokens import inert_token_end
from secret_redactor.stages._key_values_left import LeftKeyValues
from secret_redactor.stages._key_values_left import is_key_form
from secret_redactor.stages._marks import bracket_closer_end
from secret_redactor.stages._marks import named_value_ends
from secret_redactor.stages._marks import strip_trailing_marks
from secret_redactor.stages._marks import trailing_mark_end
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._next_field import is_hex
from secret_redactor.stages._next_field import is_symbol
from secret_redactor.stages._next_field import opens_next_field
from secret_redactor.stages._paths import is_bracketed_path
from secret_redactor.stages._paths import is_drive_path_before_line_reference
from secret_redactor.stages._paths import is_path
from secret_redactor.stages._text import TextView
from secret_redactor.stages._typography import APOSTROPHES
from secret_redactor.stages._typography import SENTENCE_MARKS as TYPOGRAPHIC_SENTENCE_MARKS
from secret_redactor.stages._value_shapes import has_value_shape
from secret_redactor.stages._written_forms import WrittenForms

__all__ = ['DEFAULT_MAX_GAP', 'DEFAULT_MIN_LENGTH', 'NamingValue', 'NamingValues', 'words_matcher']

DEFAULT_MAX_GAP = 40
"""How far after a naming word a value may start, unless a caller sets another reach."""
DEFAULT_MIN_LENGTH = 8
"""The shortest value read after a naming word, unless a caller sets another length."""

_QUOTES = '`"\''
_LABEL_REACH = 40
"""How far before a quoted value a label word and the blanks after it may start."""
_BLANKS = ' \t'
_PAIR_USER = re.compile(r'[^\s`"\':/]+(?::(?!//)(?=\S)|[ \t]+/[ \t]+)')
"""A user name followed by the separator before its password: a `:` glued to both, or a `/` between blanks.

A `:` followed by `//` ends a URL scheme, not a user name.
"""

_START_TAG = re.compile(
    r'<[A-Za-z][A-Za-z0-9-]*'
    r'(?:[ \t]{1,8}[A-Za-z_:][-A-Za-z0-9_:.]{0,60}'
    r'(?:[ \t]{0,8}=[ \t]{0,8}(?:"[^"\n]{0,500}"|\'[^\'\n]{0,500}\'|[^\s"\'=<>`]{1,500}))?)*'
    r'[ \t]*/?>'
)
"""An HTML start tag on one line: `<`, a tag name, attributes with quoted, unquoted or no values, and `>` or `/>`.

An attribute value is read up to 500 characters, a name up to 61, and up to 8 blanks around each part.
"""

_OPENING_MARKS = '([{<*_~'
"""The openers and Markdown emphasis marks set aside at the start of a token before its core is judged."""
_CLOSING_MARKS = '.,;:!?)]}>*_~' + ''.join(sorted(TYPOGRAPHIC_SENTENCE_MARKS))
"""The sentence marks, the ellipsis character among them, closers and Markdown emphasis marks set aside at the end of a token.

They are set aside before the core of the token is judged.
"""
_WORD = re.compile(r'[^\W\d_](?:[-_.' + re.escape(''.join(sorted(APOSTROPHES))) + r']?[^\W\d_])*')
"""Letters joined by `-`, `_`, `.` or an apostrophe mark, as the curly apostrophe joins them in a word such as shouldn't.

Unicode letters, so a word in any alphabet is a word.
"""
_TRACKER_KEY = re.compile(r'[A-Z][A-Z0-9_]+-[0-9]+', re.ASCII)
"""An issue-tracker reference: an uppercase project key, a hyphen and a number, as in `OPS-1234`."""
_VERSION_TAG = re.compile(r'v?[0-9]+\.[0-9][0-9.]*(?:[a-z0-9.-]*|[A-Z0-9.-]*)', re.ASCII)
"""A version tag: an optional `v`, digits, a dot and more digits and dots, then digits, `.`, `-` and letters of one case."""
_IMAGE_OPENERS = frozenset(' \t\r\n`"\'=([{<,')
"""The characters after which an image reference starts."""


def _is_image_tag(text: str, word: Interval, colon: int) -> bool:
    """Tell whether a `:` separates an image reference whose name holds a naming word from a version tag.

    The reference runs from the character after the nearest opener before the `:` (`_IMAGE_OPENERS`),
    or from the start of the text, to the first whitespace, backtick or quote after it, without the
    sentence marks, closers and emphasis marks at its end. It is an image reference (`image_reference`)
    whose tag starts right after this `:`, a part of its name holds the naming word and more than the
    word, as `token-service` holds `token` and `secrets.example.com` holds `secrets`, and the tag is a
    version (`_VERSION_TAG`), as in `registry.example.com/team/token-service:v0.10.2-ubi`.

    Returns:
        Whether the `:` separates such a reference from its version tag.
    """
    start = colon
    while start > 0 and text[start - 1] not in _IMAGE_OPENERS:
        start -= 1
    end = colon + 1
    while end < len(text) and not text[end].isspace() and text[end] not in _QUOTES:
        end += 1
    while end > colon + 1 and text[end - 1] in _CLOSING_MARKS:
        end -= 1
    reference = image_reference(text, start, end)
    if reference is None or reference.tag is None or reference.tag[0] != colon + 1:
        return False
    holding = [part for part in reference.parts if part[0] <= word[0] and word[1] <= part[1]]
    return holding not in ([], [word]) and _VERSION_TAG.fullmatch(text, *reference.tag) is not None


@dataclass(frozen=True, slots=True)
class NamingValue:
    """A value read after a naming word or a pair word.

    Attributes:
        start: The offset of the value's first character.
        end: The offset just past the value.
        kind: The kind the word names; `password` after a pair word.
        word: The naming word or pair word the value was read after.
    """

    start: int
    end: int
    kind: str
    word: Interval


def _ordered(words: Iterable[str]) -> list[str]:
    """Order words longest first, so a form is tried before every shorter form it begins with.

    Returns:
        The words, longest first and alphabetically among equal lengths.
    """
    return sorted(words, key=lambda word: (-len(word), word))


def words_matcher(words: Iterable[str], *, capture: bool = False) -> re.Pattern[str] | None:
    """Compile a matcher of whole words: a literal alternation, longest first, between Unicode word boundaries.

    With `capture`, each word is a group of its own, numbered in the order `_ordered` gives, so a match
    tells which word it is without reading the matched text, whose letters case-insensitive matching
    may have taken from other alphabets, as it takes the dotted capital I for `i`.

    Returns:
        The matcher, or `None` when there are no words.
    """
    ordered = _ordered(words)
    if not ordered:
        return None
    template = '({})' if capture else '{}'
    alternation = '|'.join(template.format(re.escape(word)) for word in ordered)
    return re.compile(r'(?<!\w)(?:' + alternation + r')(?!\w)', re.IGNORECASE)


def _label_matcher(words: Iterable[str]) -> re.Pattern[str] | None:
    """Compile a matcher of a label word that one or more blanks or tabs follow up to the end of the searched stretch.

    Returns:
        The matcher, or `None` when there are no words.
    """
    ordered = _ordered(words)
    if not ordered:
        return None
    alternation = '|'.join(re.escape(word) for word in ordered)
    return re.compile(r'(?<![\w-])(?:' + alternation + r')[ \t]+\Z', re.IGNORECASE)


def _is_no_value(text: str, start: int, end: int) -> bool:
    """Tell whether a token is no value by its core: a word or a tracker reference inside punctuation.

    The core is the token without its leading openers and emphasis marks and its trailing sentence
    marks, closers and emphasis marks, because punctuation around a word never makes the word a
    value.

    Returns:
        Whether the core is empty, made only of letters joined by `-`, `_` or `.`, or a tracker key.
    """
    while start < end and text[start] in _OPENING_MARKS:
        start += 1
    while end > start and text[end - 1] in _CLOSING_MARKS:
        end -= 1
    return start == end or any(pattern.fullmatch(text, start, end) is not None for pattern in (_WORD, _TRACKER_KEY))


_CHART_REFERENCE = re.compile(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?', re.ASCII)
"""A chart reference: a repository name and a chart name joined by one `/`, each lowercase ASCII letters, digits and `-`."""
_HELM_COMMAND = re.compile(
    r'(?<![\w./-])helm[ \t]+(?:install|upgrade|template|pull|fetch|show|inspect)(?![\w-])[^;|&\n]*\Z',
    re.ASCII,
)
"""A Helm command that takes a chart, up to the end of the searched stretch, with no `;`, `|`, `&` or line feed after it.

`helm` must not follow a word character, `.`, `/` or `-`, so a Helm binary called by its path, as
`/usr/local/bin/helm`, gives no such command.
"""


def _is_chart_reference(text: str, start: int, end: int) -> bool:
    """Tell whether a token is a chart reference inside a Helm command that takes a chart.

    The token, without the sentence marks, closers and emphasis marks at its end, is a chart
    reference (`_CHART_REFERENCE`), and a Helm command that takes a chart stands before it on its
    line (`_HELM_COMMAND`), as in `helm install my-secret example-repo/app-chart`.

    Returns:
        Whether the token is such a chart reference.
    """
    while end > start and text[end - 1] in _CLOSING_MARKS:
        end -= 1
    if _CHART_REFERENCE.fullmatch(text, start, end) is None:
        return False
    line_start = text.rfind('\n', 0, start) + 1
    return _HELM_COMMAND.search(text[line_start:start]) is not None


def _is_path_value(view: TextView, start: int) -> bool:
    """Tell whether the value from an offset is a path as a whole, read without its sentence tail.

    The value runs to the shared value end and is read without the punctuation a sentence puts
    after it, one unbalanced closer and one sentence mark in either order, before whitespace or the
    end of the text (`strip_trailing_marks`), as in `C:\\Users\\me\\db.txt,` and
    `(C:\\secrets\\db.txt).` before a space. A value that a closing quote or backtick ends keeps
    that punctuation and is judged with it. A path is a path by `is_path`, or a Windows drive path
    that one line reference ends (`is_drive_path_before_line_reference`), as a stack frame prints
    it in `C:\\src\\App\\Auth.cs:line 57`, `C:\\src\\app\\auth.js:57` and
    `(C:\\src\\app\\auth.js:57:12)`: the drive colon of such a value splits nothing, while a `:`
    after the drive colon that starts no line reference ending the value, as in
    `C:\\app\\app.conf:12:password=...`, makes it no path.

    Returns:
        Whether the value without that tail is a path.
    """
    text = view.text
    end = strip_trailing_marks(text, start, view.value_end(start))
    return is_path(text, start, end) or is_drive_path_before_line_reference(text, start, end)


def _is_drive_colon(view: TextView, at: int) -> bool:
    """Tell whether the `:` at an offset is the drive colon of a Windows path that starts a value, as in `C:\\Users\\me`.

    Returns:
        Whether one letter that starts its token, at the start of the text or after whitespace, a
        quote or a backtick, with only openers and emphasis marks before it in the token, as in
        `(C:\\secrets\\db.txt)`, stands before the `:`, and the value from that letter is a path as
        a whole or a drive path that one line reference ends (`_is_path_value`), as in
        `C:\\src\\App\\Auth.cs:line 57`.
    """
    text = view.text
    start = at - 1
    if start < 0 or text[at] != ':':
        return False
    opener = start
    while opener > 0 and text[opener - 1] in _OPENING_MARKS:
        opener -= 1
    if opener > 0 and not (text[opener - 1].isspace() or text[opener - 1] in _QUOTES):
        return False
    return _is_path_value(view, start)


_QUERY_FIELD = re.compile(r'\?[^\s=&#?`"\']+=')
"""A `?` and the name of a query's first field with its `=`, as `?limit=` is."""


def _is_route_segment_before_query(text: str, start: int, end: int) -> bool:
    """Tell whether a naming word is the last segment of a route, right before a query field.

    Returns:
        Whether a `/` stands right before the word and a query field, a `?`, a field name and its
        `=`, right after it.
    """
    return start > 0 and text[start - 1] == '/' and _QUERY_FIELD.match(text, end) is not None


_KEY_FORM = 'key'
"""The bare naming-word form that a word of the naming words' `keys` right before it makes name no secret."""
_KEY_WORD_JOINS = ' -.'
"""The joins between such a word and the bare `key`: one blank, as the naming-word files write a form of
two words, and the `-` and `.` that split a setting name into components."""


def _follows_key_word(text: str, start: int, key_words: frozenset[str], longest: int) -> bool:
    """Tell whether a word of the naming words' `keys` stands right before an offset, joined to it by one mark.

    Args:
        text: The text.
        start: The offset of the bare naming word `key`.
        key_words: The words of `keys`, lowercased.
        longest: The length of the longest of them.

    Returns:
        Whether one blank, `-` or `.` stands right before the offset and a whole word, lowercased one
        of `key_words`, right before that mark.
    """
    if start < 2 or text[start - 1] not in _KEY_WORD_JOINS:
        return False
    end = start - 1
    begin = end
    while begin > 0 and end - begin <= longest and (text[begin - 1].isalnum() or text[begin - 1] == '_'):
        begin -= 1
    return text[begin:end].lower() in key_words


def _skip_blanks(text: str, position: int) -> int:
    while position < len(text) and text[position] in _BLANKS:
        position += 1
    return position


def _separator_length(text: str, position: int) -> int:
    """Return the length of the value separator at an offset: `:`, `:=`, `=`, `—` or a `-` between blanks.

    Returns:
        The separator's length, or 0 when none stands there.
    """
    character = text[position]
    if character == ':':
        return 2 if text.startswith('=', position + 1) else 1
    if character in '=—':
        return 1
    blank_before = position > 0 and text[position - 1] in _BLANKS
    if character == '-' and blank_before and text[position + 1 : position + 2] in {' ', '\t'}:
        return 1
    return 0


_GAP_WORD = re.compile(r'[^\W\d_]+')
"""A run of letters: a word between a quoted label and the value read after it, and a word of a connector."""


def _names_its_label(
    forms: WrittenForms, connector_parts: frozenset[str], text: str, word: tuple[int, int], slot: tuple[int, int]
) -> bool:
    """Tell whether a naming word names the quoted interface label it stands in rather than the value read after it.

    The word stands inside such a label (`WrittenForms.quoted_label_closer`), and the value read
    after it holds a whitespace character, as the next label of `"Reset password" -> "Send reset link"`
    does, or follows the label after other words: a run of letters between the closing quote and the
    value that is no word of a connector, as `then` in `Enter "Password login" then "..."` and
    `id` in `placeholder="Enter your password" id="..."`. A value of one token after the label with
    nothing but marks, digits, blanks and connector words between, as in
    ``the `admin password` is `...` `` and `"db password" set to "..."`, is still read; each run of
    letters of a connector counts as a word of its own, so `set` alone counts for `set to`.

    Args:
        forms: The written forms of the stage, with its label words and bounds.
        connector_parts: The runs of letters of the stage's connectors, casefolded: each word of a
            connector of several words on its own, and each part of a word written with a mark or
            a digit inside.
        text: The scanned text.
        word: The span of the naming word.
        slot: The span of the value read after it.

    Returns:
        Whether the value is left unread.
    """
    if any(character.isspace() for character in text[slot[0] : slot[1]]):
        return forms.quoted_label_closer(text, *word) >= 0
    if not any(quote in text[word[1] : slot[0]] for quote in _QUOTES):
        return False
    closer = forms.quoted_label_closer(text, *word)
    return closer >= 0 and any(gap.casefold() not in connector_parts for gap in _GAP_WORD.findall(text, closer + 1, slot[0]))


class NamingValues:
    """Reads the value that follows each naming word and pair word of a text, on the same line.

    A naming word matches only as a whole word, without regard to case, and never inside a
    placeholder or a stand-in that hides its tokens (`TextView.hiding_stand_in`), which reads as
    one inert value: `<your password here>` holds no naming word. A naming word that is the first
    field of a pair of fields (`field_pairs`), as `key` in `Key=Env,Value=...`, names nothing: the
    value is the pair's, read under its first value. When the search is asked to leave
    route queries alone (`find` given `route_queries=False`), a naming word with a `/` right before
    it and a query field, a `?`, a field name and its `=`, right after it names nothing, as `tokens`
    in `/api/v1/tokens?limit=20&offset=40`. When the search is asked to stop at
    a credential value (`find` given a `min_repeat_length`), a naming word inside a credential value
    names nothing past the end of that value: the search for its value ends there. A credential value
    is the value of a credential position (`credential_positions`), whatever its length, whether a
    rule reports it or it is a stand-in, as `secret` in `X-API-Key: my-secret` or `token` in
    `Authorization: Bearer {{token}}`, where the position already names the value the word is part
    of; and it is every other occurrence in the same text of the exact text of such a value that the
    redactor replaces as a copy of that value with the given `min_repeat_length` once a rule reports
    the value alone: no stand-in, at least that long, no letter or digit touching it but the letter
    of a one-letter option, as in `-pVALUE`, overlapping no placeholder, as `secret` in
    `{"value": "ab12-secret-9x"}` after `X-API-Key: ab12-secret-9x` (`CredentialValues`), while a
    value that stands under its own name at one of its credential positions, as in
    `X-Api-Key: X-Api-Key`, has such a copy only right after a one-letter option; it counts
    also where the value is replaced only as part of a longer finding, where the redactor replaces the
    occurrence too when a stage reports the value alone inside that finding and its first and last
    characters are letters or digits, and otherwise leaves it as written. Such an occurrence counts
    only for a value that, read alone, holds a naming word beside another character, and it holds a
    naming word only with another character beside the word, so after `X-API-Key: passphrase` the
    word `passphrase` elsewhere in the text keeps its reading. Where several credential values hold
    the word, the search ends at the one that ends last. So the next
    backticked value in `` `X-API-Key: my-secret`, `Content-Type: application/json` `` is not
    read. Inside a command substitution a naming word or a pair word is read as in any other text.
    Within `max_gap` characters after it, on the same line and before the next placeholder, the
    search looks for a value in three forms: a quoted or backticked value; a value after `:`, `=`,
    `—` or ` - `, optionally quoted, which ends before a sentence tail when spaces or tabs and more
    text follow the tail directly on its line, unless it is assigned with `=` or `:=` (`named_value_ends`); and the unquoted
    token right after the naming word, or right after a connector word that follows it, with one
    trailing sentence mark or unbalanced closer stripped before whitespace or the end of the text,
    unless the token without it is shorter than `min_length`: then the character stays, so a value
    one character short of `min_length` is read with the mark after it. Words may stand between the
    naming word and a value of the first two forms, and such a value shorter than `min_length` is no
    candidate. After a form of the naming words' `commands`, a naming word that is also the name of
    a shell command, as `pwd` and `passwd` are, a quoted value that holds a blank or a tab is read
    only right after the form: between them may stand the form's own closing backtick, blanks, one
    table cell bar `|`, one connector word or a hash rocket `=>`; the first other such quoted value
    ends the search with nothing, while a one-token quoted value before it is read wherever it
    stands. After a short own value of letters and digits glued to a separator glued to the
    naming word, where the next named field of a list starts right after it (`opens_next_field`),
    only a later value of hexadecimal digits alone that holds a digit is read (`is_hex`), and the
    first later value of `min_length` or more of any other form ends the search with nothing. A
    quoted value right after a label word, such as `username` or `login`, with one or more blanks
    between, is the label's and no candidate either. The bare naming word `key` names nothing
    where a word of the naming words' `keys` stands right before it, in any case and joined to it
    by one blank, `-` or `.` (`_follows_key_word`), as `public` in `public key: ...` and `foreign`
    in `foreign.key: ...`; a word further away, as `public` in `public api key: ...`, does not
    count. A value slot after a form that names a secret only through `key`, as `key` and `api key` do
    (`is_key_form`), is left when its value is a key notation or a type word of the naming words'
    `types` (`LeftKeyValues`), as `ctrl+shift+p` and `string;` are. A naming word inside a quoted interface label
    (`WrittenForms.quoted_label_closer`) names the label: the value read after it is dropped when
    it holds whitespace, as the next label of `"Reset password" -> "Send reset link"`, or when a
    word that is no connector word stands between the label's closing quote and the value, as
    `then` in `Enter "Password login" then "..."` (`_names_its_label`). A token of the third form is a
    candidate only when it
    has the shape of a secret (`has_value_shape`), because the word after a naming word is
    usually the next word of the sentence; only its part before `](` is judged, and a word or a
    tracker key such as `OPS-1234` is no candidate, judged by its core without the punctuation
    around it; the core sets the ellipsis character aside as a trailing sentence mark, and letters
    joined by the curly apostrophe are a word. Neither is a lowercase `repo/chart` inside a Helm command that takes a chart
    (`_is_chart_reference`). The shape test reads the token with its leading openers, but a token
    in brackets whose inside is a path or a relative path to a file written as words
    (`is_bracketed_path`), as in `(~/.config/gh/hosts.yml)` or `(keys/deploy.pem)`, is never read:
    it is the value slot with nothing to read where the token as written would have been the value,
    and otherwise no candidate. A token of the third form that is no candidate does not end the
    search. The earliest candidate is the value slot: it is read when it
    has the shape of a secret, and otherwise the occurrence gives nothing. A `:` that separates an
    image reference whose name holds the naming word, in a part that holds more than the word, from a
    version tag gives no value, and the occurrence gives nothing (`_is_image_tag`), as in
    `registry.example.com/team/token-service:v0.10.2-ubi`. After a pair word, such
    as `creds` or `login`, the password of `USER:PASSWORD` or `USER / PASSWORD` is read when it has
    the shape of a secret; a pair word that a `-` and a character other than a blank follow, as in
    `login-service:0.0.1-SNAPSHOT`, is part of a hyphenated name and reads no pair, while a `-`
    that a blank precedes or follows is a separator; a value that is a path as a whole (`is_path`), such as
    `C:\\Users\\me\\.aws\\credentials`, is no such pair, so its drive colon never splits it into a
    user and a password. The drive colon of a path that stands later in the text, after a word that
    is no connector, is no separator either. A path keeps these readings inside brackets and before
    the punctuation a sentence puts after it at the end of a token that whitespace or the end of
    the text follows (`_is_path_value`), as in `(C:\\secrets\\db.txt).`.
    A Windows drive path that one line reference ends, as a stack frame prints it in
    `C:\\src\\App\\Auth.cs:line 57` or `C:\\src\\app\\auth.js:57:12`, keeps it too
    (`is_drive_path_before_line_reference`), in both readings of a drive colon: after a separator
    and after a pair word.

    Attributes:
        naming_words: The naming words, pair words, connector words and label words.
        max_gap: How far after a naming word a value may start.
        min_length: The shortest value read.
        forms: The written forms the value-shape test rejects, with the label words and bounds of
            the stage that reads.
    """

    def __init__(self, naming_words: NamingWords, *, max_gap: int, min_length: int, forms: WrittenForms) -> None:
        """Compile the word matchers.

        Args:
            naming_words: The naming words, pair words, connector words and label words.
            max_gap: How many characters after a naming word a value may start.
            min_length: The shortest value read.
            forms: The written forms the value-shape test rejects (`has_value_shape`).
        """
        self.naming_words = naming_words
        self.max_gap = max_gap
        self.min_length = min_length
        self.forms = forms
        self._naming = words_matcher(naming_words.kinds, capture=True)
        self._naming_kinds = [naming_words.kinds[form] for form in _ordered(naming_words.kinds)]
        self._key_forms = [is_key_form(form) for form in _ordered(naming_words.kinds)]
        self._bare_keys = [form == _KEY_FORM for form in _ordered(naming_words.kinds)]
        self._key_words = naming_words.keys
        self._longest_key_word = max((len(word) for word in naming_words.keys), default=0)
        self._left = LeftKeyValues(naming_words.types)
        self._pairs = words_matcher(naming_words.pairs)
        self._connectors = words_matcher(naming_words.connectors)
        self._connector_parts = frozenset(
            part.casefold() for connector in naming_words.connectors for part in _GAP_WORD.findall(connector)
        )
        self._labels = _label_matcher(naming_words.labels)
        self._command_forms = [form in naming_words.commands for form in _ordered(naming_words.kinds)]

    def find(self, view: TextView, *, min_repeat_length: int | None = None, route_queries: bool = True) -> list[NamingValue]:
        """Read the values after the naming words and pair words of a scanned text.

        A value slot after a naming word that is the hash a `kubeadm join` command pins after
        `--discovery-token-ca-cert-hash`, with any sentence marks after it (`pinned_hash_values`),
        is left out, after whichever naming word; a longer slot that holds the hash is read as
        before, and a pair word keeps its reading.

        Args:
            view: The scanned text.
            min_repeat_length: The shortest other occurrence of a credential value that counts; when
                given, the search after a naming word inside a credential value ends at the end of
                that value. Without it, no credential value stops the search.
            route_queries: Whether to read the query after a naming word that is the last segment of
                a route. With `False`, a naming word with a `/` right before it and a query field, a
                `?`, a field name and its `=`, right after it names nothing; the default reads every
                naming word.

        Returns:
            One value per word it was read after, in the order of the words, naming words first.
        """
        text = view.text
        values: list[NamingValue] = []
        credentials: CredentialValues | None = None
        pinned = pinned_hash_values(text)
        heads = {pair.head for pair in field_pairs(view, self.naming_words.fields)}
        for match in self._naming.finditer(text) if self._naming else ():
            if match.span() in heads:
                continue
            if view.overlaps_placeholder(*match.span()) or view.hiding_stand_in(match.start()) is not None:
                continue
            if not route_queries and _is_route_segment_before_query(text, *match.span()):
                continue
            if self._bare_keys[(match.lastindex or 1) - 1] and _follows_key_word(
                text, match.start(), self._key_words, self._longest_key_word
            ):
                continue
            bound = None
            if min_repeat_length is not None:
                if credentials is None:
                    credentials = CredentialValues(view, match.re, min_repeat_length=min_repeat_length)
                bound = credentials.bound(*match.span())
            adjacent = self._command_forms[(match.lastindex or 1) - 1]
            slot = self._value_slot(view, match.span(), bound, adjacent=adjacent)
            if slot is not None and _names_its_label(self.forms, self._connector_parts, text, match.span(), slot):
                continue
            if slot is not None and self._key_forms[(match.lastindex or 1) - 1] and self._left.leaves(text, *slot):
                continue
            if slot is not None and intersect(slot, pinned) != [slot]:
                values.append(NamingValue(*slot, self._naming_kinds[(match.lastindex or 1) - 1], match.span()))
        for match in self._pairs.finditer(text) if self._pairs else ():
            if view.overlaps_placeholder(*match.span()) or view.hiding_stand_in(match.start()) is not None:
                continue
            value = self._pair_value(view, match.end())
            if value is not None:
                values.append(NamingValue(*value, Kind.PASSWORD, match.span()))
        return values

    def _window_end(self, view: TextView, position: int) -> int:
        text = view.text
        line_end = text.find('\n', position)
        end = min(position + self.max_gap + 1, len(text) if line_end < 0 else line_end)
        index = bisect_left(view.placeholders, (position, position))
        return min(end, view.placeholders[index][0]) if index < len(view.placeholders) else end

    def _value_slot(self, view: TextView, word: Interval, bound: int | None, *, adjacent: bool = False) -> Interval | None:
        position = word[1]
        limit = self._window_end(view, position)
        if bound is not None:
            limit = min(limit, bound)
        start = self._token_start(view, position, limit)
        if start is not None:
            direct = self._direct_value(view, start)
            if direct is not None:
                return direct if direct[0] < direct[1] else None
        inert_end = None if start is None else inert_token_end(view, start, min_length=self.min_length)
        return self._delimited_value(view, word, limit, position if inert_end is None else inert_end, adjacent=adjacent)

    def _token_start(self, view: TextView, position: int, limit: int) -> int | None:
        """Return where the unquoted token right after a naming word or its connector starts.

        The token is the one `_direct_value` judges: one or more blanks after the word, then
        optionally a connector word and one or more blanks after it, all before `limit`. There is
        none when no blank follows the word or the connector, the limit is reached, or a quote or a
        separator (`_separator_length`) stands at the start.
        """
        text = view.text
        start = _skip_blanks(text, position)
        if start == position or start >= limit:
            return None
        connector = self._connectors.match(text, start, limit) if self._connectors else None
        if connector is not None:
            after = _skip_blanks(text, connector.end())
            if after == connector.end() or after >= limit:
                return None
            start = after
        if text[start] in _QUOTES or _separator_length(text, start):
            return None
        return start

    def _direct_value(self, view: TextView, start: int) -> Interval | None:
        """Return the unquoted token that starts at `start`, when it is a candidate.

        The token starts where `_token_start` says, right after a naming word or its connector.
        The token ends where an unquoted value ends (`TextView.value_end`), so before a `;` at which
        a parameter name of several words starts. A token holding Markdown link syntax `](` is the
        end of a link label glued to its target, so only the part before `](` is judged. That part is
        no candidate when its core is a word or a tracker key (`_is_no_value`) or it is a chart
        reference in a Helm command (`_is_chart_reference`), and otherwise when it
        has no shape of a secret, judged with its leading openers. A token in brackets whose inside
        is a path or a relative path to a file written as words (`is_bracketed_path`), as in the prompt
        `save the key (/home/me/.ssh/id_rsa): my_key`, is never a value: where the token as written
        would have been the value, the empty interval at its start marks the value slot with
        nothing to read, and otherwise, as for `(/tmp)` in `password (/tmp): ...`, it is no
        candidate and the search goes on.
        """
        text = view.text
        value_end = view.value_end(start)
        link = text.find('](', start, value_end)
        if link >= 0:
            value_end = link
        if _is_no_value(text, start, value_end) or _is_chart_reference(text, start, value_end):
            return None
        end = trailing_mark_end(text, start, value_end, min_length=self.min_length)
        if is_bracketed_path(text, start, value_end):
            return (start, start) if self._checked(view, start, end) is not None else None
        return self._checked(view, start, end)

    def _delimited_value(
        self, view: TextView, word: Interval, limit: int, scan_from: int, *, adjacent: bool = False
    ) -> Interval | None:
        """Return the earliest quoted value or value after a separator, when it has the shape of a secret.

        A separator or quote inside a URL, a Markdown link target or a stand-in that spans tokens
        (`TextView.stand_in_end`) counts for nothing, except inside the command substitution that
        holds the naming word, up to its closing bracket (`TextView.substitution_closer`), nor
        does the drive colon of a Windows path that is a value as a whole or that one line
        reference ends (`_is_drive_colon`), and a value after a separator takes the
        connection-string value end when the name of the assignment, the word glued to the
        separator (`glued_name`), is a connection-string parameter (`assigned_value`): after
        `access token`, that word is `token`, never the naming phrase as a whole, and after
        `--password` it is `password`, the name of an option, whose value takes the shared value
        end, as no connection-string parameter's does. Either end is read without the closer and
        the comma of a bracket that opened before the value on its line (`bracket_closer_end`).
        When the separator is the `=` of a command-line option whose value opens with an inner name
        that names a secret, ends in a plain ending or ends in a key word and `key` of the built-in
        naming words (`option_inner_name`), as in `--from-literal=password=...`,
        `--from-literal=nextToken=...` and `--from-literal=public_key=...`,
        the name of the assignment is that inner name and the value starts after its `=`; any other
        inner name leaves the value after the option's `=` as it is.
        The shape test reads a value after a
        separator as written, an opening bracket included, but a value of at least `min_length`
        characters in brackets whose inside is a path or a relative path to a file written as words
        (`is_bracketed_path`), bare, quoted or backticked, as in `token: (/etc/app/token.txt).` or
        `token: (keys/deploy.pem)`, is the value slot with nothing to read;
        only its inert clause reads the value without its sentence tail, and the value ends before
        that tail when spaces or tabs and more text follow it directly on its line, except a value
        assigned with `=` or `:=`, which keeps its tail for both (`named_value_ends`). An HTML
        start tag that stands after the naming word (`_START_TAG`) is passed over whole, its
        quotes and its `=` included, so the `style` value of
        `| Token | <span style="color: #1a7f37">` is no value of `Token`; a naming word inside a tag,
        as in `<input name="password" value="...">`, still names the value after it there, unless it
        is the first field of a pair of fields, as `key` in `<add key="Main" value="..." />`. A quoted
        or backticked value right after a label word of the naming words, such as `username` in
        ``token `...`, username `...` ``, with one or more blanks or tabs and nothing else between,
        is the label's: it is passed over, and the search goes on within the same reach. The `:`
        between an image reference that holds the naming word and its version tag (`_is_image_tag`)
        gives no value, so the occurrence yields nothing.

        After a value shorter than `min_length`, of letters and digits alone (`is_symbol`), glued
        to a separator that is glued to the naming word, where the next named field of a list
        starts right after it (`opens_next_field`), the search reads only a value of hexadecimal
        digits alone that holds a digit (`is_hex`): the first later quoted value or value after a
        separator of `min_length` or more is returned when it has that form and ends the search
        with nothing otherwise.

        When `adjacent` is true, the naming word is a command form of the naming words (`commands`):
        a quote that opens a value whose text holds a blank or a tab and that does not stand right
        after the word (`_adjacent`) ends the search with nothing, whatever its length, before the
        length test. A quoted value of one token is read as after any naming word, and a quote
        glued to a letter or a digit opens no value and ends no search.

        The search starts at `scan_from`: the naming word's end, or the end of an inert token right
        after it (`inert_token_end`), as `[REDACTED:password]` in `password [REDACTED:password]: value`,
        so a colon or an `=` inside such a token is no separator.
        """
        text = view.text
        position = word[1]
        at = scan_from
        closer = view.substitution_closer(position)
        hex_only = False
        while at < limit:
            url = view.url_containing(at)
            if url is not None:
                at = url.end
                continue
            if text.startswith('](', at):
                at = view.token_end(at)
                continue
            stand_in = view.hiding_stand_in(at)
            if stand_in is None and (closer is None or at >= closer):
                stand_in = view.stand_in_at(at)
            if stand_in is not None:
                at = stand_in[1]
                continue
            tag = _START_TAG.match(text, at) if text[at] == '<' else None
            if tag is not None:
                at = tag.end()
                continue
            character = text[at]
            if character in _QUOTES:
                start, end = view.value_at(at)
                closed = start == at + 1 and end < len(text) and text[end] == character
                if closed and self._labels is not None and self._labels.search(text, max(position, at - _LABEL_REACH), at):
                    at = end + 1
                    continue
                if closed and not (at > 0 and text[at - 1].isalnum()):
                    if (
                        adjacent
                        and any(mark in _BLANKS for mark in text[start:end])
                        and not self._adjacent(text, position, at)
                    ):
                        return None
                    if end - start >= self.min_length:
                        if hex_only and not is_hex(text, start, end):
                            return None
                        return self._checked(view, start, end)
                    at = end + 1
                    continue
                at += 1
                continue
            length = _separator_length(text, at)
            if length and _is_drive_colon(view, at):
                at = view.value_end(at)
                continue
            if length and text[at] == ':' and _is_image_tag(text, word, at):
                return None
            if length:
                name = glued_name(view, at)
                value_from = _skip_blanks(text, at + length)
                inner = option_inner_name(text, at)
                if inner is not None:
                    name, value_from = inner, inner[1] + 1
                start, end = assigned_value(view, name, value_from)
                end = bracket_closer_end(text, start, end, view.open_brackets)
                if (
                    at == position
                    and start == at + length
                    and start < end < start + self.min_length
                    and is_symbol(text, start, end)
                    and opens_next_field(text, end)
                ):
                    hex_only = True
                if end - start >= self.min_length:
                    if is_bracketed_path(text, start, end):
                        return None
                    inert_end, span_end = named_value_ends(text, start, end, min_length=self.min_length)
                    if not has_value_shape(
                        view.text,
                        start,
                        end,
                        min_length=self.min_length,
                        forms=self.forms,
                        inert=view.inert,
                        inert_end=inert_end,
                    ):
                        return None
                    if hex_only and not is_hex(text, start, end):
                        return None
                    return start, span_end
                at += length
                continue
            at += 1
        return None

    def _adjacent(self, text: str, position: int, at: int) -> bool:
        """Tell whether a quote at `at` stands right after a naming word that ends at `position`.

        Between them may stand the backtick that closes the word's own code span, blanks and tabs,
        and one table cell bar `|` or one connector word with any blanks or tabs around it; or a hash
        rocket `=>` with any blanks or tabs around it, after the word or after one quote or backtick
        that closes the word, as in `'passwd' => '...'`.

        Returns:
            Whether only those stand between the word and the quote.
        """
        gap = text[position:at]
        rocket = gap[1:] if gap[:1] in _QUOTES else gap
        if rocket.strip(' \t') == '=>':
            return True
        gap = gap.removeprefix('`').strip(' \t')
        return gap in {'', '|'} or (self._connectors is not None and self._connectors.fullmatch(gap) is not None)

    def _checked(self, view: TextView, start: int, end: int) -> Interval | None:
        shaped = has_value_shape(view.text, start, end, min_length=self.min_length, forms=self.forms, inert=view.inert)
        return (start, end) if shaped else None

    def _pair_value(self, view: TextView, position: int) -> Interval | None:
        text = view.text
        limit = self._window_end(view, position)
        if text.startswith('-', position) and not text[position + 1 : position + 2].isspace():
            return None
        start = _skip_blanks(text, position)
        if start < limit and (text[start] in ':=-' or text[start] == '—'):
            start = _skip_blanks(text, start + 1)
        path_start = start
        while path_start < limit and text[path_start] in _OPENING_MARKS:
            path_start += 1
        if _is_path_value(view, path_start):
            return None
        user = _PAIR_USER.match(text, start, limit)
        if user is None:
            return None
        value_start, value_end = view.value_at(user.end())
        if value_start == user.end():
            value_end = trailing_mark_end(text, value_start, value_end, min_length=self.min_length)
        return self._checked(view, value_start, value_end)

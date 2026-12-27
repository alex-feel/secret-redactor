"""Cut the plain fields of a run of `name=value` fields joined by `&` out of the findings of a text.

A form body, a token request or a query pasted without its host joins fields with `&`:
`username=bob&password=VALUE&scope=read`. A finding that a rule stage reads across such a run takes the
plain fields with the secret. `FieldRuns.parts` gives the parts of a finding that stay once every field
that is plain by its own text is cut out of it: the field's name holds at least `min_field_name_letters`
ASCII letters, is letters with parts joined by single `-`, `_` or `.`, names no secret by the naming words
and is no URL credential parameter name, and its value is a plain value (`_PLAIN`: a lowercase word, a mail
address, an `http` or `https` URL without userinfo, port, query or fragment, or nothing; a number is never
one). Every other part of the finding stays, so no character the finding covered that could belong to a
secret comes out.

A finding is kept whole where a cut could split a secret or where a run of form fields does not stand:

- when it starts inside a URL, which the URL readings read field by field already;
- when a field of the run, or the name of its head, carries a request signature (`SIGNATURE_PARAMETERS`),
  since the signed fields and the signature together make one credential;
- when it opens with a field name and its `=` and is the value of a name that names a secret, as a URL
  credential parameter name, by the naming words or as a whole word of one of their forms in any
  language, as the value of `SAS_TOKEN=sv=...&sig=...` is;
- when it does not open with a field name and is a quoted value or the value of a setting rather than of a
  form field: a quote or backtick right before it after any separator, a separator other than `=` (`:`,
  `=>`, `:=` or an operator that ends in `=`, such as `?=`, `||=` or `==`), blanks around `=`, `export`,
  `set` or `ENV` in front, or a name in capitals without bracketed keys that no `&` or `?` precedes.

The name a finding is the value of is a letter of any script or `_`, then letters, digits, `_`, `.` or
`-`, with optional bracketed keys whose last name is read, as in `$config['password']`; a single `.` or
`-` right before `=` belongs to the operator `.=` or `-=`. It is read looking back at most 80 characters
from the finding (`_LOOK_BEHIND`), which bounds the reading: a name that does not fit reads as none, and
the finding is cut as the value of a form field is. A bracketed name glued to `=` before an unquoted value
is the field name of a form. An `&` escaped as `\\&` starts no field, so the text after it stays with the
value before it.

The part of a finding before its first field is its head, under the name the finding opens with or else the name it is
the value of. A finding that is the value of a name and opens with text ending in `=` right before its first field's `&`,
text that is no field name a form writes (`_FIELD_NAME`: ASCII letters, parts joined by single `-`, `_` or `.`), opens
with a value and no name, as a base64 value with one `=` of padding does, so that value stays and the plain fields after
it are cut as after any value; an empty first field whose name is no such name, because it holds a digit, opens with `_`,
doubles a `-`, `_` or `.` or ends in one, as in `data=a1=&user=bob&...` or `data=__EVENTTARGET=&...`, is taken for such a
value and stays.

Once a plain field is cut, a field whose value is a stand-in (`InertValues.is_inert` of the view, which
reads the stage's mark kind words) is cut too, whatever its name. A kept field that follows a cut part
starts at its value: its name and `&` are left in the text. Kept fields that follow one another stay one
part, with the `&` and the name between them inside it, so `password=...&token=...` stays one finding.

The fields of a text are found in one scan, and each finding is cut by looking up its fields; parts that
another finding of the same kind gave already from the same field to the same end are given once, so the
work stays linear in the text, however many findings share a run.
"""

import re
from bisect import bisect_left
from itertools import accumulate

from secret_redactor._intervals import Interval
from secret_redactor.stages._naming_values import words_matcher
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._positions import credential_parameter_kind
from secret_redactor.stages._setting_names import secret_name_kind
from secret_redactor.stages._text import TextView

__all__ = ['SIGNATURE_PARAMETERS', 'FieldRuns']

SIGNATURE_PARAMETERS = frozenset({'sig', 'signature', 'xamzsignature', 'xgoogsignature', 'oauthsignature'})
"""The query parameter names of a request signature, lowercased with `-` and `_` removed."""

_FIELD = re.compile(r'(?<!\\)&(?P<name>[A-Za-z_][A-Za-z0-9_.-]*)=', re.ASCII)
_OPENS_WITH_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_.-]*=', re.ASCII)
_NAME_BEFORE = re.compile(
    r'(?P<lead>^|[&?\s"\'`({\[,;:$])(?P<export>(?:export|set|ENV)[ \t]+)?'
    r'(?P<name>[^\W\d](?:[\w.-]*\w)?(?=[.-]=)|[^\W\d][\w.-]*)'
    r'(?P<index>(?:\[(?:["\']?(?:(?P<key>[^\W\d][\w.-]{0,78})|\d{1,78})["\']?|["\']{0,2})\])*)["\']?'
    r'(?P<pre>[ \t]*)(?P<sep>===|!==|=>|:=|\?\?=|\|\|=|&&=|[?+.*/|^%!<>=-]=|[=:])(?P<post>[ \t]*)(?P<quote>["\'`]?)\Z',
    re.MULTILINE,
)
"""The name a finding is the value of, with what precedes it and how it is joined to the finding."""
_PLAIN = re.compile(
    r"""(?:
        [a-z](?:[a-z]|(?:[-_.+]|%20)(?=[a-z]))*
      | [\w.+-]+(?:@|%40)(?=[\w-]+\.)[\w-](?:[\w-]|\.(?=[\w-]))*
      | https?(?::|%3[Aa])(?://|%2[Ff]%2[Ff])[A-Za-z0-9.-]+(?:(?:/|%2[Ff])(?:/|%2[Ff]|[A-Za-z0-9._~-])*)?
    )?""",
    re.VERBOSE,
)
"""A plain field value: a word of lowercase ASCII letters (words joined by `-`, `_`, `.`, `+` or `%20`), a mail
address, an `http` or `https` URL of host and path without userinfo (plain or percent-encoded), or nothing."""
_FIELD_NAME = re.compile(r'[A-Za-z](?:[A-Za-z]|[-_.](?=[A-Za-z]))*')
"""A field name a form writes: ASCII letters, parts joined by single `-`, `_` or `.`."""
_LOOK_BEHIND = 80
"""How far before a finding the name it is the value of is read."""


class FieldRuns:
    """The `&`-joined fields of one text, found once, and the cut of each finding over them."""

    def __init__(self, view: TextView, naming_words: NamingWords, *, min_field_name_letters: int) -> None:
        """Set up the cut over a text; its fields are found at the first finding that holds an `&`.

        Args:
            view: The text's view.
            naming_words: The naming words that tell a secret name.
            min_field_name_letters: The fewest ASCII letters a field name holds for its field to be cut.
        """
        self._view = view
        self._naming_words = naming_words
        self._min_letters = min_field_name_letters
        self._secret_names: dict[str, bool] = {}
        self._cut_names: dict[str, bool] = {}
        self._naming_matcher: re.Pattern[str] | None = None
        self._found = False
        self._starts: list[int] = []
        self._value_starts: list[int] = []
        self._names: list[str] = []
        self._plain_before: list[int] = [0]
        self._signatures_before: list[int] = [0]
        self._next_kept: list[int] = [0]
        self._next_cut: list[int] = [0]
        self._next_kept_with_inert: list[int] = [0]
        self._next_cut_with_inert: list[int] = [0]
        self._emitted: set[tuple[int, int, int, bool, str]] = set()

    def _find_fields(self) -> None:
        """Find the fields of the text and judge each once."""
        self._found = True
        text = self._view.text
        fields = list(_FIELD.finditer(text))
        self._starts = [field.start() for field in fields]
        self._value_starts = [field.end() for field in fields]
        self._names = [field['name'] for field in fields]
        ends = [*self._starts[1:], len(text)][: len(self._starts)]
        plain_fields = [
            self._is_plain(name, value, end) for name, value, end in zip(self._names, self._value_starts, ends, strict=True)
        ]
        inert = self._view.inert
        inert_values = [inert.is_inert(text, value, end) for value, end in zip(self._value_starts, ends, strict=True)]
        self._plain_before = [0, *accumulate(plain_fields)]
        signatures = [_folded(name) in SIGNATURE_PARAMETERS for name in self._names]
        self._signatures_before = [0, *accumulate(signatures)]
        self._next_kept = _next_index([not plain for plain in plain_fields])
        self._next_cut = _next_index(plain_fields)
        cut_with_inert = [plain or inert for plain, inert in zip(plain_fields, inert_values, strict=True)]
        self._next_kept_with_inert = _next_index([not cut for cut in cut_with_inert])
        self._next_cut_with_inert = _next_index(cut_with_inert)

    def parts(self, start: int, end: int, kind: str) -> list[Interval]:
        """Return the parts of a finding left once its plain `&`-joined fields are cut out.

        The part before the first field is the head, under the name the finding opens with or else the name it is the value
        of; a finding that is the value of a name and opens with text ending in `=` right before its first field's `&`, text
        that is no field name a form writes, opens with a value and no name, as a base64 value with one `=` of padding does,
        and as an empty first field does whose name holds a digit, opens with `_`, doubles a `-`, `_` or `.` or ends in one.

        Args:
            start: The finding's start.
            end: The finding's end.
            kind: The finding's kind.

        Returns:
            The finding's parts, in order: the finding itself when nothing is cut. Parts that an earlier finding of the
            same kind gave already, from the same field to the same end, are left out.
        """
        if self._view.text.find('&', start, end) < 0:
            return [(start, end)]
        if not self._found:
            self._find_fields()
        first = bisect_left(self._starts, start)
        stop = bisect_left(self._starts, end)
        if stop > first and self._value_starts[stop - 1] > end:
            stop -= 1
        if stop == first:
            return [(start, end)]
        text = self._view.text
        last = stop - 1
        opening = _OPENS_WITH_NAME.match(text, start, end)
        head_end = self._starts[first]
        before = _name_before(text, start)
        if (
            opening is not None
            and opening.end() == head_end
            and before is not None
            and _FIELD_NAME.fullmatch(opening.group()[:-1]) is None
        ):
            opening = None
        head_value = start if opening is None else opening.end()
        cuttable = (
            self._plain_before[last] > self._plain_before[first]
            or self._is_plain(self._names[last], self._value_starts[last], end)
            or (head_end > start and _PLAIN.fullmatch(text, head_value, head_end) is not None)
        )
        if not cuttable or self._view.url_containing(start) is not None:
            return [(start, end)]
        if opening is None and before is not None and before[1]:
            return [(start, end)]
        if opening is not None:
            if before is not None and (self._names_secret(before[0]) or self._holds_naming_word(before[0])):
                return [(start, end)]
            head_name: str | None = opening.group()[:-1]
        else:
            head_name = None if before is None else before[0]
        signed = self._signatures_before[stop] > self._signatures_before[first]
        if signed or (head_name is not None and _folded(head_name) in SIGNATURE_PARAMETERS):
            return [(start, end)]
        return self._cut(start, end, first, stop, head_name, head_value, kind)

    def _cut(
        self, start: int, end: int, first: int, stop: int, head_name: str | None, head_value: int, kind: str
    ) -> list[Interval]:
        """Return the parts of a finding left once its head and its fields `first` to `stop` are cut."""
        text = self._view.text
        last = stop - 1
        last_plain = self._is_plain(self._names[last], self._value_starts[last], end)
        last_inert = self._view.inert.is_inert(text, self._value_starts[last], end)
        head_end = self._starts[first]
        has_head = head_end > start
        head_plain = has_head and head_name is not None and self._is_plain(head_name, head_value, head_end)
        any_plain = head_plain or last_plain or self._plain_before[last] > self._plain_before[first]
        head_cut = head_plain or (any_plain and has_head and self._view.inert.is_inert(text, head_value, head_end))
        last_cut = last_plain or (any_plain and last_inert)
        next_kept = self._next_kept_with_inert if any_plain else self._next_kept
        next_cut = self._next_cut_with_inert if any_plain else self._next_cut
        parts: list[Interval] = []
        if has_head and not head_cut:
            parts.append((start, head_end))
        index = next_kept[first]
        while index < last:
            run_end = min(next_cut[index], last)
            part_start = self._part_start(index, first, has_head, parts)
            if (not parts or parts[-1][1] != part_start) and self._emitted_before(index, part_start, end, any_plain, kind):
                return parts
            part_end = self._starts[run_end]
            if parts and parts[-1][1] == part_start:
                parts[-1] = (parts[-1][0], part_end)
            else:
                parts.append((part_start, part_end))
            index = next_kept[run_end] if run_end < last else last
        if not last_cut:
            part_start = self._part_start(last, first, has_head, parts)
            if parts and parts[-1][1] == part_start:
                parts[-1] = (parts[-1][0], end)
            elif not self._emitted_before(last, part_start, end, any_plain, kind):
                parts.append((part_start, end))
        return parts

    def _part_start(self, index: int, first: int, has_head: bool, parts: list[Interval]) -> int:
        """Return where a kept field starts its part: its `&` beside a kept part or at the finding's start, else its value."""
        joined = bool(parts) and parts[-1][1] == self._starts[index]
        return self._starts[index] if joined or (index == first and not has_head) else self._value_starts[index]

    def _emitted_before(self, index: int, part_start: int, end: int, any_plain: bool, kind: str) -> bool:
        """Return whether the parts from a field to a finding's end were given already for a finding of the same kind.

        The parts from a kept field that starts a new part to the end of a finding depend only on that field, where its part
        starts, the finding's end and whether a plain field was cut; findings that share a run to its end, one per field,
        repeat them, and giving them once keeps the cut linear.
        """
        key = (index, part_start, end, any_plain, kind)
        if key in self._emitted:
            return True
        self._emitted.add(key)
        return False

    def _is_plain(self, name: str, value_start: int, value_end: int) -> bool:
        """Return whether a field is plain by its own text: a name of enough letters naming no secret, and a plain value."""
        cut = self._cut_names.get(name)
        if cut is None:
            letters = len(name) - name.count('-') - name.count('_') - name.count('.')
            cut = _FIELD_NAME.fullmatch(name) is not None and letters >= self._min_letters and not self._names_secret(name)
            self._cut_names[name] = cut
        return cut and _PLAIN.fullmatch(self._view.text, value_start, value_end) is not None

    def _holds_naming_word(self, name: str) -> bool:
        """Return whether a name is or holds a naming word of the stage, as the stages read one in running text."""
        if self._naming_matcher is None:
            self._naming_matcher = words_matcher(self._naming_words.kinds) or re.compile(r'(?!)')
        return self._naming_matcher.search(name) is not None

    def _names_secret(self, name: str) -> bool:
        """Return whether a field name is a URL credential parameter name or names a secret by the naming words."""
        known = self._secret_names.get(name)
        if known is None:
            known = credential_parameter_kind(name) is not None or secret_name_kind(self._naming_words, name) is not None
            self._secret_names[name] = known
        return known


def _name_before(text: str, start: int) -> tuple[str, bool] | None:
    """Return the name a finding is the value of, and whether the finding is a quoted value or the value of a setting.

    A field of a run, `&name=` or `?name=` right before the finding, is read without a search.
    """
    if start >= 2 and text[start - 1] == '=':
        index, low = start - 2, max(0, start - _LOOK_BEHIND)
        while index >= low and text[index].isascii() and (text[index].isalnum() or text[index] in '_.-'):
            index -= 1
        name = text[index + 1 : start - 1]
        if index >= 0 and text[index] in '&?' and name and (name[0].isalpha() or name[0] == '_'):
            return name, False
    match = _NAME_BEFORE.search(text, max(0, start - _LOOK_BEHIND), start)
    return None if match is None else (match['key'] or match['name'], _is_setting(match))


def _is_setting(before: re.Match[str]) -> bool:
    """Return whether the name before a finding makes it a quoted value or the value of a setting, not of a form field."""
    if before['quote'] or before['sep'] != '=' or before['pre'] or before['post'] or before['export']:
        return True
    name = before['name']
    if before['index'] or before['lead'] in ('&', '?') or not name[0].isupper():
        return False
    return all(char.isupper() or char.isdecimal() or char == '_' for char in name)


def _next_index(flags: list[bool]) -> list[int]:
    """Return the first index at or after each index whose flag is set, or the length where none is."""
    found = len(flags)
    result = [found] * (len(flags) + 1)
    for index in range(len(flags) - 1, -1, -1):
        if flags[index]:
            found = index
        result[index] = found
    return result


def _folded(name: str) -> str:
    """Return a parameter name lowercased with `-` and `_` removed."""
    return name.lower().replace('-', '').replace('_', '')

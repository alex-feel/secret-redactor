"""The stage that finds values assigned to names that name a secret, such as `DB_PASSWORD=...`."""

import re
from collections.abc import Collection

from secret_redactor._intervals import Interval
from secret_redactor._intervals import intersect
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages._assignments import Assignment
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._assignments import call_argument_records
from secret_redactor.stages._assignments import is_named_argument
from secret_redactor.stages._closed_tokens import ClosedTokens
from secret_redactor.stages._escaped_quotes import reads_escaped_quotes
from secret_redactor.stages._field_name_letters import DEFAULT_MIN_FIELD_NAME_LETTERS
from secret_redactor.stages._field_name_letters import min_field_name_letters_setting
from secret_redactor.stages._field_pairs import field_pairs
from secret_redactor.stages._field_runs import FieldRuns
from secret_redactor.stages._harmless import pinned_hash_values
from secret_redactor.stages._key_values_left import LeftKeyValues
from secret_redactor.stages._key_values_left import is_key_name
from secret_redactor.stages._mark_kind_words import DEFAULT_MARK_KIND_WORDS
from secret_redactor.stages._mark_kind_words import mark_kind_words_setting
from secret_redactor.stages._marks import bracket_closer_end
from secret_redactor.stages._marks import named_value_ends
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._paths import is_bracketed_path
from secret_redactor.stages._setting_names import name_components
from secret_redactor.stages._setting_names import secret_name_kind
from secret_redactor.stages._text import TextView
from secret_redactor.stages._typography import plain_quotes
from secret_redactor.stages._written_forms import DEFAULT_MAX_FORM_LENGTH
from secret_redactor.stages._written_forms import DEFAULT_MAX_LABEL_WORDS
from secret_redactor.stages._written_forms import DEFAULT_MIN_LABEL_WORDS
from secret_redactor.stages._written_forms import WrittenForms

__all__ = ['KeyValues']

_BLANK = re.compile(r'[ \t]')
"""A space or a tab, which a quoted call argument that is a label, a description, a message or a format holds."""


class KeyValues:
    """Finds values assigned to names that name a secret.

    The forms are `NAME=VALUE` (which covers `export NAME=VALUE` and `.env` lines), `NAME = VALUE`
    with blanks on both sides of the `=` (a blank on one side only makes no assignment), `NAME: VALUE`,
    `NAME := VALUE`, JSON-like `"name": "value"` and the `key="NAME" value="VALUE"` attribute pair
    of an XML element, as in `<add key="ClearTextPassword" value="..." />`, and every setting written
    as two fields that the `[fields]` table of the naming words makes (`field_pairs`), as
    `Key=DbPassword,Value=...` or `- name: DB_PASSWORD` over `value: ...`, which is the assignment of
    its second value to its first value; the first field's own name, as `ParameterKey`, names
    nothing, so its own assignment is skipped. A command-line option written `--NAME=VALUE`,
    `-NAME=VALUE` or `-DNAME=VALUE` at the start of a token is the assignment of the name after its
    dashes, so `--password=VALUE` reads as `password=VALUE`, `-Dpassword=VALUE` names `Dpassword`
    and the removed diff line `-DB_PASSWORD=VALUE` names `DB_PASSWORD`; a dashed name with another
    separator, three dashes, and dashes after `=`, an opening bracket or a word make no option. The
    value of an option ends where the value of any other name ends, under `password` and `pwd` too,
    whose dashes keep them from naming a connection-string parameter; such an option
    is also a credential position, which `UrlCredentials` reads at any length. A name names a
    secret when one of its components is an identifier word of the naming words (`password`, `pass`,
    `token`, `secret`, ...), when two adjacent components form a naming-word form (`API_KEY`,
    `SECRET_ACCESS_KEY`) or join into an identifier word (`api_key` as `apikey`), and `key` counts
    only as the last component after another one, as in `API_KEY` or `SECRET_KEY`. A component
    that ends in `password` after at least one other letter names a password too when the naming
    words list `password` as an identifier word, as in `PGPASSWORD` and `dbpassword`; no other
    naming word is matched at the end of a component, because `pass`, `key` and `auth` end ordinary
    words such as `bypass`, `monkey` and `oauth`. The value follows the shared value end, or the
    connection-string one for a connection-string parameter, without the closer and the comma of a
    bracket that opened before it on its line (`bracket_closer_end`), and must pass the shared value-shape
    test, whose inert clause reads it without its sentence tail, and the span ends before that tail
    when spaces or tabs and more text follow it directly on its line; a value assigned with `=` or
    `:=` keeps its tail for both (`named_value_ends`). A value that starts a call, as `encrypt(` in
    `password = encrypt("...")`, is judged so, and so is each quoted argument of that call on its
    line, as a quoted value assigned directly would be, unless it is a prompt, an environment
    variable name, an encoding or algorithm name, holds a space or a tab, or is the value of an
    assignment of its own (`argument_spans`). A value in brackets whose inside is a path or
    a relative path to a file written as words (`is_bracketed_path`), bare, quoted or backticked, as
    in `TOKEN_FILE=(/etc/app/token.txt)` or `TOKEN_FILE=(keys/deploy.pem)`, is no value. The
    kind is the kind of the last naming word in the name, the longer match first: an identifier
    word names the kind it is listed under, a two-component form the kind of the form, a
    component ending in `password` the kind of the identifier word `password`, and `key` on its own
    the kind `secret`. So `SECRET_ACCESS_KEY` is an API key, `DB_PASS` and `PGPASSWORD` passwords
    and `SECRET_KEY` a secret. A name whose last two components are a word of the naming words'
    `keys` and `key` names nothing, whatever other naming word it holds, so `public_key`,
    `AUTH_PUBLIC_KEY` and `TOKEN_PUBLIC_KEY` name none. Under a name that names a secret only
    through `key`, one component ending in `key` and none holding `pass`, `pwd`, `token` or
    `secret` (`is_key_name`), a key notation or a type word of the naming words' `types` is no
    value (`LeftKeyValues`), as `ctrl+shift+p` and `string;` under `apiKey` are not. Nothing is
    reported in a token that a placeholder borders, and a name
    in such a token anchors nothing.
    The value `sha256:` and 64 hex digits of `--discovery-token-ca-cert-hash`, the public-key hash a
    `kubeadm join` command pins, is no secret and is not reported (`pinned_hash_values`); a longer
    value that holds it, such as a quoted command with the option and its hash, is read as before.
    A value that spans a run of fields joined by `&` loses its plain fields, those whose name holds at
    least `min_field_name_letters` ASCII letters and names no secret and whose value is a lowercase
    word, a mail address, an `http(s)` URL or nothing (`stages/_field_runs.py`). It stays whole where it
    starts inside a URL or the run is signed, where it opens with a field name and is the value of a
    name that names a secret, and where it opens with no field name and is a quoted value or a setting
    value; a form body quoted or set as a whole, as in `curl -d "user=bob&password=...&scope=read"`,
    opens with a field name and is cut. A quoted call argument is never cut.

    Attributes:
        name: The stage name, `key-values`.
        mark_kind_words: The words a kind in another redaction tool's mark may be made of, as a frozenset
            of lowercase words.
        placeholder: The placeholder form whose placeholders are hard delimiters.
        min_length: The shortest value or quoted call argument reported.
        naming_words: The naming words whose identifier words and forms qualify a name.
        min_label_words: The fewest words of an interface label the value-shape test rejects.
        max_label_words: The most words of an interface label the value-shape test rejects.
        max_form_length: The most characters of a written form (a store location, a key template,
            an interface label or a generic cast) the value-shape test rejects; a claim pair is no
            such form and has no bound.
        min_field_name_letters: The fewest ASCII letters of a field name whose plain field is cut out of a
            value that spans a run of fields joined by `&`.
    """

    name = 'key-values'

    def __init__(
        self,
        *,
        naming_words: NamingWords | None = None,
        min_length: int = 6,
        min_label_words: int = DEFAULT_MIN_LABEL_WORDS,
        max_label_words: int = DEFAULT_MAX_LABEL_WORDS,
        max_form_length: int = DEFAULT_MAX_FORM_LENGTH,
        mark_kind_words: Collection[str] = DEFAULT_MARK_KIND_WORDS,
        min_field_name_letters: int = DEFAULT_MIN_FIELD_NAME_LETTERS,
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
    ) -> None:
        """Set the stage up.

        Args:
            naming_words: The naming words; the built-in English and Russian words when omitted.
            min_length: The shortest value or quoted call argument reported. Six characters keep out the short settings,
                flags and switches that configuration assigns to secret-named keys, such as `on`,
                `0600` or `auto`, while a real credential is longer.
            min_label_words: The fewest words of an interface label, such as `Reset password`,
                that the value-shape test leaves as written. Two words name an action on a secret
                in localization files and support issues, while a single word is a value.
            max_label_words: The most words of such a label. Eight words cover the labels written
                text shows, and a longer phrase holding a naming word keeps its reading.
            max_form_length: The most characters of a written form (a store location, a key
                template, an interface label or a generic cast) that the value-shape test leaves as
                written; a longer value is none of these forms and is judged by the other clauses
                of the test, and 0 turns the written forms off. Two hundred
                characters hold every such form written text shows and keep the test from
                reading a long value to its end. A claim pair, such as `plc=shared`, is not among
                these forms: it has no bound, and this setting does not switch it.
            mark_kind_words: The words a kind in another redaction tool's mark may be made of, as in
                `[REDACTED:password]`, compared without regard to case; it must be the redactor's
                `mark_kind_words`, and a redactor refuses other ones.
            min_field_name_letters: The fewest ASCII letters a field name holds for its plain field to be
                cut out of a value that spans a run of fields joined by `&`; it must be the redactor's
                `min_field_name_letters`, and a redactor refuses another one.
            placeholder: The placeholder form the redactor uses.

        Raises:
            ConfigurationError: When `min_length` or `min_label_words` is below 1, `max_label_words`
                below `min_label_words` or `max_form_length` below 0, or `mark_kind_words` is a single
                string or a value that cannot be iterated, or holds an entry that is not a word of ASCII
                letters and digits, or `min_field_name_letters` is no integer of 1 or more.
        """
        if min_length < 1:
            raise ConfigurationError('min_length must be at least 1')
        self.naming_words = NamingWords.builtin() if naming_words is None else naming_words
        self._left = LeftKeyValues(self.naming_words.types)
        self._forms = WrittenForms.of(
            self.naming_words,
            min_label_words=min_label_words,
            max_label_words=max_label_words,
            max_form_length=max_form_length,
        )
        self.min_length = min_length
        self.min_label_words = min_label_words
        self.max_label_words = max_label_words
        self.max_form_length = max_form_length
        self.min_field_name_letters = min_field_name_letters_setting(min_field_name_letters)
        self.placeholder = placeholder
        self.mark_kind_words = mark_kind_words_setting(mark_kind_words)

    def name_kind(self, name: str) -> str | None:
        """Return the kind a setting name names, when it names a secret.

        Args:
            name: The name, such as `DB_PASSWORD`.

        Returns:
            The kind of the last naming word in the name, or `None` when the name names no secret.
        """
        return secret_name_kind(self.naming_words, name)

    @reads_escaped_quotes
    def detect(self, text: str, /) -> list[Span]:
        """Find the values assigned to secret names in a text.

        The text is read with its typographic quotes as plain ones (`plain_quotes`).

        Args:
            text: The text to search.

        Returns:
            One span per value and per reported quoted call argument (`argument_spans`), sorted by start.
        """
        text = plain_quotes(text)
        view = TextView(text, self.placeholder, mark_kind_words=self.mark_kind_words)
        closed = ClosedTokens(view)
        pinned = pinned_hash_values(text)
        found = assignments(view, self.naming_words.fields)
        runs = FieldRuns(view, self.naming_words, min_field_name_letters=self.min_field_name_letters)
        spans: list[Span] = []
        heads = {pair.head for pair in field_pairs(view, self.naming_words.fields)}
        for assignment in found:
            if assignment.name in heads:
                continue
            name = text[slice(*assignment.name)]
            kind = self.name_kind(name)
            start, end = assignment.value
            end = bracket_closer_end(text, start, end, view.open_brackets)
            if (
                kind is not None
                and not (is_key_name(name_components(name)) and self._left.leaves(text, start, end))
                and self._is_reported(view, closed, pinned, assignment.name[0], start, end)
            ):
                end = self._span_end(text, start, end)
                spans.extend(Span(*part, kind) for part in runs.parts(start, end, kind))
        return sorted([*spans, *self._argument_spans(view, closed, pinned, found)], key=lambda span: span.start)

    def argument_spans(self, text: str, /) -> list[Span]:
        """Find the quoted arguments of the calls assigned to secret names that the stage reports.

        Under a name that names a secret, a value that is a call, as `encrypt(` in
        `password = encrypt("...")`, is judged as any value is, and each quoted argument of that
        call the reader returns on its line (`call_argument_records`) is judged as a quoted value
        assigned directly to the name would be, under the name's kind. An argument is not read
        when it names something rather than holding a value (`is_named_argument`): the prompt of
        a call that asks for the value, an environment variable name, or an encoding, digest, MAC
        or signing algorithm name; when it holds a space or a tab, as a label, a description, a
        message or a format does, as `"Enter your password"` in
        `password = st.text_input("Enter your password")`; and when it is itself the value of an
        assignment, as `build="..."` in `token = fetch(build="...")`, whose reading is that
        assignment's own.

        Args:
            text: The text to search.

        Returns:
            One span per reported argument, in the order the arguments stand.
        """
        view = TextView(text, self.placeholder, mark_kind_words=self.mark_kind_words)
        return self._argument_spans(
            view, ClosedTokens(view), pinned_hash_values(text), assignments(view, self.naming_words.fields)
        )

    def _argument_spans(
        self, view: TextView, closed: ClosedTokens, pinned: list[Interval], found: list[Assignment]
    ) -> list[Span]:
        text = view.text
        assigned = {assignment.value for assignment in found}
        named: dict[Interval, tuple[int, str]] = {}
        for assignment in found:
            kind = self.name_kind(text[slice(*assignment.name)])
            if kind is not None and closed.reportable(*assignment.value, [assignment.name[0]]):
                named[assignment.value] = (assignment.name[0], kind)
        spans: list[Span] = []
        for record in call_argument_records(view, list(named)):
            start, end = record.argument
            name_start, kind = named[record.value]
            if (
                record.argument not in assigned
                and not is_named_argument(text, record)
                and not _BLANK.search(text, start, end)
                and self._is_reported(view, closed, pinned, name_start, start, end)
            ):
                spans.append(Span(start, self._span_end(text, start, end), kind))
        return spans

    def _is_reported(
        self, view: TextView, closed: ClosedTokens, pinned: list[Interval], name_start: int, start: int, end: int
    ) -> bool:
        text = view.text
        inert_end, _ = named_value_ends(text, start, end, min_length=self.min_length)
        return (
            not is_bracketed_path(text, start, end)
            and closed.reportable(start, end, [name_start])
            and intersect((start, end), pinned) != [(start, end)]
            and view.is_value_shaped(start, end, min_length=self.min_length, forms=self._forms, inert_end=inert_end)
        )

    def _span_end(self, text: str, start: int, end: int) -> int:
        return named_value_ends(text, start, end, min_length=self.min_length)[1]

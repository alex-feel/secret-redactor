"""The stage that finds the value people write after a naming word, such as `password` or `пароль`."""

from collections.abc import Collection

from secret_redactor._occurrences import DEFAULT_MIN_REPEAT_LENGTH
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages._client_ports import DEFAULT_CLIENT_PORTS
from secret_redactor.stages._client_ports import client_ports_setting
from secret_redactor.stages._closed_tokens import ClosedTokens
from secret_redactor.stages._escaped_quotes import reads_escaped_quotes
from secret_redactor.stages._field_name_letters import DEFAULT_MIN_FIELD_NAME_LETTERS
from secret_redactor.stages._field_name_letters import min_field_name_letters_setting
from secret_redactor.stages._field_runs import FieldRuns
from secret_redactor.stages._mark_kind_words import DEFAULT_MARK_KIND_WORDS
from secret_redactor.stages._mark_kind_words import mark_kind_words_setting
from secret_redactor.stages._naming_values import DEFAULT_MAX_GAP
from secret_redactor.stages._naming_values import DEFAULT_MIN_LENGTH
from secret_redactor.stages._naming_values import NamingValues
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._password_option_clients import DEFAULT_PASSWORD_OPTION_CLIENTS
from secret_redactor.stages._password_option_clients import password_option_clients_setting
from secret_redactor.stages._text import TextView
from secret_redactor.stages._typography import plain_quotes
from secret_redactor.stages._written_forms import DEFAULT_MAX_FORM_LENGTH
from secret_redactor.stages._written_forms import DEFAULT_MAX_LABEL_WORDS
from secret_redactor.stages._written_forms import DEFAULT_MIN_LABEL_WORDS
from secret_redactor.stages._written_forms import WrittenForms

__all__ = ['Keywords']


class Keywords:
    """Finds the value that follows a naming word on the same line.

    A naming word, such as `password`, `api key` or `пароль`, matches only as a whole word, without
    regard to case, and never inside or right next to a placeholder. A naming word that is the first
    field of a pair of fields, as `key` in `Key=Env,Value=...`, names nothing, because the value is
    the pair's (`KeyValues`). A naming word with a `/` right
    before it and a query field, a `?`, a field name and its `=`, right after it is the last segment
    of a route and names the resource the route serves, as `tokens` in
    `/api/v1/tokens?limit=20&offset=40`, so it names nothing. The query after such a segment is no
    value of that segment: a value there is reported by this stage under a query name that is
    itself a naming word, as `api_key`, by `KeyValues` under any query name that names a secret,
    or by `Entropy`. A naming word inside a credential
    value names nothing past the end of that value: inside the value of a credential position, such
    as a header value as in `X-API-Key: my-secret` or a URL or connection-string password, a
    stand-in included, and inside another occurrence in the same text of such a value where the
    redactor replaces it as a copy once a rule reports the value alone: no stand-in, at least
    `min_repeat_length` characters long, no letter or digit touching it but the letter of a
    one-letter option, as in `-pVALUE`, with another character beside the word (`NamingValues`);
    a value that stands under its own name at one of its credential positions, as in
    `X-Api-Key: X-Api-Key`, has such a copy only right after a one-letter option; where the value is
    replaced only as part of a longer finding,
    the occurrence still stops the word, and it stays as written unless a stage of the pipeline
    reports the value alone inside that finding and the value starts and ends with a letter or
    digit. So the
    next backticked value in `` `X-API-Key: my-secret`, `Content-Type: application/json` `` is not
    reported, and neither is a secret written right after such a value. Within `max_gap` characters after
    it, on the same line and before the next placeholder, the stage looks for a value in three forms:
    a quoted or backticked value; a value after `:`, `=`, `—` or ` - `, optionally quoted, which
    ends before a sentence tail when spaces or tabs and more text follow the tail directly on its
    line, unless it is assigned with `=` or
    `:=` (`named_value_ends`); and the
    unquoted token right after the naming word, or right after a connector word that follows it, with
    one trailing sentence mark or unbalanced closer stripped before whitespace or the end of the
    text, unless the token without it is shorter than `min_length`: then the character stays, so a
    password one character short of `min_length` is found with the mark after it, while an inert
    value of that length with a glued code mark, as `${NAME},`, is still inert and is left. Words may stand between the
    naming word and a value of the first two forms, and such a
    value shorter than `min_length` is no candidate. After a form of the naming words' `commands`,
    a naming word that is also the name of a shell command, as `pwd` and `passwd` are, a quoted
    value that holds a blank or a tab is a candidate only right after the form: between them may
    stand the form's own closing backtick, blanks, one table cell bar `|`, one connector word or a
    hash rocket `=>`; the first other such quoted value ends the search with nothing, so the
    command in ``Run `pwd` and then `git status --short` `` is left, while a one-token quoted value
    before it is a candidate wherever it stands. After a short own value of letters and digits
    glued to a separator glued to the naming word, where the next named field of a list starts right
    after it (`opens_next_field`), only a later value of hexadecimal digits alone that holds a digit
    is reported (`is_hex`), and the first later value of `min_length` or more of any other form ends
    the search with nothing. A quoted value right after a label word, such
    as `username` or `login`, with one or more blanks between, is the label's and no candidate
    either. The bare naming word `key` names nothing where a word of the naming words' `keys`
    stands right before it, in any case and joined to it by one blank, `-` or `.`, as `public` in
    `public key: ...`; a word further away, as `public` in `public api key: ...`, does not count.
    A value slot after a form that names a secret only through `key`, as `key` and `api key` do
    (`is_key_form`), is left when its value is a key notation or a type word of the naming words'
    `types` (`LeftKeyValues`), as `ctrl+shift+p` and `string;` are. A naming word inside a quoted
    interface label, written between `"`, `'` or backticks on
    its line and followed by no `:` or `=`, names the label: a value read after it that holds
    whitespace is not reported, as the next label of
    `"Reset password" -> "Send reset link"` (`WrittenForms.quoted_label_closer`), and neither is a
    value of one token that follows the label after a word that is no connector word, as the value
    after `then` in `Enter "Password login" then "..."`. A value after a
    separator takes the connection-string value end when the word glued to the separator, the assignment name, is a
    connection-string parameter, and ends before the closer and the comma of a bracket that opened
    before it on its line (`bracket_closer_end`); that word leaves out the dashes of a command-line option, so in
    `--password=` it is `password`, and an option is a connection-string parameter only as any
    other name is, when a separator that starts the next parameter follows its value. A token of the third form is a candidate
    only when it passes the shared value-shape test, because the word after a
    naming word is usually the next word of the sentence; only its part before `](` is judged, and
    a word or a tracker key such as `OPS-1234` is no candidate, judged by its core without the
    punctuation around it. The value-shape test reads the token with its leading openers, but a
    token in brackets whose inside is a path, as in `the token (~/.config/gh/hosts.yml) expired`,
    is not reported, and neither is such a value after a separator. A token of the third form that
    is no candidate does not end the search.
    The earliest candidate is the value slot: it is reported when it passes the value-shape test, and
    otherwise the occurrence yields nothing. Nothing is reported in a token that a placeholder
    borders, and a naming word or pair word in such a token anchors nothing.
    A value slot that is the public-key hash a `kubeadm join` command pins after
    `--discovery-token-ca-cert-hash` yields nothing, so `token` in that option name and a naming
    word before the option report nothing there, while a longer slot that holds the hash, such as a
    quoted command, is reported as before. A value that spans a run of fields joined by `&` loses its
    plain fields, those whose name holds at least `min_field_name_letters` ASCII letters and names no
    secret and whose value is a lowercase word, a mail address, an `http(s)` URL or nothing
    (`stages/_field_runs.py`). It stays whole where it starts inside a URL or the run is signed, where
    it opens with a field name and is the value of a name that names a secret, and where it opens with
    no field name and is a quoted value or a setting value; a form body quoted or set as a whole, as in
    `curl -d "user=bob&password=...&scope=read"`, opens with a field name and is cut.

    After a pair word, such as `creds` or `login`, the password of `USER:PASSWORD` or
    `USER / PASSWORD` is reported when it passes the value-shape test. A pair word that a `-` and
    a character other than a blank follow, as in `login-service:0.0.1-SNAPSHOT`, is part of a
    hyphenated name and reads no pair, so `login-admin:...` is not read either.

    The drive colon of a Windows drive path that is a value as a whole, or that one line reference
    ends as in the stack frame `C:\\src\\App\\Auth.cs:line 57`, is neither a separator nor the
    colon of such a pair, so a path that stands later in the text, as in
    `the password file (C:\\Users\\me\\db.txt), see`, stays as written. A path that is itself the
    value, the token right after the naming word or its connector or the value after a separator,
    is judged by the value-shape test as written, line reference included, unless it stands in
    brackets: a value in one pair of brackets whose inside is a path, a drive path that one line
    reference ends or a relative path to a file whose parts are written as words, as in
    `token: (keys/deploy.pem)` (`is_bracketed_path`), is not reported, while a quoted or
    backticked value right after the naming word or some words after it is judged as written,
    opening bracket included.

    Attributes:
        name: The stage name, `keywords`.
        client_ports: The values glued to the `-p` of a MySQL or MariaDB client that are a port, not a
            password, as a frozenset of digit strings.
        mark_kind_words: The words a kind in another redaction tool's mark may be made of, as a frozenset
            of lowercase words.
        placeholder: The placeholder form whose placeholders are hard delimiters.
        naming_words: The naming words, pair words, connector words and label words.
        max_gap: How far after a naming word a value may start.
        min_length: The shortest value reported.
        min_repeat_length: The shortest other occurrence of a credential value that ends the search
            after a naming word inside it.
        min_label_words: The fewest words of an interface label the value-shape test rejects.
        max_label_words: The most words of an interface label the value-shape test rejects.
        max_form_length: The most characters of a written form (a store location, a key template,
            an interface label or a generic cast) the value-shape test rejects; a claim pair is no
            such form and has no bound. It is also the most characters of a quoted interface label
            a naming word stands in, and 0 turns that reading off too.
        min_field_name_letters: The fewest ASCII letters of a field name whose plain field is cut out of a
            value that spans a run of fields joined by `&`.
        password_option_clients: The clients that take their password as the word after one of their
            options, as a frozenset of entries such as `'sqlcmd -P'`.
    """

    name = 'keywords'

    def __init__(
        self,
        *,
        naming_words: NamingWords | None = None,
        max_gap: int = DEFAULT_MAX_GAP,
        min_length: int = DEFAULT_MIN_LENGTH,
        min_repeat_length: int = DEFAULT_MIN_REPEAT_LENGTH,
        min_label_words: int = DEFAULT_MIN_LABEL_WORDS,
        max_label_words: int = DEFAULT_MAX_LABEL_WORDS,
        max_form_length: int = DEFAULT_MAX_FORM_LENGTH,
        client_ports: Collection[str] = DEFAULT_CLIENT_PORTS,
        mark_kind_words: Collection[str] = DEFAULT_MARK_KIND_WORDS,
        min_field_name_letters: int = DEFAULT_MIN_FIELD_NAME_LETTERS,
        password_option_clients: Collection[str] = DEFAULT_PASSWORD_OPTION_CLIENTS,
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
    ) -> None:
        """Set the stage up.

        Args:
            naming_words: The naming words; the built-in English and Russian words when omitted.
            max_gap: How many characters after a naming word a value may start. Forty characters
                reach past a short phrase such as `for the staging database` and stop before an
                unrelated value later in a long line.
            min_length: The shortest value reported. Eight characters keep out the ordinary words
                and numbers that follow a naming word in prose, and match the shortest password most
                password policies accept.
            min_repeat_length: The shortest other occurrence of a credential value that ends the
                search after a naming word inside it. It must equal the redactor's
                `min_repeat_length`, so the stage stops exactly at the copies the redactor replaces and
                a second pass reads what the first read; a redactor refuses a stage set lower than
                itself.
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
                these forms: it has no bound, and this setting does not switch it. The bound is also
                the most characters of a quoted interface label a naming word stands in, and 0
                turns that reading off too.
            client_ports: The values glued to the `-p` of a MySQL or MariaDB client that are a port, not a
                password, as a collection of digit strings; it must be the redactor's `client_ports`, and a
                redactor refuses other ones.
            mark_kind_words: The words a kind in another redaction tool's mark may be made of, as in
                `[REDACTED:password]`, compared without regard to case; it must be the redactor's
                `mark_kind_words`, and a redactor refuses other ones.
            min_field_name_letters: The fewest ASCII letters a field name holds for its plain field to be
                cut out of a value that spans a run of fields joined by `&`; it must be the redactor's
                `min_field_name_letters`, and a redactor refuses another one.
            password_option_clients: The clients that take their password as the word after one of their
                options, each entry a client's words and then that option, as in `'sqlcmd -P'`; it must be
                the redactor's `password_option_clients`, and a redactor refuses other ones.
            placeholder: The placeholder form the redactor uses.

        Raises:
            ConfigurationError: When `max_gap` is below 0, or `min_length` or `min_repeat_length` is
                below 1, or `min_label_words` is below 1, `max_label_words` below `min_label_words`
                or `max_form_length` below 0, or `client_ports` is a single string or a value that
                cannot be iterated, or holds an entry that is not a string of ASCII digits, or
                `mark_kind_words` is a single string or a value that cannot be iterated, or holds an
                entry that is not a word of ASCII letters and digits, or `min_field_name_letters` is
                no integer of 1 or more, or `password_option_clients` is a single string or a value that
                cannot be iterated, or holds an entry that is not client words followed by one option.
        """
        if max_gap < 0:
            raise ConfigurationError('max_gap must be at least 0')
        if min_length < 1:
            raise ConfigurationError('min_length must be at least 1')
        if min_repeat_length < 1:
            raise ConfigurationError('min_repeat_length must be at least 1')
        self.naming_words = NamingWords.builtin() if naming_words is None else naming_words
        self.max_gap = max_gap
        self.min_length = min_length
        self.min_repeat_length = min_repeat_length
        forms = WrittenForms.of(
            self.naming_words,
            min_label_words=min_label_words,
            max_label_words=max_label_words,
            max_form_length=max_form_length,
        )
        self.min_label_words = min_label_words
        self.max_label_words = max_label_words
        self.max_form_length = max_form_length
        self.placeholder = placeholder
        self.mark_kind_words = mark_kind_words_setting(mark_kind_words)
        self.client_ports = client_ports_setting(client_ports)
        self.min_field_name_letters = min_field_name_letters_setting(min_field_name_letters)
        self.password_option_clients = password_option_clients_setting(password_option_clients)
        self._values = NamingValues(self.naming_words, max_gap=max_gap, min_length=min_length, forms=forms)

    @reads_escaped_quotes
    def detect(self, text: str, /) -> list[Span]:
        """Find the values after naming words and pair words in a text.

        The text is read with its typographic quotes as plain ones (`plain_quotes`).

        Args:
            text: The text to search.

        Returns:
            One span per value found, sorted by start.
        """
        text = plain_quotes(text)
        view = TextView(
            text,
            self.placeholder,
            client_ports=self.client_ports,
            mark_kind_words=self.mark_kind_words,
            password_option_clients=self.password_option_clients,
        )
        closed = ClosedTokens(view)
        runs = FieldRuns(view, self.naming_words, min_field_name_letters=self.min_field_name_letters)
        spans = {
            Span(*part, value.kind)
            for value in self._values.find(view, min_repeat_length=self.min_repeat_length, route_queries=False)
            if closed.is_open(*value.word) and closed.is_open(value.start, value.end)
            for part in runs.parts(value.start, value.end, value.kind)
        }
        return sorted(spans, key=lambda span: (span.start, span.end, span.kind))

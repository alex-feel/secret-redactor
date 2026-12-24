"""The stage that finds values assigned to names that name a secret, such as `DB_PASSWORD=...`."""

from secret_redactor._intervals import intersect
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._closed_tokens import ClosedTokens
from secret_redactor.stages._harmless import pinned_hash_values
from secret_redactor.stages._marks import named_value_ends
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._paths import is_bracketed_path
from secret_redactor.stages._setting_names import secret_name_kind
from secret_redactor.stages._text import TextView
from secret_redactor.stages._written_forms import DEFAULT_MAX_FORM_LENGTH
from secret_redactor.stages._written_forms import DEFAULT_MAX_LABEL_WORDS
from secret_redactor.stages._written_forms import DEFAULT_MIN_LABEL_WORDS
from secret_redactor.stages._written_forms import WrittenForms

__all__ = ['KeyValues']


class KeyValues:
    """Finds values assigned to names that name a secret.

    The forms are `NAME=VALUE` (which covers `export NAME=VALUE` and `.env` lines), `NAME = VALUE`
    with blanks on both sides of the `=` (a blank on one side only makes no assignment), `NAME: VALUE`,
    `NAME := VALUE`, JSON-like `"name": "value"` and the `key="NAME" value="VALUE"` attribute pair
    of an XML element, as in `<add key="ClearTextPassword" value="..." />`. A command-line option written `--NAME=VALUE`,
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
    connection-string one for a connection-string parameter, and must pass the shared value-shape
    test, whose inert clause reads it without its sentence tail, and the span ends before that tail
    when spaces or tabs and more text follow it directly on its line; a value assigned with `=` or
    `:=` keeps its tail for both (`named_value_ends`). A value in brackets whose inside is a path or
    a relative path to a file written as words (`is_bracketed_path`), bare, quoted or backticked, as
    in `TOKEN_FILE=(/etc/app/token.txt)` or `TOKEN_FILE=(keys/deploy.pem)`, is no value. The
    kind is the kind of the last naming word in the name, the longer match first: an identifier
    word names the kind it is listed under, a two-component form the kind of the form, a
    component ending in `password` the kind of the identifier word `password`, and `key` on its own
    the kind `secret`. So `SECRET_ACCESS_KEY` is an API key, `DB_PASS` and `PGPASSWORD` passwords
    and `SECRET_KEY` a secret. Nothing is reported in a token that a placeholder borders, and a name
    in such a token anchors nothing.
    The value `sha256:` and 64 hex digits of `--discovery-token-ca-cert-hash`, the public-key hash a
    `kubeadm join` command pins, is no secret and is not reported (`pinned_hash_values`); a longer
    value that holds it, such as a quoted command with the option and its hash, is read as before.

    Attributes:
        name: The stage name, `key-values`.
        placeholder: The placeholder form whose placeholders are hard delimiters.
        min_length: The shortest value reported.
        naming_words: The naming words whose identifier words and forms qualify a name.
        min_label_words: The fewest words of an interface label the value-shape test rejects.
        max_label_words: The most words of an interface label the value-shape test rejects.
        max_form_length: The most characters of a written form (a store location, a key template,
            an interface label or a generic cast) the value-shape test rejects; a claim pair is no
            such form and has no bound.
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
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
    ) -> None:
        """Set the stage up.

        Args:
            naming_words: The naming words; the built-in English and Russian words when omitted.
            min_length: The shortest value reported. Six characters keep out the short settings,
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
            placeholder: The placeholder form the redactor uses.

        Raises:
            ConfigurationError: When `min_length` or `min_label_words` is below 1, `max_label_words`
                below `min_label_words` or `max_form_length` below 0.
        """
        if min_length < 1:
            raise ConfigurationError('min_length must be at least 1')
        self.naming_words = NamingWords.builtin() if naming_words is None else naming_words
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
        self.placeholder = placeholder

    def name_kind(self, name: str) -> str | None:
        """Return the kind a setting name names, when it names a secret.

        Args:
            name: The name, such as `DB_PASSWORD`.

        Returns:
            The kind of the last naming word in the name, or `None` when the name names no secret.
        """
        return secret_name_kind(self.naming_words, name)

    def detect(self, text: str, /) -> list[Span]:
        """Find the values assigned to secret names in a text.

        Args:
            text: The text to search.

        Returns:
            One span per value, sorted by the start of its name.
        """
        view = TextView(text, self.placeholder)
        closed = ClosedTokens(view)
        spans: list[Span] = []
        pinned = pinned_hash_values(text)
        for assignment in assignments(view):
            name_start, name_end = assignment.name
            start, end = assignment.value
            if is_bracketed_path(text, start, end):
                continue
            if not closed.reportable(start, end, [name_start]):
                continue
            if intersect((start, end), pinned) == [(start, end)]:
                continue
            kind = self.name_kind(text[name_start:name_end])
            inert_end, span_end = named_value_ends(text, start, end, min_length=self.min_length)
            if kind is not None and view.is_value_shaped(
                start, end, min_length=self.min_length, forms=self._forms, inert_end=inert_end
            ):
                spans.append(Span(start, span_end, kind))
        return spans

"""The stage that marks harmless shapes, so a veto takes them out of the findings of a model.

A model reads context, and now and then it flags what only looks like a secret: a commit id, a
digest, the host and path of a link. The allowlist marks such shapes, and `veto(model, by=Allowlist())`
removes their characters from the model's findings. It never marks a character a rule with its
default settings could report: the credential positions, the token-shape matches, the values read
after a naming word, read without the stop of `Keywords` at the end of a credential value and
after a naming word that is the last segment of a route before its query, and the
value side of every assignment are cut out of every region it marks, computed by the same
recognizers and the same value end the rule stages use, also in a token that a placeholder borders,
where the rules report nothing, and so is every value the entropy rule reports with its default
settings. A hex id of 32, 40 or 64 digits passed as a quoted argument of a call assigned to a
name that names a secret is never marked either when it stands on the line of the call, is no
filler and is no assignment of its own, so a model finding on such a key stands. Under a name that
names no secret, a URL value is judged part by part,
a value that opens with a Markdown link is judged as the same link standing alone, and a prefixed
digest is marked, because no rule reports any of them. So is the whole marker a tool leaves in an
HTML comment that holds nothing else, `<!-- label:id -->`, its label, its colon and a hex id of 32
or 64 digits glued to the colon, as a `comment marker`, unless the label names a secret. A bare hex
id assigned to a name that names no secret outside an HTML comment is marked too when the same text
also shows it where the stage marks it, in a URL, standing alone or as the id of such a marker,
because the reader gets it there anyway; it stays unmarked wherever a rule could report it, where
`Keywords` would read it but for its stop at the end of a credential value or but for the naming
word being the last segment of a route before its query, and inside a value whose name names a
secret. The value of a public verification record, the string a provider issues
to be published so that it can check who controls a site or a domain, as in
`example-site-verification=...`, is marked too, outside every HTML comment and with the same
exclusions, and needs no second occurrence in the text. So is a count, two numbers of at most three
digits joined as in `12 → 57` or `37 of 90`, or a percentage of at most three digits, standing as a
word with no digit group right before or after it, and two numbers outside a chain of three numbers or
more, under any assignment name, but for what a rule reports. A run of box-drawing characters, as in
the border of a table drawn in a terminal, is marked too, wherever no letter or digit touches it,
whitespace or an end of the text stands on at least one side of it and no exclusion cuts it, outside
every private key block and outside the parts of a URL the stage never marks. A dummy value of one
letter or digit repeated sixteen times or more, alone or after up to three short labels, or a uuid
of one repeated hexadecimal digit, is marked `filler` under any name, because no rule reports it,
outside the credential positions and every private key block. The port of a key-value connection
string beside a documented parameter, the host list that opens a Redis connection string and the
`jdbc:` prefix of a JDBC URL are marked too, because no rule reports them, except inside the value
of an assignment whose name names a secret. The name of the
`key="NAME" value="VALUE"` attribute pair of an XML element is marked `setting name` when it names a
secret, whatever its value, because no rule reports a name made of words, and it stays unmarked
wherever an exclusion cuts it, as a name the keyword rule reads after `key=` does.
"""

import re
from collections.abc import Iterable
from collections.abc import Iterator
from collections.abc import Sequence
from itertools import pairwise

from secret_redactor._intervals import Interval
from secret_redactor._intervals import intersect
from secret_redactor._intervals import subtract
from secret_redactor._intervals import union
from secret_redactor._occurrences import glued
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Span
from secret_redactor.stages._assignments import Assignment
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._assignments import attribute_names
from secret_redactor.stages._assignments import call_arguments
from secret_redactor.stages._assignments import port_parameters
from secret_redactor.stages._candidates import link_targets
from secret_redactor.stages._closed_tokens import ClosedTokens
from secret_redactor.stages._connection import endpoint_lists
from secret_redactor.stages._counts import counts as read_counts
from secret_redactor.stages._fillers import filler_values
from secret_redactor.stages._harmless import BOT_COMMAND
from secret_redactor.stages._harmless import BOX_DRAWING
from secret_redactor.stages._harmless import DIGEST
from secret_redactor.stages._harmless import HEADER_NAME
from secret_redactor.stages._harmless import HEX_ID
from secret_redactor.stages._harmless import PACKAGE_FILE
from secret_redactor.stages._harmless import UUID
from secret_redactor.stages._html_comments import html_comments
from secret_redactor.stages._html_comments import inside_any
from secret_redactor.stages._inert import is_filler
from secret_redactor.stages._marks import strip_trailing_marks
from secret_redactor.stages._name_values import is_word
from secret_redactor.stages._naming_values import DEFAULT_MAX_GAP
from secret_redactor.stages._naming_values import DEFAULT_MIN_LENGTH
from secret_redactor.stages._naming_values import NamingValues
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._positions import credential_parameter_kind
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._records import verification_records
from secret_redactor.stages._text import TextView
from secret_redactor.stages._token_splits import split_markdown
from secret_redactor.stages._urls import Url
from secret_redactor.stages._urls import jdbc_prefixes
from secret_redactor.stages._urls import placeholders_between_colon_and_at
from secret_redactor.stages._urls import starts_url
from secret_redactor.stages._urls import write_as_passwords
from secret_redactor.stages.entropy import Entropy
from secret_redactor.stages.key_values import KeyValues
from secret_redactor.stages.private_keys import PrivateKeys
from secret_redactor.stages.token_shapes import TokenShape
from secret_redactor.stages.token_shapes import TokenShapes
from secret_redactor.stages.token_shapes import builtin_token_shapes

__all__ = ['Allowlist']

LINK_TARGET = 'link target'
URL_PART = 'url part'
HEX = 'hex id'
DIGEST_KIND = 'digest'
UUID_KIND = 'uuid'
PACKAGE_FILE_KIND = 'package file'
BOT_COMMAND_KIND = 'bot command'
COMMENT_MARKER_KIND = 'comment marker'
HEADER_NAME_KIND = 'header name'
BOX_DRAWING_KIND = 'box drawing'
PROVIDER_PREFIX = 'provider prefix'
RECORD = 'verification record'
COUNT_KIND = 'count'
FILLER_KIND = 'filler'
PORT_KIND = 'port'
ENDPOINTS_KIND = 'endpoints'
SETTING_NAME_KIND = 'setting name'
PLACEHOLDER = 'placeholder'

_WHOLE_VALUES = (
    (HEX_ID, HEX),
    (DIGEST, DIGEST_KIND),
    (UUID, UUID_KIND),
    (PACKAGE_FILE, PACKAGE_FILE_KIND),
    (BOT_COMMAND, BOT_COMMAND_KIND),
)
"""The shapes a whole token piece is tested against, with the kind each marks."""

_OPENERS = '<{'
"""The brackets a piece may open with besides `[` and `(`, which the Markdown split already sets aside."""

_REFERENCE_DEFINITION = re.compile(
    r'^[ \t]{0,3}\[[^\]\n]+\]:[ \t]+(?P<target>[^\s`"\']+)'
    r'(?:[ \t]+(?:"[^"\n]*"|\'[^\'\n]*\'|\([^)\n]*\)))?[ \t]*\r?$',
    re.MULTILINE,
)
"""A Markdown reference definition, `[label]: target` with an optional title, as a whole line."""
_PATH_MARKS = './#'
"""A reference-definition target holds one of these, as a path, a file name or an anchor does."""

_BACKTICKED = re.compile(r'`(?P<name>[^`\s]+)`')
_HEADER_FLAG = re.compile(
    r'(?<![A-Za-z0-9_-])-H[ \t]*["\']?(?P<name>[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?)[ \t]*:',
    re.ASCII,
)
"""A header passed to `curl -H`, as in `-H "X-Request-Id: ..."`; the name ends at the colon."""

_COMMENT_MARKER = re.compile(
    r'<!--[ \t]+(?P<label>[a-z]+-[a-z]+):(?P<value>[0-9a-fA-F]{64}|[0-9a-fA-F]{32})[ \t]+-->',
    re.ASCII,
)
"""The whole of a marker comment: blanks, a label of two lowercase words joined by `-`, a colon and,
glued to it, a hex id of 32 or 64 digits, blanks, as in `<!-- review-state:... -->`; a blank is a
space or a tab, so the comment is on one line."""

_PREFIX_START = r'(?<![^\s`"\'(\[{<])'
"""A prefix starts a token or stands right after an opening bracket, whatever precedes the bracket."""
_PREFIX_END = r'(?:\.\.\.|(?=[\s`"\']|\Z))'
"""A prefix with no body: `...` follows it, or whitespace, a backtick, a quote or the end of the text."""


def _ignores_case(shape: TokenShape) -> bool:
    """Tell whether a shape matches without regard to case, so its prefixes are compared that way too.

    Returns:
        Whether the shape's pattern starts with `(?i)`.
    """
    return shape.pattern.startswith('(?i)')


def _prefix_pattern(prefixes: set[str], flags: int) -> re.Pattern[str] | None:
    if not prefixes:
        return None
    alternation = '|'.join(re.escape(prefix) for prefix in sorted(prefixes, key=lambda prefix: (-len(prefix), prefix)))
    return re.compile(_PREFIX_START + '(?:' + alternation + ')' + _PREFIX_END, flags)


class Allowlist:
    """Marks harmless shapes for a veto, never a character a rule could report.

    The marked classes, each named by the kind of its spans:

    - `link target`: the target of a Markdown link or reference definition that names no URL
      scheme, such as `docs/setup.md` or `#installation`;
    - `url part`: every URL with its separators, its scheme, host, port, path segments, parameter
      names and the values of query and fragment parameters whose name names no credential, and the
      `;` or `,` that joins the URLs of a list; a user made only of letters joined by `-`, `_` or
      `.`, such as `deploy`, is marked too, while any other user, the password, the values of
      connection parameters such as `;user=app` and the values of credential-named parameters are
      never marked; a URL whose userinfo password is a placeholder, as a first pass leaves it, is
      read as the raw URL is, so its host, port, path and parameters behind the placeholder are
      marked the same way; and the `jdbc:` prefix, with at most one subprotocol word, right before
      a URL's scheme (`_urls.jdbc_prefixes`);
    - `hex id`: a token of 32, 40 or 64 hexadecimal digits, such as a commit id, set apart only by
      an opening bracket before it and by one closer and one sentence mark after it, in either
      order, whether or not the closer has its opener in the token, as in `(id).`, `(see id).` and
      `id).`, at the end of a token that whitespace or the end of the text follows; two closers
      after it make it no hex id, and a token that a closing quote or backtick ends, as in
      `"(id)."`, keeps that punctuation and holds no hex id; a token is split at each `](`
      first, link or not, into the text before it, the text after it up to its closing `)` and the
      rest, and each piece is judged as a token, so any of them can be a hex id, and so can each
      shape below; a hex id passed as a quoted argument of a call assigned to a name that names a
      secret is not marked when it stands on the line of the call, is no filler and is no
      assignment of its own (see the exclusions below); a hex id inside a token is marked in one
      case: a bare hex id assigned to a
      name that names no secret, as in `site-challenge=id`, when the text also shows it (see the
      exclusions below);
    - `digest`: a `sha1:`, `sha256:` or `sha512:` digest as a token, with the image name and `@`, or
      the option and `=`, before it, set apart as a hex id is, and the hash after
      `--discovery-token-ca-cert-hash` and a blank, which no rule reads, is marked whole outside the
      value side of an assignment, while after the option and `=` it is the value side of an
      assignment whose name names a secret and stays unmarked;
    - `uuid`: a uuid as a token of its own, set apart as a hex id is;
    - `package file`: a wheel or source archive file name as a token of its own, set apart as a hex
      id is;
    - `bot command`: a chat command addressed to a bot as a token of its own: a `/`, a command of 1
      to 32 Latin letters, digits or underscores, an `@`, and a bot user name of 5 to 32 such
      characters that starts with a letter and ends in `bot` in any case, as in
      `/stop@ExampleHelperBot`, set apart as a hex id is; a path holds a second `/`, and an e-mail
      address or a URL user holds no leading `/`, so neither reads as one; a secret written as such
      a token with no naming word before it is marked too, so a model finding on it is cut, and a
      longer token with a piece of the command form keeps that piece visible when a model finds the
      token and no rule reports it;
    - `comment marker`: the marker a tool leaves in an HTML comment, `<!-- label:id -->` on one
      line with nothing else in the comment, a label of two lowercase words joined by `-`, such as
      `review-state`, the id of 32 or 64 digits glued to the colon, and blanks after `<!--` and
      before `-->`; a comment runs from a `<!--` to the first `-->` after it that shares none of
      its characters, comments are read from left to right without overlapping, and a `<!--` that
      no `-->` follows opens none, so a marker after an opener left open, as in
      `<!-- note <!-- label:id -->`, is part of a longer comment and stays as it is; what stands
      around the comment plays no part; a label that names a secret for `KeyValues`, such as
      `db-password`, marks nothing; otherwise the label, the colon and the id are marked as one
      region, without the blanks, the `<!--` and the `-->`, so a model finding on the label is cut
      as one on the id is, while every exclusion still cuts the region;
    - `verification record`: the value of a public verification record, the string a provider
      issues to be published in DNS or at a public URL so that it can check who controls a site or
      a domain: the value of an assignment, in any form, its name and value in one token or apart,
      whose name ends in a record ending of the stage's naming words and names no secret, and whose
      value, without the punctuation a sentence puts after it, is one run of at least that ending's
      minimum of ASCII letters, digits, `_` and `-`, optionally after a host name and a comma, as
      in `acme-domain-verify=app.example.com,...`, marked whole, the host name and comma included
      (`verification_records`); an assignment whose value starts inside an HTML comment, or whose
      name starts inside the value of an assignment whose name names a secret, holds none; a
      marker comment holds no assignment, so a label that is a record name, as in
      `<!-- site-verification:id -->`, makes no record;
    - `count`: two numbers of one to three ASCII digits joined by an arrow (`→`, `->`, `=>`), a
      slash or an en dash, with any blanks or tabs around it, or by `of`, `out of` or `из` between
      blanks or tabs, as in `12 → 57` and `37 of 90`, or a percentage of one to three ASCII digits
      with at most one blank or tab before its `%`, as in `53%`, standing as a word: it starts the
      text or follows whitespace, `(`, `[`, `«`, `"` or `'`, and ends at the end of the text,
      before whitespace past any closers and marks, or right before a placeholder
      (`_counts.counts`); a count is none when a digit group stands right before it on its line
      or right after it, as in `831 851/5` and `5 of 12 500`, and none inside a private key block;
      two numbers joined are none in a chain of three numbers or more on their line, a digit and a
      joiner right before them or a joiner and a digit right after them, as in `2 → 4 → 8` and
      `3/40 → 5/40`, while a percentage keeps its own reading, so `30 → 60 → 90%` holds `90%`;
      a lone number is never a count, because a PIN or a one-time code is one;
    - `header name`: an HTTP header name in backticks, either an `X-` name or a standard one such
      as `Content-Type`, and the name of a header passed to `-H`; its value stays unmarked;
    - `box drawing`: every run of characters of the Unicode block Box Drawing, U+2500 to U+257F, as
      in the borders and bars of a table drawn in a terminal, that no letter or digit of any
      alphabet touches on either side and that has whitespace or an end of the text on at least one
      side, wherever it stands, alone, between words or between punctuation and a line break; a run
      that a letter or digit touches, as the bars of a table row whose cells are glued to them, and
      a run with other characters on both sides, as the bar between two bracketed cells or a run
      inside a token, are not marked, so a model finding over such a row or token stays one
      finding; every exclusion still cuts a run, so a run inside an assigned value the stage keeps
      unmarked stays unmarked, and so does a run a rule reads as a value; a run inside a private
      key block is not marked, and neither is one inside a part of a URL that is never marked, its
      password, a user that is no name, a connection parameter value or a credential-named
      parameter value; a marked run inside a model finding splits it into the pieces around it;
    - `filler`: a value of one letter or digit repeated sixteen times or more, alone or after up to
      three short labels, or a uuid of one repeated hexadecimal digit, as the inert values define
      it (`is_filler`), when it is the whole value of an assignment, under any name, or a token of
      its own or a piece of one, tested without the punctuation a sentence puts after it and with
      the `<` or `{` it opens with (`_fillers.filler_values`); no rule reports it there, so a model
      finding on it is cut; it is freed from the value side of its own assignment, whatever the
      name, and every other exclusion still cuts it, so it stays unmarked in a credential position
      and where a rule reads it together with a closer glued to it; it stays unmarked too inside a
      private key block, in angle brackets or braces, glued to the colon after a naming word, as an
      unquoted assigned value with a sentence mark or a closer glued to it, and where its
      assignment stands inside the value of another assignment; a run of 32, 40 or 64 hex digits
      or a uuid with the extent of a `hex id` or `uuid` region keeps that kind alone, and so does
      the value of a verification record;
    - `port`: the value of an assignment named `port` in any case, one to five digits and at most
      65535, tested without the punctuation a sentence puts after it, when another assignment on
      the same line has a name that a client library documents for connection strings, written
      with its `=` right after it, as `host=` or `Database=` (`_assignments.port_parameters`); a port
      alone, in an environment variable such as `PGPORT=`, in a JSON or YAML field, on a line of its
      own, as a `;port=` parameter inside a URL or as a list of ports stays unmarked, and a name
      whose value is a placeholder counts as no parameter, so where the only other parameter of
      the line is a password, as in `port=5432 password=...`, the port is marked on a first pass
      and unmarked once the password is replaced;
    - `endpoints`: the host list that opens a Redis connection string, one or more `host:port`
      endpoints joined by `,`, each port of one to five digits and at most 65535, at the start of a
      token or after `=`, when a `,` and an option that StackExchange.Redis documents follow it
      with its `=` (`_connection.endpoint_lists`); a host without a port, a list with a blank after
      a comma, a list inside a URL and a list before any other name stay unmarked;
    - `setting name`: the name of the `key="NAME" value="..."` attribute pair of an XML element, as
      `KeyValues` reads it, when the name names a secret for `KeyValues`, such as
      `ClearTextPassword`, whatever its value: empty, a placeholder, a word or the secret itself;
      a model sometimes flags such a name, and no rule reports a name made of words; it is freed
      from the value side of the assignment `key`, whose value it is, and of every assignment
      whose name names no secret and whose value holds it, and every other exclusion still cuts
      it, so a name a rule reports, such as `Password1`, which the keyword rule reads after
      `key=`, stays unmarked, in a token that a placeholder borders too; a name that names no
      secret, and a name in any other form, as in `NAME=...`, the reversed order or `name="..."`,
      are not marked;
    - `provider prefix`: a prefix a token shape declares, at the start of a token or right after an
      opening bracket `(`, `[`, `{` or `<`, and followed by `...`, whitespace, a backtick, a quote or
      the end of the text, as in `ghp_...` and `(ghp_...)`;
    - `placeholder`: a placeholder already in the text.

    Every marked region is cut down by the exclusions: the credential positions (URL userinfo
    passwords, credential-named query and fragment values, connection-string passwords, `curl -u`
    passwords, `/bot<id>:<token>` path segments and credential header values), every token-shape
    match the token-shape stage keeps (`TokenShapes.matches`), which leaves out a match that stands
    in for a token, the values read after a naming word or a pair word with the default reach and length of
    `Keywords` and without its stop at the end of a credential value, and after a naming word that
    is the last segment of a route before its query, the value side of every
    assignment outside a URL, and every value `Entropy` reports with its default settings and the
    stage's naming words. A quoted argument of a call assigned to a name that names a secret for
    `KeyValues`, on the line of the call, is cut out too when it is a hex id of 32, 40 or 64
    digits, no filler and not itself the value of an assignment (`call_arguments`), so a model
    finding on such a key stands. Under a name that names no secret for `KeyValues`, five values
    are the exception: a URL value is judged part by part, as a URL
    elsewhere is, a value that opens with a Markdown link is judged as the same link standing
    alone up to the link's `)`, a prefixed digest value is marked, and so is a bare hex id of 32,
    40 or 64 digits that the text also shows where the stage marks it, provided the assignment
    stands outside every HTML comment: the same characters in the same case stand once more at
    another place, with no letter or digit of any alphabet touching them, wholly inside one
    `url part` or `hex id` the stage marks, or inside the id of a `comment marker` it marks, in its
    reading without the assigned ids, as in
    `site-challenge=<id>` beside `https://app.example.com/.well-known/site-challenge/<id>`; the
    assigned id alone is marked `hex id`, tested without the punctuation a sentence puts after it,
    and every other exclusion still cuts it, so a value a rule reports, such as the one after
    `key=`, stays unmarked. The id is freed also in the value of every other assignment that
    holds it, as in `Body: site-challenge=<id>`, behind a URL or a Markdown link that value opens
    with too, unless that assignment's name names a secret. The value of a public verification
    record is the fifth: it is marked `verification record` and freed in its own assignment and in
    every assignment whose value holds it, as the shown hex id is, and every other exclusion still
    cuts it, so it stays unmarked after a naming word, where `Keywords` would read it but for its
    stop at the end of a credential value or but for the naming word being the last segment of a
    route before its query, and where `Entropy` reports it, which happens only where
    its name and value stand in separate tokens. A record value that is also a hex id or a uuid is
    marked as a record alone, in every form, and a record mark shows no assigned hex id. A count
    is freed in the value of every assignment that holds it, under any name: under a name that names
    a secret, less every character `KeyValues` reports in the text, and not at all where a
    placeholder keeps `KeyValues` from reading the assignment, as in
    `DB_PASSWORD: 52/714[redacted secret 1]`. A filler value is freed from the value side of its own
    assignment under any name, a name that names a secret included, and stays unmarked where that
    assignment stands inside the value of another one. A port value and an endpoint list are freed
    in the value of every assignment that holds them, unless that assignment's name names a secret.
    A setting name is freed as a shown hex id is, from the value side of the assignment `key` it is
    the value of and of every assignment whose name names no secret and whose value holds it, and
    every other exclusion still cuts it. Any other bare hex id or uuid that is no filler stays
    unmarked, because a secret has that shape too, and so does one that is only assigned, once or
    more. A command substitution assigned whole, as in
    `TOKEN=$(curl -s https://auth.example.com/token)`, is no value of its own under any name: what
    stands inside it is judged part by part, so the host and path of such a URL are marked. The
    first four exclusions come from the same recognizers and the same value end the rule stages
    use, and they hold in a token that a placeholder borders too, where the rule stages report
    nothing, an assignment value apart from what the exceptions above free in it; the fifth is what
    `Entropy` itself reports, and the last is read by `call_arguments`, which no rule stage uses. So no
    part of a value the rule stages report with their default settings is ever marked. A `Keywords`
    or `Entropy` step set to report more than its defaults keeps its own findings, because a veto
    cuts only the step it wraps.

    The stage sets `veto_only`, so a redactor accepts it only as the `by=` of a veto.

    Attributes:
        name: The stage name, `allowlist`.
        veto_only: Always `True`.
        placeholder: The placeholder form whose placeholders are hard delimiters.
        naming_words: The naming words whose values and identifier words are never marked and whose
            record endings name the public verification records it marks.
        token_shapes: The token shapes whose matches are never marked and whose prefixes are.
    """

    name = 'allowlist'
    veto_only = True

    def __init__(
        self,
        *,
        naming_words: NamingWords | None = None,
        token_shapes: Sequence[TokenShape] | None = None,
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
    ) -> None:
        """Set the stage up.

        Args:
            naming_words: The naming words; the built-in English and Russian words when omitted.
                Give the same words the `Keywords`, `KeyValues` and `Entropy` stages of the
                pipeline use.
            token_shapes: The token shapes; the built-in table when omitted. Give the same shapes
                the `TokenShapes` stage of the pipeline uses.
            placeholder: The placeholder form the redactor uses.
        """
        self.placeholder = placeholder
        self.token_shapes = builtin_token_shapes() if token_shapes is None else tuple(token_shapes)
        self._token_shape_stage = TokenShapes(self.token_shapes, placeholder=placeholder)
        self.naming_words = NamingWords.builtin() if naming_words is None else naming_words
        self._naming_values = NamingValues(self.naming_words, max_gap=DEFAULT_MAX_GAP, min_length=DEFAULT_MIN_LENGTH)
        self._key_values = KeyValues(naming_words=self.naming_words, placeholder=placeholder)
        self._entropy = Entropy(naming_words=self.naming_words, placeholder=placeholder)
        self._private_keys = PrivateKeys(placeholder=placeholder)
        sensitive = {prefix for shape in self.token_shapes if not _ignores_case(shape) for prefix in shape.prefixes}
        insensitive = {prefix for shape in self.token_shapes if _ignores_case(shape) for prefix in shape.prefixes}
        self._prefixes = tuple(
            pattern
            for pattern in (_prefix_pattern(sensitive, 0), _prefix_pattern(insensitive, re.IGNORECASE))
            if pattern is not None
        )

    def detect(self, text: str, /) -> list[Span]:
        """Mark the harmless regions of a text.

        The public verification records of the text (`verification_records`) are read first, and
        their values are marked as `verification record` and freed in every assignment whose value
        holds them unless that assignment's name names a secret (`_assigned_value`), in every
        reading. The text is read once; when it assigns a bare hex id that is no record value
        outside every HTML comment (`_assigned_hex_ids`) and that reading marks the same id at
        another place, in a URL part, as a hex id or inside the id of a comment marker
        (`_shown_hex_ids`), it is read once more with those assigned ids marked too, each freed the
        same way. The ids that reading marks show no other id, and a record mark shows none, so no
        third reading is needed. The counts of the text (`_counts.counts`) are read once too, and
        marked as `count` and freed in every assignment whose value holds them in both readings, and
        so are the filler values of the text (`_fillers.filler_values`), marked as `filler`, and the
        setting names of the text (`_setting_names`), marked as `setting name` in both readings.

        Args:
            text: The text to search.

        Returns:
            The marked regions, sorted by start, each cut down by the exclusions.
        """
        view = TextView(text, self.placeholder)
        separators = _list_separators(view)
        records = sorted(record.value for record in verification_records(view, self.naming_words))
        counts = read_counts(view, self._private_keys)
        fillers = filler_values(view, self._private_keys)
        names = self._setting_names(view)
        spans = self._spans(view, separators, frozenset(), records, counts, fillers, names)
        candidates = self._assigned_hex_ids(view, records)
        if candidates:
            marker_ids = [value for _, value in self._comment_markers(text)]
            shown = _shown_hex_ids(text, candidates, spans, marker_ids)
            if shown:
                spans = self._spans(view, separators, shown, records, counts, fillers, names)
        return sorted(set(spans), key=lambda span: (span.start, span.end, span.kind))

    def _spans(
        self,
        view: TextView,
        separators: list[Interval],
        shown: frozenset[Interval],
        records: Sequence[Interval],
        counts: Sequence[Interval],
        fillers: Sequence[Interval],
        names: Sequence[Interval] = (),
    ) -> list[Span]:
        """Return the marked regions of a text, with the assigned hex ids in `shown` marked as `hex id` too.

        The record values in `records` (sorted) are marked as `verification record` and freed as the
        shown hex ids are. The counts in `counts` (`_counts.counts`) are marked as `count` and freed
        in every assigned value that holds them (`_assigned_value`). The filler values in `fillers`
        (`_fillers.filler_values`) are marked as `filler`. The setting names in `names`
        (`_setting_names`) are marked as `setting name`, freed as the shown hex ids are and cut by
        every other exclusion.
        """
        excluded = self._excluded(view, shown, records, counts)
        spans = [
            Span(start, end, kind)
            for region, kind in self._regions(view, separators, shown, records, counts, fillers)
            for start, end in subtract(region, excluded)
        ]
        if names:
            kept = self._excluded(view, shown | frozenset(names), records, counts)
            spans += (Span(start, end, SETTING_NAME_KIND) for name in names for start, end in subtract(name, kept))
        spans += (Span(start, end, URL_PART) for start, end in self._behind_password_placeholders(view))
        return spans

    def _assigned_hex_ids(self, view: TextView, records: Sequence[Interval]) -> list[Interval]:
        """Return the assigned values outside every HTML comment that are a bare hex id and no record value.

        The value is tested without the punctuation a sentence puts after it
        (`strip_trailing_marks`), and the interval returned is the hex id alone. The name plays no
        part here: under a name that names a secret, `_assigned_value` keeps a hex id that is no
        filler in the value unmarked whatever the text shows. An assignment whose value starts inside an HTML comment
        (`html_comments`) gives none, and neither does the value of a public verification record in
        `records`, which is marked as a record instead. Such a value is hex digits followed by at most a sentence
        mark and a closer, and none of them is the `<` that opens a comment, so a value that starts
        outside every comment lies wholly outside every comment.
        """
        text = view.text
        comments = list(html_comments(text))
        comment_starts = [start for start, _ in comments]
        taken = set(records)
        found: list[Interval] = []
        for assignment in assignments(view):
            start, end = assignment.value
            form_end = strip_trailing_marks(text, start, end)
            if (
                HEX_ID.fullmatch(text, start, form_end) is not None
                and (start, form_end) not in taken
                and not inside_any(comments, comment_starts, start)
            ):
                found.append((start, form_end))
        return found

    def _excluded(
        self,
        view: TextView,
        shown: frozenset[Interval] = frozenset(),
        records: Sequence[Interval] = (),
        counts: Sequence[Interval] = (),
    ) -> list[Interval]:
        """Return the characters of a text that are never marked, merged and sorted.

        The assigned hex ids in `shown` and the record values in `records` are freed in every
        assignment whose value holds them, unless that assignment's name names a secret
        (`_assigned_value`), and so are the setting names a reading hands it in `shown`. The counts
        in `counts` are freed in every assignment whose value holds them, under a name that names a
        secret less every character `KeyValues` reports in the text.
        The port values and endpoint lists of the text (`_connection_parts`) are freed as the shown
        hex ids are. The `jdbc:` prefixes before the URLs of the text are left to the URL reading
        with the URLs, so an assigned value that opens with a JDBC URL leaves its prefix as it
        leaves its URL. A quoted argument of a call assigned to a name that names a secret for
        `KeyValues` (`call_arguments`) is never marked when it is a hex id of 32, 40 or 64 digits as
        a whole, no filler and not itself the value of an assignment.
        """
        urls = union(
            [
                *((url.start, url.end) for url in view.urls),
                *_list_separators(view),
                *jdbc_prefixes(view.text, view.urls),
            ]
        )
        links = link_targets(view)
        freed = union([*shown, *records, *(part for part, _ in _connection_parts(view))])
        plain_counts: list[Interval] = []
        secret_counts: list[Interval] = []
        closed = None
        if counts:
            plain_counts = union(counts)
            reported = union([(span.start, span.end) for span in self._key_values.detect(view.text)])
            secret_counts = _subtract_all(plain_counts, reported)
            closed = ClosedTokens(view)
        found = assignments(view)
        assigned = {item.value for item in found}
        secret_values = [item.value for item in found if self._key_values.name_kind(view.text[slice(*item.name)]) is not None]
        return union(
            [
                *((position.start, position.end) for position in credential_positions(view)),
                *(
                    part
                    for assignment in found
                    for part in self._assigned_value(view, assignment, urls, links, freed, plain_counts, secret_counts, closed)
                ),
                *(
                    argument
                    for argument in call_arguments(view, secret_values)
                    if argument not in assigned
                    and HEX_ID.fullmatch(view.text, *argument) is not None
                    and not is_filler(view.text, *argument)
                ),
                *((span.start, span.end) for span in self._token_shape_stage.matches(view.text)),
                *((value.start, value.end) for value in self._naming_values.find(view)),
                *((span.start, span.end) for span in self._entropy.detect(view.text)),
            ]
        )

    def _behind_password_placeholders(self, view: TextView) -> list[Interval]:
        """Return what the stage marks behind the password of every URL whose userinfo password is a placeholder.

        A placeholder ends a token, so the text behind it is read as no URL, and its exclusions as
        those of a token that holds no URL: a query parameter there reads as an assignment whose
        value runs on into the next URL of a list. The marks returned are those the stage makes in
        the text with each such placeholder written as a password of letters
        (`_urls_behind_password_placeholders`), cut down by the exclusions of that text, inside each
        such URL and the list separator after it, so those URLs are marked exactly as the raw URLs
        are and no other part of the text is read differently.
        """
        raw, urls = _urls_behind_password_placeholders(view, self.placeholder)
        if not urls:
            return []
        separators = _list_separators(raw)
        ends = {url.end for url in urls}
        extents = union(
            [
                *((url.start, url.end) for url in urls),
                *(separator for separator in separators if separator[0] in ends),
            ]
        )
        parts = [
            part for region, kind in self._regions(raw, separators) if kind == URL_PART for part in intersect(region, extents)
        ]
        return _subtract_all(parts, self._excluded(raw))

    def _assigned_value(
        self,
        view: TextView,
        assignment: Assignment,
        urls: list[Interval],
        links: dict[int, int],
        shown: Sequence[Interval],
        counts: Sequence[Interval] = (),
        secret_counts: Sequence[Interval] = (),
        closed: ClosedTokens | None = None,
    ) -> list[Interval]:
        """Return the parts of an assigned value that are never marked.

        A value that is filler as a whole (`is_filler`) has no such part, under any name. Otherwise,
        under a name that names a secret for `KeyValues`, that is the whole value less the counts in
        `secret_counts`, the counts of the text less every character `KeyValues` reports in it; the
        whole value stays when `closed`, the closed tokens of the text, holds the value or the
        token the name starts in (`ClosedTokens.reportable`), because a placeholder there keeps
        `KeyValues` from reading the assignment at all. Under any other
        name, a value that is a URL, or a list of URLs, is left to the URL reading, which marks its
        harmless parts and never its credential positions; a value that opens with a Markdown link
        (`_opening_link_end`, over the link syntax `links` holds) is judged as the same link
        standing alone, its label and target marked or left as they are there, while what follows
        the link's `)` is never marked, a shown hex id and a count apart; a value that is a prefixed digest,
        such as `sha256:...` or `app@sha256:...`, is no secret; any other value, a bare hex id or
        uuid that is no filler included, is never marked, because a secret has that shape too. Each interval in
        `shown` (sorted, no two overlapping) is freed in every such plain-named value that holds it:
        in the value it is itself, in the value of an assignment it stands inside, as in
        `Body: site-challenge=id`, and behind the URL or the link a value opens with. It is a bare
        hex id the text also shows where the stage marks it (`_shown_hex_ids`), the value of a
        public verification record (`verification_records`), a port value or an endpoint list
        (`_connection_parts`), or a setting name a reading hands over (`_setting_names`); a value
        whose name names a secret frees none of them. Each count in `counts` (merged, sorted) is freed the same way in every
        plain-named value that holds it. The digest and the hex id are tested
        without the punctuation a sentence puts after a value, one unbalanced closer and one
        sentence mark in either order before whitespace or the end of the text
        (`strip_trailing_marks`), as in `(set NAME=digest).`. A value that opens with a command
        substitution, the stand-in that spans tokens and hides none of them
        (`TextView.hiding_stand_in`), is no value of its own here, under any name: what stands
        inside it is judged part by part, and every exclusion the rules read there still holds.
        """
        text = view.text
        start, end = assignment.value
        if view.stand_in_end(start) is not None and view.hiding_stand_in(start) is None:
            return []
        if is_filler(text, start, end):
            return []
        if self._key_values.name_kind(text[assignment.name[0] : assignment.name[1]]) is not None:
            if (
                closed is None
                or not any(low < end and start < high for low, high in secret_counts)
                or not closed.reportable(start, end, [assignment.name[0]])
            ):
                return [(start, end)]
            return subtract((start, end), secret_counts)
        if starts_url(text, start, end):
            parts = subtract((start, end), urls)
        elif (link_end := _opening_link_end(text, start, end, links)) is not None:
            parts = subtract((start, end), [(start, link_end)])
        else:
            form_end = strip_trailing_marks(text, start, end)
            if DIGEST.fullmatch(text, start, form_end) is not None:
                parts = subtract((start, end), [(start, form_end)])
            else:
                parts = [(start, end)]
        return _subtract_all(parts, union([*shown, *counts]) if counts else shown)

    def _regions(
        self,
        view: TextView,
        separators: list[Interval],
        shown: frozenset[Interval] = frozenset(),
        records: Sequence[Interval] = (),
        counts: Sequence[Interval] = (),
        fillers: Sequence[Interval] = (),
    ) -> Iterator[tuple[Interval, str]]:
        yield from ((placeholder, PLACEHOLDER) for placeholder in view.placeholders)
        for url in view.urls:
            kept = union(self._url_holes(view.text, url))
            yield from ((part, URL_PART) for part in subtract((url.start, url.end), kept))
        yield from ((separator, URL_PART) for separator in separators)
        yield from ((target, LINK_TARGET) for target in _link_targets(view))
        taken = set(records)
        wholes = [whole for whole in _whole_values(view) if whole[0] not in taken]
        yield from wholes
        yield from ((value, RECORD) for value in records)
        yield from ((marker, COMMENT_MARKER_KIND) for marker, _ in self._comment_markers(view.text))
        yield from ((count, COUNT_KIND) for count in counts)
        yield from _connection_parts(view)
        yield from ((prefix, URL_PART) for prefix in jdbc_prefixes(view.text, view.urls))
        yield from ((value, HEX) for value in sorted(shown))
        yield from ((name, HEADER_NAME_KIND) for name in _header_names(view.text))
        yield from ((run, BOX_DRAWING_KIND) for run in self._box_drawing_runs(view))
        if fillers:
            marked_as_id = {*taken, *shown, *(value for value, kind in wholes if kind in {HEX, UUID_KIND})}
            yield from ((filler, FILLER_KIND) for filler in fillers if filler not in marked_as_id)
        for pattern in self._prefixes:
            yield from ((match.span(), PROVIDER_PREFIX) for match in pattern.finditer(view.text))

    def _url_holes(self, text: str, url: Url) -> Iterator[Interval]:
        """Yield the parts of a URL that are never marked, whatever the exclusions say.

        They are the password; the user, unless it is made only of letters joined by `-`, `_` or
        `.` as a name is, because people pass a token as the user, alone or before a fixed word as
        the password; the values of connection parameters; and the values of query and fragment
        parameters whose name names a credential.
        """
        if url.password is not None:
            yield url.password
        if url.user is not None and not is_word(text, *url.user):
            yield url.user
        yield from (parameter.value for parameter in url.parameters if parameter.value is not None)
        for parameter in (*url.query, *url.fragment_parameters):
            if parameter.value is not None and self._names_credential(text[parameter.name[0] : parameter.name[1]]):
                yield parameter.value

    def _box_drawing_runs(self, view: TextView) -> list[Interval]:
        """Return the runs of box-drawing characters of a text that the stage marks, before the exclusions cut them.

        A run (`BOX_DRAWING`) is left out whole when a letter or a digit of any alphabet touches it
        (`glued`), when characters other than whitespace stand right before and right after it, the
        start and the end of the text counting as whitespace, when it shares a character with a
        block the private-key stage reports, and when it shares one with a part of a URL the stage
        never marks (`_url_holes`). The blocks and the URL parts are read only when a run is left to test.
        """
        text = view.text
        runs = [match.span() for match in BOX_DRAWING.finditer(text)]
        runs = [(start, end) for start, end in runs if not glued(text, start, end) and not _enclosed(text, start, end)]
        if not runs:
            return []
        kept = [
            *((span.start, span.end) for span in self._private_keys.detect(text)),
            *(hole for url in view.urls for hole in self._url_holes(text, url)),
        ]
        return [(start, end) for start, end in runs if not any(low < end and start < high for low, high in kept)]

    def _comment_markers(self, text: str) -> Iterator[tuple[Interval, Interval]]:
        """Yield the markers of the marker comments of a text whose label names no secret for `KeyValues`.

        A marker comment is an HTML comment (`html_comments`) whose whole text is `_COMMENT_MARKER`.
        The colon glued to the id makes the pair one token and no assignment, so the token is no hex id
        as a whole and no rule reads the id as an assigned value. Each marker is yielded with its id:
        the marker runs from the first letter of the label through the last digit of the id, the
        blanks, the `<!--` and the `-->` left out, and the exclusions then cut out of it whatever a
        rule stage reports. The markers come sorted, and no two touch.
        """
        for start, end in html_comments(text):
            match = _COMMENT_MARKER.fullmatch(text, start, end)
            if match is not None and self._key_values.name_kind(match['label']) is None:
                yield (match.start('label'), match.end('value')), match.span('value')

    def _setting_names(self, view: TextView) -> list[Interval]:
        """Return the names of the XML `key`/`value` attribute pairs whose name names a secret for `KeyValues`.

        The value plays no part: a name is kept beside an empty value and beside a placeholder, as a
        first pass leaves it, as well as beside any other value (`attribute_names`).
        """
        text = view.text
        return [name for name in attribute_names(view) if self._key_values.name_kind(text[name[0] : name[1]]) is not None]

    def _names_credential(self, name: str) -> bool:
        return credential_parameter_kind(name) is not None or self._key_values.name_kind(name) is not None


def _connection_parts(view: TextView) -> list[tuple[Interval, str]]:
    """Return the port values and Redis endpoint lists of a text, each with its kind.

    A port value (`port_parameters`) is marked as `port`, and an endpoint list (`endpoint_lists`)
    whose first character lies in no URL as `endpoints`. Both are freed in the value of every
    assignment that holds them unless that assignment's name names a secret. An endpoint list
    inside a URL is left to the URL reading, which marks it as a `url part` or leaves it unmarked
    as the value of a connection parameter.
    """
    return [
        *((port, PORT_KIND) for port in port_parameters(view.text, assignments(view))),
        *(((start, end), ENDPOINTS_KIND) for start, end in endpoint_lists(view.text) if view.url_containing(start) is None),
    ]


def _enclosed(text: str, start: int, end: int) -> bool:
    """Tell whether characters other than whitespace stand right before and right after an interval.

    Returns:
        Whether both neighbors exist and neither is whitespace; the start and the end of the text count as whitespace.
    """
    return start > 0 and end < len(text) and not text[start - 1].isspace() and not text[end].isspace()


def _subtract_all(parts: Iterable[Interval], removed: Sequence[Interval]) -> list[Interval]:
    return [piece for part in parts for piece in subtract(part, removed)]


def _urls_behind_password_placeholders(view: TextView, placeholder: PlaceholderFormat) -> tuple[TextView, tuple[Url, ...]]:
    """Read the URLs whose userinfo password is a placeholder as their raw form reads.

    A placeholder ends a token, so after a first pass the URL reading sees `scheme://user:` and,
    behind the placeholder, a token `@host:port/path` that is no URL. This reading writes the
    placeholders that stand between a `:` and an `@` as passwords of letters (`write_as_passwords`)
    and reads the text again, so a URL whose password was replaced gets its host, port, path and
    parameters back, with the same offsets. A written placeholder that the new reading does not
    read as the whole password of a URL, as one in a path, is a placeholder again, and the text is
    read once more without it, so every other placeholder still ends a token. The reading is for
    the allowlist alone: the rule stages keep reading such a token as closed and report nothing in it.

    Args:
        view: The view of the text.
        placeholder: The placeholder form of the view.

    Returns:
        The view of the text with the placeholders that are URL passwords written as letters, and
        the URLs whose password is one of them; the view itself and no URL when there is none.
    """
    written = placeholders_between_colon_and_at(view.text, view.placeholders)
    while written:
        raw = TextView(write_as_passwords(view.text, written), placeholder)
        urls = tuple(url for url in raw.urls if url.password in written)
        passwords = tuple(sorted({url.password for url in urls if url.password is not None}))
        if passwords == written:
            return raw, urls
        written = passwords
    return view, ()


def _list_separators(view: TextView) -> list[Interval]:
    """Return the `;` and `,` that join the URLs of a list in one token, as in `amqp://...//;amqp://...//`.

    The URL reading ends each URL of such a list at the separator before the next one, so a
    separator is the one character between a URL and the URL that starts right after it.
    """
    text = view.text
    return [
        (first.end, second.start)
        for first, second in pairwise(view.urls)
        if second.start == first.end + 1 and text[first.end] in ';,'
    ]


def _link_targets(view: TextView) -> Iterator[Interval]:
    """Yield the targets of Markdown links and reference definitions that name no URL scheme.

    A link target ends at its closing `)` or at the first whitespace, which starts its title. A
    reference definition counts only as a whole line whose target holds `.`, `/` or `#`, because a
    chat line such as `[name]: ...` names a person, not a link.
    """
    text = view.text
    for middle, close in link_targets(view).items():
        start = middle + 2
        end = view.token_end(start)
        yield from _relative(text, start, min(end, close))
    for match in _REFERENCE_DEFINITION.finditer(text):
        start, end = match.span('target')
        if any(text.find(mark, start, end) >= 0 for mark in _PATH_MARKS):
            yield from _relative(text, start, end)


def _opening_link_end(text: str, start: int, end: int, links: dict[int, int]) -> int | None:
    """Return where the Markdown link a value opens with ends, just past its `)`, or `None` when it opens with none.

    The value opens with a link when its first character is the `[` that opens the label of a
    `[label](target)` the link reading takes for a link (`links`, as `link_targets` returns them),
    brackets inside the label included, and the `)` that closes the target lies inside the value,
    as in `[label](target)`, `[[label]](target)` and `[label](target).`.
    """
    if text[start] != '[':
        return None
    depth = 0
    for offset in range(start, end):
        if text[offset] == '[':
            depth += 1
        elif text[offset] == ']':
            depth -= 1
            if depth == 0:
                close = links.get(offset)
                return close + 1 if close is not None and close < end else None
    return None


def _relative(text: str, start: int, end: int) -> Iterator[Interval]:
    if start < end and not starts_url(text, start, end):
        yield start, end


def _whole_values(view: TextView) -> Iterator[tuple[Interval, str]]:
    """Yield the token pieces that are a hex id, a digest, a uuid, a package file name or a bot command as a whole.

    A piece is a token split at Markdown link syntax, without the `[` or `(` it opens with; one
    more opening `<` or `{` is set aside. The piece is tested without the punctuation a sentence
    puts after a value, one unbalanced closer and one sentence mark in either order, before
    whitespace or the end of the text (`strip_trailing_marks`), as in `id.`, `(id)`, `(id).`,
    `(see id).` and `(It is in id.)`; a piece that a closing quote or backtick ends is tested with
    that punctuation. None
    of these values ends in such a character itself, so that one end decides.
    """
    text = view.text
    for token_start, token_end in view.tokens:
        for start, end in split_markdown(text, token_start, token_end):
            if text[start] in _OPENERS:
                start += 1
            form_end = strip_trailing_marks(text, start, end)
            kind = _whole_value_kind(text, start, form_end)
            if kind is not None:
                yield (start, form_end), kind


def _whole_value_kind(text: str, start: int, end: int) -> str | None:
    for shape, kind in _WHOLE_VALUES:
        if start < end and shape.fullmatch(text, start, end) is not None:
            return kind
    return None


def _shown_hex_ids(
    text: str, assigned: Sequence[Interval], spans: Sequence[Span], marker_ids: Sequence[Interval]
) -> frozenset[Interval]:
    """Return the assigned hex ids that the text also shows where the stage marks it.

    An assigned hex id is shown when the same characters, in the same case, stand once more at
    another place, as a whole run of letters and digits that no letter or digit of any alphabet
    touches (`str.isalnum`), wholly inside one `url part` or `hex id` region of the reading given
    (`spans`), or inside the id of a `comment marker` region, as the last path segment of
    `https://app.example.com/.well-known/site-challenge/<id>`, a commit id standing alone or the
    id of `<!-- review-state:<id> -->` is. Of a `comment marker` region only the part inside the id
    of its marker (`marker_ids`, sorted, no two touching) is walked, because its label and colon
    show no id; the region is the one the exclusions have cut, so an id a rule reports shows
    nothing. Each region is walked once and each whole run in it looked up among the assigned ids,
    so the work stays linear in the text.
    """
    places: dict[str, set[Interval]] = {}
    for start, end in assigned:
        places.setdefault(text[start:end], set()).add((start, end))
    regions = {(span.start, span.end) for span in spans if span.kind in {URL_PART, HEX}}
    regions.update(
        piece for span in spans if span.kind == COMMENT_MARKER_KIND for piece in intersect((span.start, span.end), marker_ids)
    )
    shown: set[Interval] = set()
    for low, high in sorted(regions):
        position = low
        while position < high:
            if not text[position].isalnum() or (position > 0 and text[position - 1].isalnum()):
                position += 1
                continue
            stop = position + 1
            while stop < high and text[stop].isalnum():
                stop += 1
            if stop == len(text) or not text[stop].isalnum():
                shown.update(place for place in places.get(text[position:stop], ()) if place != (position, stop))
            position = stop
    return frozenset(shown)


def _header_names(text: str) -> Iterator[Interval]:
    for match in _BACKTICKED.finditer(text):
        if HEADER_NAME.fullmatch(text, *match.span('name')) is not None:
            yield match.span('name')
    for match in _HEADER_FLAG.finditer(text):
        yield match.span('name')

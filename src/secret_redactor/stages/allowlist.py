"""The stage that marks harmless shapes, so a veto takes them out of the findings of a model.

A model reads context, and now and then it flags what only looks like a secret: a commit id, a
digest, the host and path of a link. The allowlist marks such shapes, and `veto(model, by=Allowlist())`
removes their characters from the model's findings. It never marks a character a rule with its
default settings could report, the `scheme word` at the end of this text being the one exception:
the credential positions, the token-shape matches, the values read
after a naming word, read without the stop of `Keywords` at the end of a credential value and
after a naming word that is the last segment of a route before its query, and the
value side of every assignment are cut out of every region it marks, computed by the same
recognizers and the same value end the rule stages use, also in a token that a placeholder borders,
where the rules report nothing, and so is every value the entropy rule or the lone-password rule
reports with its default settings and the stage's endpoint suffixes. A URL userinfo password or a
query or fragment value under a name of `CREDENTIAL_PARAMETERS` that is a capitals stand-in, as
`YOUR_API_KEY`, is no credential position here and is marked with its URL, because no rule reports
it, unless the URL reading's own value runs on past it, as up to the `)` that closes a command
substitution. So is a URL userinfo password that shows the URL is an example
(`UrlExamples.leaves`): one of `url_example_words`, or the user name repeated in lowercase ASCII
letters, at a local or documentation host, or the template pair of `url_template_users` and
`url_template_passwords` at any host. A quoted argument of a
call assigned to a name that names a secret is never marked either when `KeyValues` reports it, or
when it is a hex id of 32, 40 or 64 digits that stands on the line of the call, is no filler and is
no assignment of its own, so a model finding on such an argument stands. Under a name that names no
secret, a URL value is judged part by part,
a value that opens with a Markdown link is judged as the same link standing alone, a prefixed
digest is marked, and so is a path or a file name that joins a uuid to plain parts, and a path that
the entropy rule leaves because of a content address it holds, because no rule reports any of them;
where such a path is a route, the entropy rule reads it piece by piece and may report a piece of it,
as `k8s/<hex>` in `cache_dir: /srv/k8s/<hex>/out`, and that piece stays unmarked.
The whole marker a tool leaves in an HTML comment that holds nothing else,
`<!-- label:id -->`, is marked too, its label, its colon and a hex id of 32 or 64 digits glued to
the colon, as a `comment marker`, unless the label names a secret. A bare hex id assigned to a name that names no
secret outside an HTML comment is marked too when the same text also shows it where the stage
marks it, in a URL, standing alone or as the id of such a marker, because the reader gets it there
anyway; it stays unmarked wherever a rule could report it, where `Keywords` would read it but for
its stop at the end of a credential value or but for the naming
word being the last segment of a route before its query, and inside a value whose name names a
secret. One whose name says it is a digest, as in `head_sha: <id>`, is marked the same way though
the text shows it nowhere else (`_digest_names.named_hex_ids`). The value of a public verification
record, the string a provider issues to be published so that it can check who controls a site or a domain, as in
`example-site-verification=...`, is marked too, outside every HTML comment and with the same
exclusions, and needs no second occurrence in the text. So are the public key token of an assembly
name, a public key and a page cursor under a setting name that ends in a plain ending of the naming
words, as in `PublicKeyToken=...`, `PublicKey = ...` and `"nextPageToken": "..."`, as `public key
token`, `public key` and `page cursor`, unless the value shares its token component with its name.
So is a count, two numbers of at most three digits joined as in `12 → 57` or `37 of 90`, or a
percentage of at most three digits, standing as a word with no digit group right before or after
it, and two numbers outside a chain of three numbers or more, under any assignment name, but for
what a rule reports. So are the digits of a whole assigned value of at most twelve digits by default
under a name ending in `tokens`, `token count` or `token limit`,
a usage or limit figure of a model API, as a `token count`, and the label of a Markdown link that is
the start of the hex id its own target ends in, an abbreviated commit id, as a `hex id`. A run of
box-drawing characters, as in
the border of a table drawn in a terminal, is marked too, wherever no letter or digit touches it,
whitespace or an end of the text stands on at least one side of it and no exclusion cuts it, outside
every private key block and outside the parts of a URL the stage never marks. The name a Kubernetes
controller gives a workload or a machine, words and the generated tail it draws, as in
`payments/billing-api-...`, is marked too as a token of its own, because the entropy rule leaves it,
unless an exclusion cuts it. So is a stack frame as the JVM prints it with a source line, as in
`org.example.queue.Sender.runOnce(Sender.java:243)`, as a token of its own or a piece of one, for the same
reason and with the same exclusions. A dummy value of one
letter or digit repeated sixteen times or more, alone or after up to three short labels, or a uuid
of one repeated hexadecimal digit, is marked `filler` under any name, because no rule reports it,
outside the credential positions and every private key block. A mail address of word and digit parts
and an account's no-reply address, as a commit trailer writes it, are marked wherever they stand apart
outside a URL, because the entropy rule leaves them, and in the value of an assignment whose name names
no secret. A name of the storage bucket form right after a bucket word, as in `the key for the
bucket ab3cdef7-metrics-backups`, is marked `resource name`, because no rule reports it there. A
reference to an issue or pull request of another repository in the form GitHub links, as in
`acme/widgets#7`, is marked `issue reference` as a token of its own or a piece of one, and as the value of
an assignment whose name names no secret, unless an exclusion cuts it. An issue key right after a link
phrase of `link_phrases`, as in `relates to PROJ-12`, is marked `issue key`, because no rule reports it
there, unless an exclusion cuts it.
The port of a key-value connection string beside a documented parameter, the host list that opens a
Redis connection string, the `jdbc:` prefix of a JDBC URL and a host value the entropy rule leaves (a host under a listed
endpoint ending, a host list or a SQL Server server value) are marked too, because no rule reports
them, except inside the value
of an assignment whose name names a secret. The name of the
`key="NAME" value="VALUE"` attribute pair of an XML element is marked `setting name` when it names a
secret, whatever its value, because no rule reports a name made of words and the first field of a
pair names nothing, and it stays unmarked wherever an exclusion cuts it. The scheme word
of an `Authorization` header and the blanks after it, as `Bearer ` before a value the header rule
reports, are marked `scheme word`, so a model finding that takes the word with the value is cut back
to the value; only the credential positions and the token-shape matches cut that mark, so it can
stand on a word a rule stage reports too, which that stage still replaces.
"""

import re
from collections.abc import Collection
from collections.abc import Iterator
from collections.abc import Mapping
from collections.abc import Sequence

from secret_redactor._intervals import Interval
from secret_redactor._intervals import intersect
from secret_redactor._intervals import subtract
from secret_redactor._intervals import union
from secret_redactor._occurrences import glued
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages._allowlist_exclusions import Exclusions
from secret_redactor.stages._allowlist_regions import BOX_DRAWING_KIND
from secret_redactor.stages._allowlist_regions import COMMENT_MARKER_KIND
from secret_redactor.stages._allowlist_regions import COUNT_KIND
from secret_redactor.stages._allowlist_regions import DEFAULT_MAX_TOKEN_COUNT_LENGTH
from secret_redactor.stages._allowlist_regions import DEFAULT_MIN_HEX_LABEL_LENGTH
from secret_redactor.stages._allowlist_regions import FILLER_KIND
from secret_redactor.stages._allowlist_regions import HEADER_NAME_KIND
from secret_redactor.stages._allowlist_regions import HEX
from secret_redactor.stages._allowlist_regions import ISSUE_KEY_KIND
from secret_redactor.stages._allowlist_regions import LINK_TARGET
from secret_redactor.stages._allowlist_regions import PLACEHOLDER
from secret_redactor.stages._allowlist_regions import PROVIDER_PREFIX
from secret_redactor.stages._allowlist_regions import RECORD
from secret_redactor.stages._allowlist_regions import RESOURCE_NAME_KIND
from secret_redactor.stages._allowlist_regions import SCHEME_WORD_KIND
from secret_redactor.stages._allowlist_regions import SETTING_NAME_KIND
from secret_redactor.stages._allowlist_regions import TOKEN_COUNT_KIND
from secret_redactor.stages._allowlist_regions import URL_PART
from secret_redactor.stages._allowlist_regions import UUID_KIND
from secret_redactor.stages._allowlist_regions import assigned_hex_ids
from secret_redactor.stages._allowlist_regions import commit_labels
from secret_redactor.stages._allowlist_regions import connection_parts
from secret_redactor.stages._allowlist_regions import header_names
from secret_redactor.stages._allowlist_regions import list_separators
from secret_redactor.stages._allowlist_regions import marked_addresses
from secret_redactor.stages._allowlist_regions import relative_link_targets
from secret_redactor.stages._allowlist_regions import shown_hex_ids
from secret_redactor.stages._allowlist_regions import subtract_all
from secret_redactor.stages._allowlist_regions import token_counts
from secret_redactor.stages._allowlist_regions import urls_behind_password_placeholders
from secret_redactor.stages._allowlist_regions import whole_values
from secret_redactor.stages._assignments import attribute_names
from secret_redactor.stages._client_ports import DEFAULT_CLIENT_PORTS
from secret_redactor.stages._client_ports import client_ports_setting
from secret_redactor.stages._counts import counts as read_counts
from secret_redactor.stages._digest_names import named_hex_ids
from secret_redactor.stages._endpoint_suffixes import DEFAULT_ENDPOINT_SUFFIXES
from secret_redactor.stages._endpoint_suffixes import endpoint_pattern
from secret_redactor.stages._endpoint_suffixes import endpoint_suffixes_setting
from secret_redactor.stages._entropy_shapes import UuidJoinBounds
from secret_redactor.stages._escaped_quotes import reads_escaped_quotes
from secret_redactor.stages._fillers import filler_values
from secret_redactor.stages._harmless import BOX_DRAWING
from secret_redactor.stages._html_comments import html_comments
from secret_redactor.stages._link_phrases import DEFAULT_LINK_PHRASES
from secret_redactor.stages._link_phrases import link_phrase_pattern
from secret_redactor.stages._link_phrases import link_phrases_setting
from secret_redactor.stages._link_phrases import linked_issue_keys
from secret_redactor.stages._mark_kind_words import DEFAULT_MARK_KIND_WORDS
from secret_redactor.stages._mark_kind_words import mark_kind_words_setting
from secret_redactor.stages._name_values import is_word
from secret_redactor.stages._naming_values import DEFAULT_MAX_GAP
from secret_redactor.stages._naming_values import DEFAULT_MIN_LENGTH
from secret_redactor.stages._naming_values import NamingValues
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._password_option_clients import DEFAULT_PASSWORD_OPTION_CLIENTS
from secret_redactor.stages._password_option_clients import password_option_clients_setting
from secret_redactor.stages._plain_values import marked_plain_values
from secret_redactor.stages._positions import credential_parameter_kind
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._positions import is_url_stand_in
from secret_redactor.stages._records import verification_records
from secret_redactor.stages._resource_names import DEFAULT_RESOURCE_WORDS
from secret_redactor.stages._resource_names import resource_names
from secret_redactor.stages._resource_names import resource_words_setting
from secret_redactor.stages._setting_names import names_value_alone
from secret_redactor.stages._text import TextView
from secret_redactor.stages._typography import SENTENCE_MARKS as TYPOGRAPHIC_SENTENCE_MARKS
from secret_redactor.stages._typography import plain_quotes
from secret_redactor.stages._url_examples import DEFAULT_URL_EXAMPLE_WORDS
from secret_redactor.stages._url_examples import DEFAULT_URL_TEMPLATE_PASSWORDS
from secret_redactor.stages._url_examples import DEFAULT_URL_TEMPLATE_USERS
from secret_redactor.stages._url_examples import UrlExamples
from secret_redactor.stages._url_examples import url_examples_setting
from secret_redactor.stages._urls import Url
from secret_redactor.stages._urls import jdbc_prefixes
from secret_redactor.stages._written_forms import WrittenForms
from secret_redactor.stages.auth_headers import AuthHeaders
from secret_redactor.stages.entropy import Entropy
from secret_redactor.stages.key_values import KeyValues
from secret_redactor.stages.lone_passwords import LonePasswords
from secret_redactor.stages.private_keys import PrivateKeys
from secret_redactor.stages.token_shapes import TokenShape
from secret_redactor.stages.token_shapes import TokenShapes
from secret_redactor.stages.token_shapes import builtin_token_shapes

__all__ = ['Allowlist']

_COMMENT_MARKER = re.compile(
    r'<!--[ \t]+(?P<label>[a-z]+-[a-z]+):(?P<value>[0-9a-fA-F]{64}|[0-9a-fA-F]{32})[ \t]+-->',
    re.ASCII,
)
"""The whole of a marker comment: blanks, a label of two lowercase words joined by `-`, a colon and,
glued to it, a hex id of 32 or 64 digits, blanks, as in `<!-- review-state:... -->`; a blank is a
space or a tab, so the comment is on one line."""

_PREFIX_START = r'(?<![^\s`"\'(\[{<])'
"""A prefix starts a token or stands right after an opening bracket, whatever precedes the bracket."""
_PREFIX_END = (
    r'(?:\.\.\.|' + ''.join(f'{re.escape(mark)}|' for mark in sorted(TYPOGRAPHIC_SENTENCE_MARKS)) + r'(?=[\s`"\']|\Z))'
)
"""A prefix with no body: `...` or the ellipsis character follows it, or whitespace, a backtick, a quote or the text's end."""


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
    """Marks harmless shapes for a veto, never a character a rule could report but a scheme word.

    The marked classes, each named by the kind of its spans:

    - `link target`: the target of a Markdown link or reference definition that names no URL
      scheme, such as `docs/setup.md` or `#installation`;
    - `url part`: every URL with its separators, its scheme, host, port, path segments, parameter
      names and the values of query and fragment parameters whose name names no credential, and the
      `;` or `,` that joins the URLs of a list; a user made only of letters joined by `-`, `_` or
      `.`, such as `deploy`, is marked too, while any other user, the password, the values of
      connection parameters such as `;user=app` and the values of credential-named parameters are
      never marked, but a URL userinfo password or a query or fragment value under a name of
      `CREDENTIAL_PARAMETERS` that is a capitals stand-in, as `YOUR_API_KEY`, is no credential
      position here and is marked with its URL, because no rule reports it, unless the URL
      reading's own value runs on past it, as up to the `)` that closes a command substitution, and
      so is a userinfo password that shows the URL is an example, as in
      `postgres://app:password@localhost/app`; a
      URL whose userinfo
      password is a placeholder, as a first pass leaves it, is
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
      shape below; a link label of 7 (`min_hex_label_length`) to 64 hex digits whose `[` starts the text or follows a
      space, a tab, a line feed or `(` is a hex id too when the last path segment of its own target
      is a hex id that starts with it in any case, as in
      `[1a2b3c4](https://git.example.com/app/commit/<40 digits>)` (`_allowlist_regions.commit_labels`);
      a hex id passed as a quoted argument of a call assigned to a name that names a
      secret is not marked when it stands on the line of the call, is no filler and is no
      assignment of its own (see the exclusions below); a hex id inside a token is marked in two
      cases: a bare hex id assigned to a
      name that names no secret, as in `site-challenge=id`, when the text also shows it, and one
      assigned to a name that says it is a digest, as in `head_sha: id` (see the exclusions below);
    - `digest`: a `sha1:`, `sha256:` or `sha512:` digest as a token, with the image name and `@`, or
      the option and `=`, before it, set apart as a hex id is, and the hash after
      `--discovery-token-ca-cert-hash` and a blank, which no rule reads, is marked whole outside the
      value side of an assignment, while after the option and `=` it is the value side of an
      assignment whose name names a secret and stays unmarked;
    - `uuid`: a uuid as a token of its own, set apart as a hex id is;
    - `joined uuid`: a path or a file name that joins a uuid to plain parts, as a token of its own or
      a piece of one, set apart as a hex id is: it holds `/`, or a `\\` before its last character, or
      ends in a dot and one to five ASCII letters and digits with at least one letter, and the
      entropy rule leaves it as a uuid joined to plain parts, as in `uploads/<uuid>.png`, so a model
      finding on it is cut; a piece inside a relative link target keeps `link target`, and a piece
      that starts or ends in a URL is left to the URL reading;
    - `hashed path`: a path that the entropy rule leaves because of a run of lowercase hexadecimal
      digits with a digit in it, as a token of its own or a piece of one, set apart as a hex id is:
      it opens with `/`, `\\`, `~`, `.` or a drive, ends in a dot and one to five ASCII letters, or is
      a reference pinned to a commit, as in `/var/lib/docker/overlay2/<hex>/merged` and
      `actions/checkout@<hex>`, so a model finding on it is cut; a path whose odd parts hold no such
      run, an image reference and a path glued to its name by `=` get no mark, and so does a path
      glued to its name by `:` unless it ends in such an extension, where the name and the `:` are
      marked with it; a piece inside a relative link target keeps `link target`, and a piece that
      starts or ends in a URL is left to the URL reading;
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
    - `workload name`: the name of a Kubernetes workload or of a machine it runs on with the tail
      Kubernetes generates for it (`WORKLOAD_NAME`), as in `payments/billing-api-7d9f8c6b5d-x2k4p`,
      as a token of its own or a piece of one, set apart as a hex id is; `Entropy` leaves such a
      name, so a model finding on it is cut, but where it reports the name with its brackets, as a
      namespaced name in `<...>` alone or any long name in `{...}` alone, the name stays unmarked;
      the mark has no length floor, so it also marks a short name the entropy rule never reports;
      a name a rule reads as a value, as after `password=`, stays unmarked, and so does a name
      inside a larger token piece, as in `{pod="..."}`, or the value of an assignment, as after
      `pod=` or `name:`, so a model finding there stays and the redactor then replaces every
      other occurrence of that name as a copy, a marked one included;
    - `issue reference`: a reference to an issue or pull request of another repository in the form
      GitHub links (`ISSUE_REFERENCE`), an account name, `/`, a repository name, `#` and a number, as in
      `acme/widgets#7` and `octo-org/octo-repo#26`, as a token of its own or a piece of one, set apart
      as a hex id is, so a model finding on it is cut and the bracket and period beside it come back,
      as in `(acme/widgets#7).`; the label of a Markdown link that is such a reference is marked the
      same way. The account name is 1 to 39 ASCII letters, digits and hyphens that neither starts nor
      ends with a hyphen, optionally with `_` and the 3 to 8 letters and digits of a managed account's
      short code; the repository name is 1 to 100 ASCII letters, digits, `.`, `-` and `_`. A full
      issue URL keeps `url part`, and a bare `#123`, `GH-26`, a path of three parts, `owner/repo@sha`
      and a reference glued to a name in one token, as in `ref=acme/widgets#7`, get no `issue
      reference` mark, and a key such as `GH-26` is marked only right after a link phrase (see
      `issue key`). Every
      exclusion still cuts the mark: under a name that names a secret and after a naming word the
      value gets no mark, and neither does a value a rule reports, as `Entropy` reports a long random
      value of this form. A login and a password written as one token of the form `name/word#digits`
      come back as written where only a model step covered them; a password that a field names stays
      replaced;
    - `stack frame`: a stack frame as the JVM prints it with a source line (`STACK_FRAME`), as in
      `org.example.queue.Sender.runOnce(Sender.java:243)`, as a token of its own or a piece of one, set
      apart as a hex id is; `Entropy` leaves such a frame, so a model finding on it is cut, also on a
      secret written in a frame's shape; every exclusion still cuts the mark, so a frame-shaped value in
      a credential position, read by `Keywords` after a naming word or standing as the value of an
      assignment stays unmarked, and a frame without a source line, or with a JSON-escaped line break
      glued to it, is not marked;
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
    - `public key token`: the sixteen hex digits or `null` that open the value of an assignment, in
      any form, whose name ends in the plain ending `public key token` of the stage's naming words,
      as in `PublicKeyToken=...]],`, the brackets and separators after it left out;
    - `public key`: the value of an assignment whose name ends in the plain ending `public key`, as
      `PublicKey` and `public_key` do, when it is one run of base64 or base64url characters without
      the punctuation a sentence puts after it, at any length;
    - `page cursor`: the value of an assignment whose name ends in any other plain ending, as
      `nextPageToken` and `continuationToken` do, when it is such a run; for the three, the assignment gives
      no value under the bounds of `plain_assignments` (an HTML comment, a value whose name names a
      secret, a credential position or a value a naming word reads, a token shape or a password
      shape glued in front of the ending), the value is not marked where it shares its token
      component with its name, as the first query value of a route that does not open with `/`
      and an argument glued into a call do (`marked_plain_values`), it keeps its kind where it is
      also a filler, a uuid or a run of hex digits, and a value that is also a record value stays a
      `verification record`;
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
      a lone number is never a count, because a PIN or a one-time code is one; the one exception by
      name is a `token count`;
    - `token count`: the digits of a whole assigned value of one to twelve (`max_token_count_length`) digits, with only
      closers, `,` or `;` after them, under a name whose last component is `tokens` or whose last
      two are `token count` or `token limit` (`name_components`), as in `"prompt_tokens": 1843` and
      `maxOutputTokens: 8192`, the usage and limit fields of the model APIs, where the value is a
      token component apart from the name, so a value glued into one component with its name, as in
      `create(max_tokens=1843)`, is none (`_allowlist_regions.token_counts`); it is freed as a count
      is, and every other exclusion still cuts it, so it stays unmarked where `KeyValues` reports it,
      as under `tokenLimit` for six characters or more; a lone number under any other name stays
      unmarked;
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
      the value of a verification record, a public key token, a public key or a page cursor;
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
      a comma, a list inside a URL and a list before any other name get no `endpoints` mark, and
      one of them that is a host value is marked `host`;
    - `host`: a host value the entropy rule leaves (`_allowlist_regions.documented_host`): a host
      list, a SQL Server server value, or one lowercase host name, optionally with a port, under an
      entry of `endpoint_suffixes`; marked as a token piece, as a `hex id` is, and as the value of
      an assignment outside a URL, without the punctuation a sentence puts after it, and freed in
      the value of every assignment that holds it unless that assignment's name names a secret;
      the value may have any length, so a short value the entropy rule never reads, as
      `db.example.com,1433`, is marked too; every other exclusion still cuts it, so a host a rule
      reports, a value read after a naming word and a host in a URL stay unmarked; a host that is
      a relative link target is marked `host` and `link target`, a host value that lies wholly
      inside an endpoint list keeps `endpoints` alone, and a joined uuid keeps that kind;
    - `setting name`: the name of the `key="NAME" value="..."` attribute pair of an XML element, as
      `KeyValues` reads it, when the name names a secret for `KeyValues`, such as
      `ClearTextPassword`, whatever its value: empty, a placeholder, a word or the secret itself;
      a model sometimes flags such a name, and no rule reports a name made of words; it is freed
      from the value side of the assignment `key`, whose value it is, and of every assignment
      whose name names no secret and whose value holds it, and every other exclusion still cuts
      it, so a name a rule reports stays unmarked, while a name after `key=` such as `Password1`
      is marked, in a token that a placeholder borders too; a name that names no
      secret, and a name in any other form, as in `NAME=...`, the reversed order or `name="..."`,
      are not marked;
    - `scheme word`: the scheme word of an `Authorization` header and the blanks after it, as
      `Bearer ` in `Authorization: Bearer ...`, wherever `AuthHeaders` reports the value after it as
      the header reader ends that value (`AuthHeaders.scheme_words`), so a model finding that takes
      the word with the value is cut back to the value the rule replaces; the mark is cut only by the
      credential positions and the token-shape matches, not by the other exclusions below, so it
      stands under
      `"Authorization": "..."` too, where the whole assigned value is otherwise never marked;
    - `no reply address`: an account's no-reply address, as code hosts write it for a commit author,
      digits, `+` or `-`, a login of 1 to 39 characters, optionally `[bot]`, `@` and a host with a
      `noreply` label (`_harmless.noreply_address`), standing apart in the text outside every URL,
      bare or in angle brackets: at its start, after a character that is no ASCII letter or digit
      and none of `.`, `_`, `%`, `+`, `-`, `/`, `@` and `:`, or right after `mailto:` or `MAILTO:`,
      with none of `_`, `%`, `+` and `@` right after it and no `-` there unless a letter or a digit
      follows that `-` (`_harmless.mail_addresses`), marked without its brackets; `Entropy` leaves the
      same shape, so no rule reports it and a model finding on it is cut; it is freed in the value
      of an assignment whose name names no secret, and every other exclusion still cuts it, so it
      stays unmarked after a naming word, under a name that names a secret, where `Entropy` reports
      the token, inside a value `LonePasswords` reports, and inside a URL;
    - `mail address`: a mail address standing apart in the text outside every URL, bare or in angle
      brackets, whose parts, split at `-`, `_`, `.`, `@` and `+`, are letters, digits or letters
      followed by digits, a local part ending in `[bot]` included (`_harmless.plain_address`),
      marked without its brackets, unless it is a `no reply address`; `Entropy` leaves the same
      shape, so no rule reports it and a model finding on it is cut; it is freed in the value of an
      assignment whose name names no secret, and every other exclusion still cuts it, so it stays
      unmarked after a naming word, under a name that names a secret, where `Entropy` reports the
      token, inside a value `LonePasswords` reports, and inside a URL;
    - `resource name`: the token right after a word of `resource_words`, with only blanks between,
      tested without the punctuation a sentence puts after it, when it has the form of a storage
      bucket name (`_resource_names.resource_names`): 3 to 63 lowercase ASCII letters, digits, `.`
      and `-`, a letter or digit at each end, no two adjacent periods, none of the prefixes `xn--`,
      `sthree-` and `amzn-s3-demo-` at its start, a `.` or `-` in it and one part of three or more
      letters alone between them, as `metrics` in `ab3cdef7-metrics-backups`; a token in a URL is
      left to the URL reading, and every exclusion still cuts it;
    - `issue key`: a token of the issue key form (`ISSUE_KEY`: an ASCII letter, one or more ASCII
      letters, digits or `_`, a hyphen and one or more digits, as `PROJ-12` and `cBilling-37`), tested
      without the punctuation a sentence puts after it, that stands right after a phrase of
      `link_phrases`, by default the names issue trackers give the links between two issues, such as
      `relates to`, `depends on` and `is blocked by`, in any case, with only blanks or tabs between,
      where the phrase starts the key's line or follows whitespace, `(` or `[`, as in
      `State Fixed relates to cBilling-37` (`_link_phrases.linked_issue_keys`); only the token right
      after the phrase is read, a key in quotes, backticks or brackets, after a colon or another word
      and a key whose phrase opens right after any other character get none, and every exclusion
      still cuts it, so a key inside a quoted assigned value stays unmarked, while after a label or
      an unquoted `=`, as in `command: relates to cBilling-37`, the key after the phrase is marked;
    - `provider prefix`: a prefix a token shape declares, at the start of a token or right after an
      opening bracket `(`, `[`, `{` or `<`, and followed by `...`, the ellipsis character, whitespace, a
      backtick, a quote or the end of the text, as in `ghp_...`, `ghp_…` and `(ghp_...)`;
    - `placeholder`: a placeholder already in the text.

    Every marked region is cut down by the exclusions: the credential positions (URL userinfo
    passwords, credential-named query and fragment values, connection-string passwords, `curl -u`
    passwords, the passwords glued to the `-p` of a MySQL or MariaDB client, the word after a
    client's password option, `/bot<id>:<token>` path segments and credential header values; a URL
    userinfo
    password or a query or fragment value under a name of `CREDENTIAL_PARAMETERS` that is a
    capitals stand-in, as `YOUR_API_KEY`, is no credential position here and is marked with its
    URL, because no rule reports it, unless the URL reading's own value runs on past it, as up to
    the `)` that closes a command substitution, and so is a userinfo password that shows the URL is
    an example), every token-shape
    match the token-shape stage keeps (`TokenShapes.matches`), which leaves out a match that stands
    in for a token, the values read after a naming word or a pair word with the default reach and length of
    `Keywords` and without its stop at the end of a credential value, and after a naming word that
    is the last segment of a route before its query, the value side of every
    assignment outside a URL, every value `Entropy` reports with its default settings, the
    stage's naming words and the stage's `endpoint_suffixes`, and every value `LonePasswords` reports
    with its default settings and those words. `Entropy` leaves a host under a listed endpoint suffix,
    a host list and a SQL Server server value, so each of the three is marked `host`, and a `link
    target` or `endpoints` mark can reach them too. A quoted argument of a call assigned to a name that names a secret for
    `KeyValues`, on the line of the call, is cut out too when it is a hex id of 32, 40 or 64
    digits, no filler and not itself the value of an assignment (`call_arguments`), so a model
    finding on such a key stands. So is every such argument `KeyValues` reports
    (`KeyValues.argument_spans`), as every value a rule stage reports is. Under a name that names
    no secret for `KeyValues`, ten values are the exception: a URL value is judged part by part, as a URL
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
    `key=`, stays unmarked. A bare hex id of 32, 40 or 64 digits whose name says it is a digest
    (`_digest_names.named_hex_ids`), as in `head_sha: <id>`, is marked and freed the same way though
    the text shows it nowhere else. The id is freed also in the value of every other assignment that
    holds it, as in `Body: site-challenge=<id>`, behind a URL or a Markdown link that value opens
    with too, unless that assignment's name names a secret. The value of a public verification
    record is the fifth: it is marked `verification record` and freed in its own assignment and in
    every assignment whose value holds it, as the shown hex id is, and every other exclusion still
    cuts it, so it stays unmarked after a naming word, where `Keywords` would read it but for its
    stop at the end of a credential value or but for the naming word being the last segment of a
    route before its query, and where `Entropy` reports it, which happens only where
    its name and value stand in separate tokens. A record value that is also a hex id or a uuid is
    marked as a record alone, in every form, and a record mark shows no assigned hex id. A mail
    address the stage marks, of either kind, is the sixth: it is freed in the value of every
    assignment that holds it, as the shown hex id is, unless that assignment's name names a secret. A
    public key token, a public key or a page cursor the stage marks (`marked_plain_values`) is the seventh: it is
    freed as a record value is, in its own assignment and in every plain-named assignment around it,
    with the same exclusions, and a value that is both keeps the kind `verification record`. A path or a
    file name that joins a uuid to plain parts (`joined uuid`) is the eighth: it is freed as a prefixed
    digest value is, without the punctuation a sentence puts after it. A path that the entropy rule
    leaves because of a content address it holds (`hashed path`) is the ninth: it is freed as a
    prefixed digest value is, where the name and the value stand in separate tokens. An issue
    reference (`issue reference`) is the tenth: it is freed as a prefixed digest value is, without the
    punctuation a sentence puts after it, and every other exclusion still cuts it, so a value a rule
    reports stays unmarked. A count or
    a token count is freed in the value of every assignment that holds it, under any name: under a name that names
    a secret, less every character `KeyValues` reports in the text, and not at all where a
    placeholder keeps `KeyValues` from reading the assignment, as in
    `DB_PASSWORD: 52/714[redacted secret 1]`. A filler value is freed from the value side of its own
    assignment under any name, a name that names a secret included, and stays unmarked where that
    assignment stands inside the value of another one. A port value, an endpoint list and a host
    value are freed in the value of every assignment that holds them, unless that assignment's name
    names a secret.
    A setting name is freed as a shown hex id is, from the value side of the assignment `key` it is
    the value of and of every assignment whose name names no secret and whose value holds it, and
    every other exclusion still cuts it. Any other bare hex id or uuid that is no filler stays
    unmarked, because a secret has that shape too, and so does one that is only assigned under any
    other name, once or more. A command substitution assigned whole, as in
    `TOKEN=$(curl -s https://auth.example.com/token)`, is no value of its own under any name: what
    stands inside it is judged part by part, so the host and path of such a URL are marked. The
    first four exclusions come from the same recognizers and the same value end the rule stages
    use, and they hold in a token that a placeholder borders too, where the rule stages report
    nothing, an assignment value apart from what the exceptions above free in it; the fifth is what
    `Entropy` itself reports, the sixth what `LonePasswords` itself reports, and the last two come
    from the reader of quoted call arguments (`call_argument_records`), which `KeyValues` uses
    too. So no part of a value the rule stages report with
    their default settings is ever marked, but for one exception: a `scheme word`, which only the
    credential positions and the token-shape matches cut, stays marked where a rule stage reports it
    too, as `Keywords` may after a naming word earlier on the line, and that stage still replaces it,
    because a veto cuts only the step it wraps. A `Keywords`, `Entropy` or `LonePasswords` step set to
    report more than its defaults keeps its own findings, because a veto
    cuts only the step it wraps.

    The stage sets `veto_only`, so a redactor accepts it only as the `by=` of a veto.

    Attributes:
        name: The stage name, `allowlist`.
        veto_only: Always `True`.
        client_ports: The values glued to the `-p` of a MySQL or MariaDB client that are a port, not a
            password, as a frozenset of digit strings.
        endpoint_suffixes: The endings of the endpoint host names the allowlist's own entropy reading
            leaves and the allowlist marks `host`, as a frozenset.
        link_phrases: The link phrases of issue trackers after which an issue key is marked, as a frozenset
            of lowercase phrases.
        mark_kind_words: The words a kind in another redaction tool's mark may be made of, as a frozenset
            of lowercase words.
        password_option_clients: The clients that take their password as the word after one of their
            options, as a frozenset of entries such as `'sqlcmd -P'`.
        url_example_words: The words left as a URL userinfo password at a local or documentation host,
            as a frozenset of strings.
        url_template_passwords: The passwords of the template pair, as a frozenset of strings.
        url_template_users: The user names of the template pair, as a frozenset of strings.
        placeholder: The placeholder form whose placeholders are hard delimiters.
        resource_words: The words after which a token of the bucket name form is marked `resource name`,
            as a frozenset of words folded to lower case.
        naming_words: The naming words whose values and identifier words are never marked, whose
            record endings name the public verification records it marks, whose plain endings
            name the public key tokens, public keys and page cursors it marks and whose digest words say which
            assigned hex ids are digests it marks.
        token_shapes: The token shapes whose matches are never marked and whose prefixes are.
        max_token_count_length: The most digits of a token count.
        min_hex_label_length: The fewest hex digits of a commit-id link label.
    """

    name = 'allowlist'
    veto_only = True

    def __init__(
        self,
        *,
        naming_words: NamingWords | None = None,
        token_shapes: Sequence[TokenShape] | None = None,
        max_token_count_length: int = DEFAULT_MAX_TOKEN_COUNT_LENGTH,
        min_hex_label_length: int = DEFAULT_MIN_HEX_LABEL_LENGTH,
        client_ports: Collection[str] = DEFAULT_CLIENT_PORTS,
        endpoint_suffixes: Collection[str] = DEFAULT_ENDPOINT_SUFFIXES,
        link_phrases: Collection[str] = DEFAULT_LINK_PHRASES,
        mark_kind_words: Collection[str] = DEFAULT_MARK_KIND_WORDS,
        password_option_clients: Collection[str] = DEFAULT_PASSWORD_OPTION_CLIENTS,
        url_example_words: Collection[str] = DEFAULT_URL_EXAMPLE_WORDS,
        url_template_passwords: Collection[str] = DEFAULT_URL_TEMPLATE_PASSWORDS,
        url_template_users: Collection[str] = DEFAULT_URL_TEMPLATE_USERS,
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
        resource_words: Collection[str] = DEFAULT_RESOURCE_WORDS,
    ) -> None:
        """Set the stage up.

        Args:
            naming_words: The naming words; the built-in English and Russian words when omitted.
                Give the same words the `Keywords`, `KeyValues`, `Entropy` and `LonePasswords`
                stages of the pipeline use.
            token_shapes: The token shapes; the built-in table when omitted. Give the same shapes
                the `TokenShapes` stage of the pipeline uses.
            max_token_count_length: The most digits of a whole assigned value marked as a
                `token count`; 0 turns that mark off. Twelve digits take in a usage count and a
                limit counted in tokens, while a millisecond timestamp has thirteen.
            min_hex_label_length: The fewest hex digits of a link label marked as a `hex id`
                because its own target ends in a hex id that starts with it; above 64, the most
                digits of a hex id, no label is marked that way. Seven hex digits are the shortest
                form Git abbreviates a commit id to by default.
            client_ports: The values glued to the `-p` of a MySQL or MariaDB client that are a port, not a
                password, as a collection of digit strings; it must be the redactor's `client_ports`, and a
                redactor refuses other ones.
            endpoint_suffixes: The endings of the host names of service endpoints that admit no caller
                by the host alone, which the allowlist's own entropy reading leaves and the allowlist
                marks `host`; it must be the
                redactor's `endpoint_suffixes`, and a redactor refuses other ones.
            link_phrases: The link phrases of issue trackers, compared without regard to case; an issue key
                right after one, with blanks between, is marked `issue key`; an empty collection turns that
                mark off.
            mark_kind_words: The words a kind in another redaction tool's mark may be made of, as in
                `[REDACTED:password]`, compared without regard to case; it must be the redactor's
                `mark_kind_words`, and a redactor refuses other ones.
            password_option_clients: The clients that take their password as the word after one of their
                options, each entry a client's words and then that option, as in `'sqlcmd -P'`; it must be
                the redactor's `password_option_clients`, and a redactor refuses other ones.
            url_example_words: The words left as a URL userinfo password at a local or documentation host,
                compared as written, as in `DEFAULT_URL_EXAMPLE_WORDS | {'changeit'}`; an empty collection turns
                that reading off, while the user name repeated in lowercase stays left; it must be the redactor's
                `url_example_words`, and a redactor refuses other ones.
            url_template_passwords: The passwords of the template pair, left with a user of
                `url_template_users` at any host, compared as written; it must be the redactor's
                `url_template_passwords`, and a redactor refuses other ones.
            url_template_users: The user names of the template pair, left with a password of
                `url_template_passwords` at any host, compared as written; it must be the redactor's
                `url_template_users`, and a redactor refuses other ones.
            placeholder: The placeholder form the redactor uses.
            resource_words: The words that name a kind of resource; the token right after one, with
                blanks between, is marked `resource name` when it has the name form; an empty collection
                turns that mark off.

        Raises:
            ConfigurationError: When `max_token_count_length` is below 0, `min_hex_label_length`
                is below 1, or `client_ports` is a single string or a value that cannot be iterated,
                or holds an entry that is not a string of ASCII digits, or `mark_kind_words` is a single
                string or a value that cannot be iterated, or holds an entry that is not a word of ASCII
                letters and digits, or `password_option_clients` is a single string or a value that cannot
                be iterated, or holds an entry that is not client words followed by one option, or
                `endpoint_suffixes` is a single string or a value that cannot be iterated, or holds an
                entry that is not a host ending, or `url_example_words`, `url_template_users`
                or `url_template_passwords` is a single string or a value that cannot be iterated, or
                holds an entry that is not a non-empty string free of whitespace, `/`, `?`, `#` and
                `@`, or, in `url_template_users`, `:`, or `resource_words` is a single string or a value
                that cannot be iterated, or holds an entry that is not a non-empty string free of whitespace,
                backticks and quotes, or `link_phrases` is a single string or a value that cannot be iterated,
                or holds an entry that is no string or holds no word.
        """
        if max_token_count_length < 0:
            raise ConfigurationError('max_token_count_length must be at least 0')
        if min_hex_label_length < 1:
            raise ConfigurationError('min_hex_label_length must be at least 1')
        self.max_token_count_length = max_token_count_length
        self.min_hex_label_length = min_hex_label_length
        self.placeholder = placeholder
        self.resource_words = resource_words_setting(resource_words)
        self.mark_kind_words = mark_kind_words_setting(mark_kind_words)
        self.client_ports = client_ports_setting(client_ports)
        self.link_phrases = link_phrases_setting(link_phrases)
        self._link_phrases = link_phrase_pattern(self.link_phrases)
        self.endpoint_suffixes = endpoint_suffixes_setting(endpoint_suffixes)
        self.password_option_clients = password_option_clients_setting(password_option_clients)
        self.url_example_words = url_examples_setting('url_example_words', url_example_words)
        self.url_template_passwords = url_examples_setting('url_template_passwords', url_template_passwords)
        self.url_template_users = url_examples_setting('url_template_users', url_template_users, user=True)
        self._url_examples = UrlExamples(self.url_example_words, self.url_template_users, self.url_template_passwords)
        self.token_shapes = builtin_token_shapes() if token_shapes is None else tuple(token_shapes)
        token_shape_stage = TokenShapes(self.token_shapes, mark_kind_words=self.mark_kind_words, placeholder=placeholder)
        self._token_shape_stage = token_shape_stage
        self._auth_headers = AuthHeaders(mark_kind_words=self.mark_kind_words, placeholder=placeholder)
        self.naming_words = NamingWords.builtin() if naming_words is None else naming_words
        naming_values = NamingValues(
            self.naming_words,
            max_gap=DEFAULT_MAX_GAP,
            min_length=DEFAULT_MIN_LENGTH,
            forms=WrittenForms.of(self.naming_words),
        )
        self._key_values = KeyValues(
            naming_words=self.naming_words, mark_kind_words=self.mark_kind_words, placeholder=placeholder
        )
        entropy = Entropy(
            naming_words=self.naming_words,
            endpoint_suffixes=self.endpoint_suffixes,
            mark_kind_words=self.mark_kind_words,
            placeholder=placeholder,
        )
        self._uuid_joins = UuidJoinBounds(entropy.uuid_joined_long_part_length, entropy.uuid_joined_min_mean_word_length)
        self._endpoints = endpoint_pattern(self.endpoint_suffixes)
        self._min_length = entropy.min_length
        self._private_keys = PrivateKeys(placeholder=placeholder)
        self._exclusions = Exclusions(
            key_values=self._key_values,
            token_shapes=token_shape_stage,
            naming_values=naming_values,
            entropy=entropy,
            url_examples=self._url_examples,
            lone_passwords=LonePasswords(
                naming_words=self.naming_words, mark_kind_words=self.mark_kind_words, placeholder=placeholder
            ),
        )
        sensitive = {prefix for shape in self.token_shapes if not _ignores_case(shape) for prefix in shape.prefixes}
        insensitive = {prefix for shape in self.token_shapes if _ignores_case(shape) for prefix in shape.prefixes}
        self._prefixes = tuple(
            pattern
            for pattern in (_prefix_pattern(sensitive, 0), _prefix_pattern(insensitive, re.IGNORECASE))
            if pattern is not None
        )

    @reads_escaped_quotes
    def detect(self, text: str, /) -> list[Span]:
        """Mark the harmless regions of a text.

        The text is read with its typographic quotes as plain ones (`plain_quotes`).

        The public verification records of the text (`verification_records`) are read first, and
        their values are marked as `verification record` and freed in every assignment whose value
        holds them unless that assignment's name names a secret (`Exclusions._assigned_value`), in every
        reading. The public key tokens, public keys and page cursors the stage marks (`marked_plain_values`) are
        marked with their own kinds and freed as the record values are. The bare hex ids the text
        assigns outside every HTML comment that are no record value (`assigned_hex_ids`) are found
        first, and those whose name says they are digests (`_digest_names.named_hex_ids`) are marked
        and freed in the first reading; they show no other id. When that reading marks another
        assigned id at another place, in a URL part, as a hex id or inside the id of a comment marker
        (`shown_hex_ids`), the text is read once more with those ids marked too, each freed the
        same way, and only then. The ids that reading marks show no other id, and a record mark shows none, so no
        third reading is needed. The counts of the text (`_counts.counts`) are read once too, and
        marked as `count` and freed in every assignment whose value holds them in both readings; the
        token counts (`token_counts`) are read once with them, freed as they are and marked as
        `token count`; and
        so are the filler values of the text (`_fillers.filler_values`), marked as `filler`, and the
        setting names of the text (`_setting_names`), marked as `setting name` in both readings.
        The scheme words of the text (`_scheme_words`) are marked as `scheme word` once, after both
        readings, cut only by the credential positions and the token-shape matches.

        Args:
            text: The text to search.

        Returns:
            The marked regions, sorted by start, each cut down by the exclusions.
        """
        text = plain_quotes(text)
        view = TextView(
            text,
            self.placeholder,
            client_ports=self.client_ports,
            mark_kind_words=self.mark_kind_words,
            password_option_clients=self.password_option_clients,
        )
        separators = list_separators(view)
        kinds = {record.value: RECORD for record in verification_records(view, self.naming_words)}
        kinds.update((value, kind) for value, kind in marked_plain_values(view, self.naming_words) if value not in kinds)
        records = sorted(kinds)
        tokens = token_counts(view, max_length=self.max_token_count_length, fields=self.naming_words.fields)
        counts = sorted([*read_counts(view, self._private_keys), *tokens])
        fillers = filler_values(view, self._private_keys, fields=self.naming_words.fields)
        names = self._setting_names(view)
        candidates = assigned_hex_ids(view, records, fields=self.naming_words.fields)
        named = (
            named_hex_ids(view, candidates, self.naming_words.digests, fields=self.naming_words.fields)
            if candidates
            else frozenset()
        )
        spans = self._spans(view, separators, named, records, counts, fillers, names, frozenset(tokens), kinds)
        if candidates:
            marker_ids = [value for _, value in self._comment_markers(text)]
            regions = [span for span in spans if (span.start, span.end) not in named]
            shown = shown_hex_ids(text, candidates, regions, marker_ids) | named
            if shown != named:
                spans = self._spans(view, separators, shown, records, counts, fillers, names, frozenset(tokens), kinds)
        spans += self._scheme_words(view)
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
        tokens: frozenset[Interval] = frozenset(),
        kinds: Mapping[Interval, str] | None = None,
    ) -> list[Span]:
        """Return the marked regions of a text, with the assigned hex ids in `shown` marked as `hex id` too.

        The record values in `records` (sorted), which hold the marked public key tokens, public keys
        and page cursors too, are marked with their kinds in `kinds`, `verification record` when a value has
        none there, and freed as the shown hex ids are. The counts in `counts` (`_counts.counts`, with
        the token counts) are marked as `count`, except those also in `tokens`, which are marked as `token count`, and all are
        freed in every assigned value that holds them (`Exclusions._assigned_value`). The filler
        values in `fillers`
        (`_fillers.filler_values`) are marked as `filler`. The setting names in `names`
        (`_setting_names`) are marked as `setting name`, freed as the shown hex ids are and cut by
        every other exclusion.
        """
        excluded = self._exclusions.excluded(view, shown, records, counts)
        spans = [
            Span(start, end, kind)
            for region, kind in self._regions(view, separators, shown, records, counts, fillers, tokens, kinds)
            for start, end in subtract(region, excluded)
        ]
        if names:
            kept = self._exclusions.excluded(view, shown | frozenset(names), records, counts)
            spans += (Span(start, end, SETTING_NAME_KIND) for name in names for start, end in subtract(name, kept))
        spans += (Span(start, end, URL_PART) for start, end in self._behind_password_placeholders(view))
        return spans

    def _behind_password_placeholders(self, view: TextView) -> list[Interval]:
        """Return what the stage marks behind the password of every URL whose userinfo password is a placeholder.

        A placeholder ends a token, so the text behind it is read as no URL, and its exclusions as
        those of a token that holds no URL: a query parameter there reads as an assignment whose
        value runs on into the next URL of a list. The marks returned are those the stage makes in
        the text with each such placeholder written as a password of letters
        (`urls_behind_password_placeholders`), cut down by the exclusions of that text, inside each
        such URL and the list separator after it, so those URLs are marked exactly as the raw URLs
        are and no other part of the text is read differently.
        """
        raw, urls = urls_behind_password_placeholders(view, self.placeholder)
        if not urls:
            return []
        separators = list_separators(raw)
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
        return subtract_all(parts, self._exclusions.excluded(raw))

    def _regions(
        self,
        view: TextView,
        separators: list[Interval],
        shown: frozenset[Interval] = frozenset(),
        records: Sequence[Interval] = (),
        counts: Sequence[Interval] = (),
        fillers: Sequence[Interval] = (),
        tokens: frozenset[Interval] = frozenset(),
        kinds: Mapping[Interval, str] | None = None,
    ) -> Iterator[tuple[Interval, str]]:
        yield from ((placeholder, PLACEHOLDER) for placeholder in view.placeholders)
        for url in view.urls:
            kept = union(self._url_holes(view.text, url))
            yield from ((part, URL_PART) for part in subtract((url.start, url.end), kept))
        yield from ((separator, URL_PART) for separator in separators)
        yield from ((target, LINK_TARGET) for target in relative_link_targets(view))
        yield from ((label, HEX) for label in commit_labels(view, min_length=self.min_hex_label_length))
        taken = set(records)
        wholes = [
            whole for whole in whole_values(view, self._uuid_joins, self._endpoints, self._min_length) if whole[0] not in taken
        ]
        yield from wholes
        yield from ((value, (kinds or {}).get(value, RECORD)) for value in records)
        yield from ((marker, COMMENT_MARKER_KIND) for marker, _ in self._comment_markers(view.text))
        yield from ((count, TOKEN_COUNT_KIND if count in tokens else COUNT_KIND) for count in counts)
        yield from connection_parts(view, self._endpoints, fields=self.naming_words.fields)
        yield from ((prefix, URL_PART) for prefix in jdbc_prefixes(view.text, view.urls))
        yield from ((value, HEX) for value in sorted(shown))
        yield from ((name, HEADER_NAME_KIND) for name in header_names(view.text))
        yield from ((key, ISSUE_KEY_KIND) for key in linked_issue_keys(view, self._link_phrases))
        yield from ((run, BOX_DRAWING_KIND) for run in self._box_drawing_runs(view))
        yield from marked_addresses(view)
        yield from ((name, RESOURCE_NAME_KIND) for name in resource_names(view, self.resource_words))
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
        parameters whose name names a credential. A password, or a value under a name of
        `CREDENTIAL_PARAMETERS`, that is a capitals stand-in (`is_url_stand_in`) is no hole, and
        neither is a password that shows the URL is an example (`UrlExamples.leaves`).
        """
        if (
            url.password is not None
            and not is_url_stand_in(text, *url.password)
            and not self._url_examples.leaves(text, *url.password)
        ):
            yield url.password
        if url.user is not None and not is_word(text, *url.user):
            yield url.user
        yield from (parameter.value for parameter in url.parameters if parameter.value is not None)
        for parameter in (*url.query, *url.fragment_parameters):
            if parameter.value is None:
                continue
            name = text[parameter.name[0] : parameter.name[1]]
            if self._names_credential(name) and not (
                credential_parameter_kind(name) is not None and is_url_stand_in(text, *parameter.value)
            ):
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

    def _scheme_words(self, view: TextView) -> list[Span]:
        """Return the scheme word, with the blanks after it, of each `Authorization` header whose value `AuthHeaders` reports.

        The rule replaces the value, and the word before it is public vocabulary, so a model finding
        that takes the word with the value is cut back to the value (`AuthHeaders.scheme_words`).
        Every credential position and every token-shape match of the text stays unmarked.
        """
        words = self._auth_headers.scheme_words(view)
        if not words:
            return []
        kept = union(
            [
                *((position.start, position.end) for position in credential_positions(view)),
                *((span.start, span.end) for span in self._token_shape_stage.matches(view.text)),
            ]
        )
        return [Span(start, end, SCHEME_WORD_KIND) for word in words for start, end in subtract(word, kept)]

    def _names_credential(self, name: str) -> bool:
        """Tell whether a URL query or fragment parameter name keeps its value unmarked.

        Returns:
            Whether the name is a credential parameter (`credential_parameter_kind`) or names its
            value alone under the stage's naming words (`names_value_alone`): it names a secret
            for `KeyValues`, or ends in a plain ending or in a key word and `key`, so a page
            cursor, or a value under `public_key`, in a URL query or fragment stays unmarked as the
            value of a name that names a secret does, and a model finding on it stands.
        """
        return credential_parameter_kind(name) is not None or names_value_alone(self.naming_words, name)


def _enclosed(text: str, start: int, end: int) -> bool:
    """Tell whether characters other than whitespace stand right before and right after an interval.

    Returns:
        Whether both neighbors exist and neither is whitespace; the start and the end of the text count as whitespace.
    """
    return start > 0 and end < len(text) and not text[start - 1].isspace() and not text[end].isspace()

"""The stage that finds long random-looking values by their Shannon entropy."""

import re
from collections.abc import Collection

from secret_redactor._intervals import Interval
from secret_redactor._intervals import intersect
from secret_redactor._intervals import union
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages._candidates import Candidate
from secret_redactor.stages._candidates import read_candidate
from secret_redactor.stages._candidates import scored_form
from secret_redactor.stages._candidates import token_candidates
from secret_redactor.stages._endpoint_suffixes import DEFAULT_ENDPOINT_SUFFIXES
from secret_redactor.stages._endpoint_suffixes import endpoint_pattern
from secret_redactor.stages._endpoint_suffixes import endpoint_suffixes_setting
from secret_redactor.stages._entropy_shapes import DEFAULT_GLUED_MIN_MEAN_PART_LENGTH
from secret_redactor.stages._entropy_shapes import DEFAULT_GLUED_MIN_WORDED_SHARE
from secret_redactor.stages._entropy_shapes import DEFAULT_UUID_JOINED_LONG_PART_LENGTH
from secret_redactor.stages._entropy_shapes import DEFAULT_UUID_JOINED_MIN_MEAN_WORD_LENGTH
from secret_redactor.stages._entropy_shapes import GluedBounds
from secret_redactor.stages._entropy_shapes import UuidJoinBounds
from secret_redactor.stages._entropy_shapes import excluded
from secret_redactor.stages._entropy_shapes import identifier_like_segment
from secret_redactor.stages._escaped_quotes import reads_escaped_quotes
from secret_redactor.stages._field_name_letters import DEFAULT_MIN_FIELD_NAME_LETTERS
from secret_redactor.stages._field_name_letters import min_field_name_letters_setting
from secret_redactor.stages._field_pairs import field_pairs
from secret_redactor.stages._field_runs import FieldRuns
from secret_redactor.stages._harmless import image_reference
from secret_redactor.stages._inert import InertValues
from secret_redactor.stages._mark_kind_words import DEFAULT_MARK_KIND_WORDS
from secret_redactor.stages._mark_kind_words import mark_kind_words_setting
from secret_redactor.stages._marks import strip_trailing_mark
from secret_redactor.stages._marks import strip_trailing_marks
from secret_redactor.stages._naming_words import NamingWords
from secret_redactor.stages._plain_values import blanked_plain_values
from secret_redactor.stages._plain_values import commands_only
from secret_redactor.stages._plain_values import holding_plain_values
from secret_redactor.stages._records import holding_tokens
from secret_redactor.stages._records import one_piece
from secret_redactor.stages._records import verification_records
from secret_redactor.stages._setting_names import names_value_alone
from secret_redactor.stages._setting_names import secret_name_kind
from secret_redactor.stages._text import TextView
from secret_redactor.stages._token_splits import split_assignment
from secret_redactor.stages._typography import plain_quotes
from secret_redactor.stages._value_shapes import holds_unspaced_letter
from secret_redactor.stages._value_shapes import shannon_entropy

__all__ = ['Entropy']


class Entropy:
    """Finds long values whose characters are spread like a random string's.

    A candidate that opens with the first field of a pair of fields and holds the start of its second
    value, as `Key=BuildId,Value=...` does, is scored from the second value alone (`field_pairs`), so
    the first value stays readable.

    The candidates are the tokens, split at Markdown link syntax and at a time of day between bars as
    `token_candidates` reads them: the end of a link label is a piece of its own, a link target is
    never scored, and a piece that holds a URL is no candidate, because each URL component is judged
    by its position. A token that holds `](` with no link around it is scored whole when none of its
    pieces passes, so a password with `](` inside is found. A field that is a time of day, between
    two `|` or between a `|` and an edge of the piece, is cut out with its bars, and a level name and
    its `|` after a time that opens the piece with it, so the head
    `2026-12-22T08:15:02.014Z|ERROR|Northwind.Billing.Scheduler` of a log line leaves the logger
    alone (`token_candidates`). A piece that opens with an identifier-like name and `=`, `:` or `:=` is
    scored twice: its value first, and when the value passes it is the finding, so a name is never
    masked with a long value; otherwise the whole piece, which is the finding when it passes. A piece
    that opens a token with the dashes of a command-line option, as `--token=` and `-Dkey=` do, opens
    with the assignment of the name after the dashes, so the value of an option is scored without
    the option; dashes after a leading bracket open no option, so `(--opt=VALUE)` is scored as
    `--opt=VALUE`, option included, and the `+` of an added line of a unified diff opens no name, so
    `+NAME=VALUE` is scored whole.
    An option whose value opens with an inner name that names a secret, ends in a plain ending or
    ends in a key word and `key` of the built-in naming words, as `--from-literal=password=`,
    `--from-literal=nextToken=` and `--from-literal=public_key=` do, is scored from that inner name,
    so the option and the inner name stay outside the finding
    (`option_inner_name`).
    When
    the name names a secret for `KeyValues` with the stage's naming words, as `DB_PASSWORD` does,
    the finding of a passing whole piece is its value alone, so the setting name stays visible. The
    whole piece is not scored when the value, without the punctuation a sentence puts after it (see
    below), is excluded by its shape (listed below), so `COMMIT=<commit id>` stays as it is, nor
    when that value stays below `min_bits_per_char`, which makes the piece read as an ordinary
    assignment such as `LONG_SETTING_NAME=10`. A piece whose value is empty or made only of `=`
    signs, as `NAME=` or a padded encoding is, not counting that punctuation, is scored without its
    separator and those signs, and reported whole when that passes. A connection string is scored
    one parameter value at a time, never across a parameter boundary (`token_candidates`).

    A candidate that holds a letter of a script written without blanks between words
    (`holds_unspaced_letter`), as a Chinese, Japanese or Thai sentence written against a value is,
    is not scored whole: each run of printable ASCII characters inside it is a candidate of its own,
    scored as any candidate and judged by the shapes below, and the other characters are never
    scored (`_ascii_runs`). This reading comes before the route reading, and a run is read as
    written, with every bracket and mark glued to it. So the sentence stays as written, a value of
    `min_length` or more characters glued to it is reported alone, and a shorter value that reaches
    `min_length` only together with the sentence, or a value of hexadecimal digits written straight
    against it, is not reported. A token that holds `](` with no link is still
    scored whole when none of its pieces passes.

    A candidate that starts with `/`, a word of lowercase ASCII letters or a version (`v` and ASCII
    digits, as in `/v1/`) and at least two more segments, or one more when a query after `?`
    follows, none of them empty, and holds no `#`, is a route, as an API route or an absolute path is
    (`_route_reading`). A route is never scored whole: each
    segment is a piece, except that a run of neighboring segments that are not identifier-like is
    one piece with the `/` between them (`identifier_like_segment`), and each query value, the text
    after the first `=` of an item between `&`, or the whole item when it holds no `=`, is a piece
    (`_route_pieces`). A query value whose name, the text after the `?` or the last `&` before its
    `=`, is `code` or `sig` in any letter case or names a secret for `KeyValues`, is reported by a
    lower floor: at least `code_value_min_length` characters without one trailing sentence mark or
    unbalanced closer, a letter and a digit, `code_value_min_bits_per_char` bits per character and
    no shape that excludes it (`_passing_piece`). A piece that passes is a finding of its own, scored
    as written and never read as an assignment. A candidate with a name and `=`, `:` or `:=` before its value opens with that
    name, so its value is never read as a route. The route is read without one unbalanced closer and
    one sentence mark after it (`strip_trailing_marks`), so its last piece ends before both.

    A candidate, or else its value, that is a container image reference with a `/` in its name and
    a tag, a digest or both, read without that punctuation, is read part by part when no shape
    excludes it whole and its tag, if any, reads as a release name: no capital letter, and a `.` or
    `-` or fewer than `random_tag_length` characters (`_image_reading`). Each part, the registry host
    with its port, each path component, the tag and the digest, is scored alone as a route piece is,
    and a part that passes is a finding of its own. The first part of a reference that is the value
    of an assignment whose name is `code` or `sig` or names a secret, as in `TOKEN=<part>/app:v1.2.3`,
    passes by the lower floor of a query value under such a name, the name being the text before the
    `=` from the last `?` or `&` before it, or from the start of the text when there is none. A
    reference with any other tag is scored whole.

    A form is scored without one trailing sentence mark or unbalanced closer before whitespace or
    the end of the text, unless that leaves it shorter than `min_length`, and with the token's
    leading `[` or `(` when that bracket is part of the value or leaving it out would make the form
    shorter than `min_length` (`scored_form`). A form passes when it has at least `min_length`
    characters, holds both a letter and a digit, and its Shannon entropy is at least
    `min_bits_per_char` bits per character, unless its shape excludes it: made only of hexadecimal
    digits, a digest, a uuid, a file named by a uuid (a uuid, a dot and one to five ASCII letters and
    digits with at least one letter, as in `<uuid>.json` or `<uuid>.mp4`), a package file name, a
    stack frame as the JVM prints it with a source
    line, as a whole value (an optional class loader and module prefix ending in `/`, a class name
    with its package parts joined by dots and `$` allowed, a method name or `<init>` / `<clinit>`,
    and the file and line in parentheses, as in `org.example.queue.Sender.runOnce(Sender.java:243)`;
    a method name may hold `-` but not at its end, a file name one more dot before its extension, the
    file may be `SourceFile` or `r8-map-id-` and lowercase hexadecimal digits before the line, a file
    name with one dot and its line may follow a module, `@`, a version and `/`, and one JSON-escaped
    line break, `\\n` or `\\r\\n`, alone or followed by `\\tat`, may follow the frame;
    a frame printed without a line is left too when its file has one dot (`(Sender.java)`) or a word
    in angle brackets with or without a line stands for it (`(<generated>)`), and so is the part of a
    `(Native Method)`, `(Native method)` or `(Unknown Source)` frame before its blank when the text
    goes on with the rest of that tail, whatever follows the tail's `)`; a generated value of exactly
    that shape is left too), identifier-like (at least three parts joined by one or more of `_`,
    `-`, `.`, `/`, `\\`, `:` and `@`, each made of letters, digits, or letters followed by digits,
    as a POSIX or Windows path of plain parts is), a file path that holds `/` or `\\`, splits so
    into at least three parts, all so made but for one of lowercase ASCII letters and digits shorter
    than `min_length`, and ends in a dot and one to five ASCII letters (`_file_path_like`, as
    `deploy/e2e-suites/smoke-run.yaml` is), a path of plain parts and content addresses that holds
    `/` or `\\` and no uuid and splits so into at least three parts, the leading `~` of a home path
    set aside, every part outside the identifier grammar a run of lowercase hexadecimal digits with a
    digit, of any length, or, at most once, a part of lowercase ASCII letters and digits shorter than
    `min_length`, where a path with such a run also opens with `/`, `\\`, `~`, `.` or a drive letter
    and `:`, ends in a dot and one to five ASCII letters or is a reference pinned to a commit
    (`owner/repo@` and 40 lowercase hexadecimal digits), and its other parts pass the word test of a
    part beside a uuid (`_content_address_parts`, as `/var/lib/docker/overlay2/<hex>/merged`,
    `actions/checkout@<hex>` and `config/crd/bases/payments.example.org_v1beta1_paymentrequests`
    are), neither path form reaching a value read as a container image reference where a part is
    odd, which the image reading judges instead, and either path form that ends in a dot and one to
    five ASCII letters followed by a line reference glued to it, `:` and a line, a line and a column
    or a first and a last line joined by `-` (`_path_with_line_reference`, as
    `static/js/main.<hex>.chunk.js:1:20345` is), the path forms judging the path without its
    reference, so a value read as an image reference whose tag is such a line or range is left
    whole (`static/js/main.<hex>.chunk.js:12`), a value glued from plain parts, that holds a structural
    mark and a letter, every part between marks a name, at least `glued_min_worded_share` of its letters in words
    and parts of at least `glued_min_mean_part_length` characters on average, as glued code, markup
    and lists are (`glued_from_plain_parts`), a uuid joined to plain parts, every part between the
    uuids and the joins `-`, `_`, `.`, `/`, `\\`, `:`, `@` and `=` a name as the identifier-like clause
    reads one and a part of `uuid_joined_long_part_length` letters or more averaging
    `uuid_joined_min_mean_word_length` letters per word, the leading `~` of a path that opens with
    `~/` or `~\\` counting as such a name, while uuids joined only to each other are scored when
    a `:` or `@` stands among the joins or a `.` joins two of them (`uuid_joined`), a test name
    with a short prefix, as a whole value (one to
    eight ASCII letters, one to four digits and `_`, then a sentence of ASCII letters and digits in
    camel case that opens with a lowercase letter or with a capital and a lowercase letter and holds
    at least three more words, each opened by a capital or a run of digits, no digit right before a
    lowercase letter, no three capitals in a row and at least three in four of its letters lowercase,
    optionally followed by `()`, as in `p3_aParcelScannedAtTheDoorIsMarkedDelivered`; a generated
    value of exactly that shape is left too), a .NET member path with a compiler-generated name, as a
    whole value (two or more names joined by single dots, at least one of them `<`, a source name,
    `.ctor`, `.cctor`, `<Main>$` or nothing, `>`, a kind character and an optional `__` part with a
    local function's name and `|`, a suffix and ordinals, as in
    `Library.Catalog.ShelfSync.<PushShelf>b__12_0` or `Program.<<Main>$>g__Run|0_0`, optionally
    followed by `(` and the type of the first parameter in Pascal case; a source name and a local
    function's name hold no `.` or `-` at their end or next to another, no digit right before a
    lowercase letter, and at least half their letters and digits are lowercase, and a generated
    value of exactly that shape is left too), a qualified class name, as a whole value (two or more
    lowercase package names joined by single dots, then a dot and a class name in Pascal case with at
    least half its characters lowercase and no digit right before a lowercase letter outside a
    version, as in `io.northwind.codec.http2.Http2FrameCodec`; a generated value of exactly that shape
    is left too), the name of a Kubernetes workload or of a machine it runs
    on with the tail Kubernetes generates for it (`WORKLOAD_NAME`, as
    `payments/billing-api-7d9f8c6b5d-x2k4p` is), an account's no-reply address or a mail address whose
    parts are words and digits (`noreply_address`, `plain_address`), bare or in one pair of angle
    brackets, one lowercase host name of three or more labels, with an optional port, that ends in an
    entry of `endpoint_suffixes` with a label before it (`endpoint_host`), a list of two or more hosts
    joined by `,`, `;` or `|`, read with a host and `:` that a name-value split took off before it
    put back (`host_list`, `host_start`), the server of a SQL Server connection with its `tcp:`
    prefix, instance name or port (`sql_server_value`), or an inert value. The shape
    is judged on the candidate as given, which leaves out a leading `[` or `(` of the token, without
    the punctuation a sentence puts after a value: one unbalanced closer and one sentence mark, in
    either order, at the end of a token that whitespace or the end of the text follows
    (`strip_trailing_marks`); a token that a closing quote or backtick ends is judged with that
    punctuation, because a quoted value is the quoted text whole. So neither a mark or bracket that
    the scored form keeps, as the closer of `(VALUE).` is kept, nor a leading `[` or `(` whose closer
    comes later in the text makes a harmless shape a finding. A candidate in `<...>` or `{...}` keeps
    both brackets, its closer being balanced, and is judged with them, so only a shape that allows
    them, as the mail addresses do, leaves it: `<payments/billing-api-7d9f8c6b5d-x2k4p>` is reported,
    while a name in angle brackets of word characters, blanks, `.` and `-` alone is an inert value and
    left as one. A token that a placeholder borders
    gives no candidate at all, and neither does a token that would hold the `=` of a parameter name
    that runs through a placeholder (`token_candidates`).

    A public verification record, the string a provider issues to be published so that it can check
    who controls a site or a domain, is reported neither in its value nor in its name where one
    token holds it from its name through its value, as `example-site-verification=VALUE`,
    `"example-site-verification=VALUE"` and `Value: example-site-verification=VALUE` do: the
    assignment's name ends in a record ending of the stage's naming words and names no secret, and
    its value, without the punctuation a sentence puts after it, is one run of at least that
    ending's minimum of ASCII letters, digits, `_` and `-`, optionally after a host name and a
    comma (`verification_records`, `one_piece`). What else such a token holds is scored as if the
    record were not there, so in `example-site-verification=VALUE;session=SECRET` the part
    `;session=SECRET` is still reported. A record whose name and value stand in separate tokens, as
    in `example-site-verification: VALUE` or `example-site-verification="VALUE"`, is read as any
    other assignment, and so is one inside an HTML comment or inside the value of an assignment
    whose name names a secret. A value that spans a run of fields joined by `&` loses its plain
    fields, those whose name holds at least `min_field_name_letters` ASCII letters and names no secret
    and whose value is a lowercase word, a mail address, an `http(s)` URL or nothing
    (`stages/_field_runs.py`). It stays whole where it starts inside a URL or the run is signed, where
    it opens with a field name and is the value of a name that names a secret, and where it opens with
    no field name and is a quoted value or a setting value; a form body quoted or set as a whole, as in
    `curl -d "user=bob&password=...&scope=read"`, opens with a field name and is cut.

    A public key token, a public key or a page cursor assigned to a name that ends in a plain ending of
    the stage's naming words, as `PublicKeyToken=VALUE`, `PublicKey = VALUE` and `"nextPageToken":
    "VALUE"` (`plain_assignments`), is never
    reported, and what else its token holds is scored as if the value were not there. Unlike a
    record, which is left out only in one piece, a plain value is left out in every assignment form,
    its name and value in one token or apart. It is read as any other value where its name stands
    inside an HTML comment, inside the value of an assignment whose name names a secret, in a
    credential position or in a value a naming word reads, where a token shape or a password shape
    takes text glued in front of its ending, or where a finding of the stage's first reading takes
    its name from outside its tokens, as in `sid=VALUE;nextToken = VALUE`, because a first pass that
    replaced the text the name's reading rests on would leave the value for a second pass
    (`plain_assignments`, `blanked_plain_values`). Under such a name, as under a name that names a
    secret, a passing whole candidate gives its value alone.

    Attributes:
        name: The stage name, `entropy`.
        mark_kind_words: The words a kind in another redaction tool's mark may be made of, as a frozenset
            of lowercase words.
        placeholder: The placeholder form whose placeholders are hard delimiters.
        min_length: The shortest value scored. A query value under a code name in a route, and
            the first part of an image reference assigned to such a name, also pass by the lower
            floor of `code_value_min_length`. It also bounds the one odd lowercase part of a path
            that the path shapes leave.
        min_bits_per_char: The lowest entropy, in bits per character, of a value reported. Such a
            query value or part also passes by the lower floor of `code_value_min_bits_per_char`.
        code_value_min_length: The shortest query value under a code name, `code`, `sig` or a name
            that names a secret, that a route piece reports by the lower floor, and so the shortest
            such first part of an image reference; such a value that fails it is still judged by
            `min_length` and `min_bits_per_char`.
        code_value_min_bits_per_char: The lowest entropy, in bits per character, of such a value.
        random_tag_length: The length from which a plain lowercase image tag may be a random value.
        glued_min_worded_share: The least share of a glued candidate's letters that stand in words
            for the stage to leave it as glued from plain parts.
        glued_min_mean_part_length: The least average length, in characters, of the parts between
            a glued candidate's structural marks for the stage to leave it.
        uuid_joined_long_part_length: The number of letters from which a part beside a uuid must
            read as words for the stage to leave the candidate as a uuid joined to plain parts.
        uuid_joined_min_mean_word_length: The least average length, in letters, of the words of
            such a part; 0 drops the word test.
        endpoint_suffixes: The endings of the endpoint host names the stage leaves, as a frozenset.
        naming_words: The naming words that tell a setting or parameter name that names a secret,
            whose record endings tell the name of a public verification record, and whose plain
            endings tell a name whose public key token, public key or page cursor the stage leaves out.
        min_field_name_letters: The fewest ASCII letters of a field name whose plain field is cut out of a
            value that spans a run of fields joined by `&`.
    """

    name = 'entropy'

    def __init__(
        self,
        *,
        naming_words: NamingWords | None = None,
        min_length: int = 32,
        min_bits_per_char: float = 4.0,
        code_value_min_length: int = 16,
        code_value_min_bits_per_char: float = 3.5,
        random_tag_length: int = 16,
        glued_min_worded_share: float = DEFAULT_GLUED_MIN_WORDED_SHARE,
        glued_min_mean_part_length: int = DEFAULT_GLUED_MIN_MEAN_PART_LENGTH,
        uuid_joined_long_part_length: int = DEFAULT_UUID_JOINED_LONG_PART_LENGTH,
        uuid_joined_min_mean_word_length: int = DEFAULT_UUID_JOINED_MIN_MEAN_WORD_LENGTH,
        endpoint_suffixes: Collection[str] = DEFAULT_ENDPOINT_SUFFIXES,
        mark_kind_words: Collection[str] = DEFAULT_MARK_KIND_WORDS,
        min_field_name_letters: int = DEFAULT_MIN_FIELD_NAME_LETTERS,
        placeholder: PlaceholderFormat = DEFAULT_PLACEHOLDER,
    ) -> None:
        """Set the stage up.

        Args:
            naming_words: The naming words that tell a setting or parameter name that names a
                secret, read as `KeyValues` reads them; the built-in English and Russian words when
                omitted. Give the stage the words `KeyValues` gets, so both read the same names.
                Their record endings decide which names are the names of public verification records,
                and their plain endings which names hold a public key token, a public key or a page cursor.
            min_length: The shortest value scored. Thirty-two characters is the length of the
                shortest common generated keys and tokens, and below it ordinary long words,
                identifiers and file names reach high entropy too often. A query value under a
                code name in a route, and the first part of an image reference assigned to such a
                name, also pass by the lower floor of `code_value_min_length`. It also bounds the one
                odd lowercase part of a path that the path shapes leave.
            min_bits_per_char: The lowest entropy reported, in bits per character. A random string of
                32 or more characters drawn from letters, digits and punctuation scores well above 4,
                while text, identifiers and hexadecimal ids score below it. Such a query value or
                part also passes by the lower floor of `code_value_min_bits_per_char`.
            code_value_min_length: The shortest query value under a code name, `code`, `sig` or a
                name that names a secret, that a route piece reports by the lower floor, and so the
                shortest such first part of an image reference; such a value that fails it is still
                judged by `min_length` and `min_bits_per_char`. Sixteen characters keeps short
                query values such as page numbers, sort keys and short ids out of the findings,
                while a random code of that length is reported.
            code_value_min_bits_per_char: The lowest entropy, in bits per character, of such a
                value. A random value of 16 letters and digits scores near 4, while a value that
                repeats a few characters scores below 3.5.
            random_tag_length: The length from which an image tag of lowercase letters and digits
                with no `.` or `-` may be a random value, so the whole reference is scored as one
                value; a shorter tag, or one with a `.` or `-`, reads as a release name and the
                reference is scored part by part.
            glued_min_worded_share: The least share of a glued candidate's letters that stand in
                words for the stage to leave it as glued from plain parts. The letters of glued
                code, markup and lists stand in words but for a few single letters, while a random
                value of 32 or more printable characters keeps far fewer of its letters in runs that
                read as words.
            glued_min_mean_part_length: The least average length, in characters, of the parts
                between a glued candidate's structural marks. The parts between the marks of glued
                code, markup and lists are names, six characters or more on average in all but the
                shortest, while the marks of a random value cut it into parts of two to four
                characters.
            uuid_joined_long_part_length: The number of letters from which a part beside a uuid
                must read as words for the stage to leave the candidate as a uuid joined to plain
                parts. A random run of mixed-case letters that long rarely does, while names written
                in camel or Pascal case do.
            uuid_joined_min_mean_word_length: The least average length, in letters, of the words of
                such a part. The words of a name average four letters or more, while a random
                mixed-case run splits into pieces of one or two; 0 drops the word test.
            endpoint_suffixes: The endings of the host names of service endpoints that admit no caller
                by the host alone, as a collection such as `['.rds.amazonaws.com']`, a label
                `<region>` standing for one AWS Region label: one lowercase host name of three or more
                labels, with an optional port, that ends in one of them is left. It must be the
                redactor's `endpoint_suffixes`, and a redactor refuses other ones.
            mark_kind_words: The words a kind in another redaction tool's mark may be made of, as in
                `[REDACTED:password]`, compared without regard to case; it must be the redactor's
                `mark_kind_words`, and a redactor refuses other ones.
            min_field_name_letters: The fewest ASCII letters a field name holds for its plain field to be
                cut out of a value that spans a run of fields joined by `&`; it must be the redactor's
                `min_field_name_letters`, and a redactor refuses another one.
            placeholder: The placeholder form the redactor uses.

        Raises:
            ConfigurationError: When `min_length`, `code_value_min_length`, `random_tag_length`,
                `glued_min_mean_part_length` or `uuid_joined_long_part_length` is below 1,
                `min_bits_per_char`, `code_value_min_bits_per_char` or
                `uuid_joined_min_mean_word_length` is below 0, `glued_min_worded_share` is outside 0
                to 1, or `mark_kind_words` is a single string or a value that cannot be iterated, or
                holds an entry that is not a word of ASCII letters and digits, or
                `min_field_name_letters` is no integer of 1 or more, or `endpoint_suffixes` is a
                single string or a value that cannot be iterated, or holds an entry that is not a
                host ending.
        """
        if min_length < 1:
            raise ConfigurationError('min_length must be at least 1')
        if min_bits_per_char < 0:
            raise ConfigurationError('min_bits_per_char must be at least 0')
        if code_value_min_length < 1:
            raise ConfigurationError('code_value_min_length must be at least 1')
        if code_value_min_bits_per_char < 0:
            raise ConfigurationError('code_value_min_bits_per_char must be at least 0')
        if random_tag_length < 1:
            raise ConfigurationError('random_tag_length must be at least 1')
        if not 0 <= glued_min_worded_share <= 1:
            raise ConfigurationError('glued_min_worded_share must be between 0 and 1')
        if glued_min_mean_part_length < 1:
            raise ConfigurationError('glued_min_mean_part_length must be at least 1')
        if uuid_joined_long_part_length < 1:
            raise ConfigurationError('uuid_joined_long_part_length must be at least 1')
        if uuid_joined_min_mean_word_length < 0:
            raise ConfigurationError('uuid_joined_min_mean_word_length must be at least 0')
        self.min_length = min_length
        self.min_bits_per_char = min_bits_per_char
        self.code_value_min_length = code_value_min_length
        self.code_value_min_bits_per_char = code_value_min_bits_per_char
        self.random_tag_length = random_tag_length
        self.glued_min_worded_share = glued_min_worded_share
        self.glued_min_mean_part_length = glued_min_mean_part_length
        self._glued = GluedBounds(glued_min_worded_share, glued_min_mean_part_length)
        self.uuid_joined_long_part_length = uuid_joined_long_part_length
        self.uuid_joined_min_mean_word_length = uuid_joined_min_mean_word_length
        self._uuid_joins = UuidJoinBounds(uuid_joined_long_part_length, uuid_joined_min_mean_word_length)
        self.min_field_name_letters = min_field_name_letters_setting(min_field_name_letters)
        self.placeholder = placeholder
        self.mark_kind_words = mark_kind_words_setting(mark_kind_words)
        self.endpoint_suffixes = endpoint_suffixes_setting(endpoint_suffixes)
        self._endpoints = endpoint_pattern(self.endpoint_suffixes)
        self.naming_words = NamingWords.builtin() if naming_words is None else naming_words

    @reads_escaped_quotes
    def detect(self, text: str, /) -> list[Span]:
        """Find the high-entropy values in a text.

        The text is read with its typographic quotes as plain ones (`plain_quotes`).

        The text is read once; when it holds a public verification record written in one piece
        (`one_piece`), or a value assigned to a name that ends in a plain ending of the stage's
        naming words (`plain_assignments`), such as a public key token, a public key or a page cursor, the findings
        that share a character with the tokens holding such a record or value are replaced by the
        findings of a reading of the text with each such record, from its name through its value,
        and each such value written as blanks, kept where they lie wholly inside those tokens. A
        plain value is not blanked where a finding of the first reading takes its name from outside
        its tokens (`blanked_plain_values`). The second reading takes only the commands that hold a
        part of those tokens (`commands_only`), every other character written as a blank.

        Args:
            text: The text to search.

        Returns:
            One span per value found, sorted by start.
        """
        text = plain_quotes(text)
        view = TextView(text, self.placeholder, mark_kind_words=self.mark_kind_words)
        found = self._findings(view)
        records = one_piece(view, verification_records(view, self.naming_words))
        plain = blanked_plain_values(view, self.naming_words, found)
        if not records and not plain:
            return found
        region = union([*holding_tokens(view, records), *holding_plain_values(view, plain)])
        blanked = commands_only(view, region)
        for start, end in [*((record.name[0], record.value[1]) for record in records), *plain]:
            blanked[start:end] = ' ' * (end - start)
        rescored = self._findings(TextView(''.join(blanked), self.placeholder, mark_kind_words=self.mark_kind_words))
        kept = [span for span in found if not intersect((span.start, span.end), region)]
        kept += (span for span in rescored if intersect((span.start, span.end), region) == [(span.start, span.end)])
        return sorted(kept, key=lambda span: (span.start, span.end))

    def _findings(self, view: TextView) -> list[Span]:
        """Return the findings of one reading of a text, sorted by start."""
        spans: list[Span] = []
        runs = FieldRuns(view, self.naming_words, min_field_name_letters=self.min_field_name_letters)
        seconds = {pair.head[0]: pair.second for pair in field_pairs(view, self.naming_words.fields)}
        for token in token_candidates(view, self.naming_words):
            found = [
                found
                for candidate in token.pieces
                for found in self._candidate_findings(view, token.token, candidate, seconds)
            ]
            if not found and token.whole is not None:
                whole = self._scored(view, token.token, token.whole, seconds)
                found = [] if whole is None else [whole]
            spans.extend(Span(*part, Kind.SECRET) for interval in found for part in runs.parts(*interval, Kind.SECRET))
        return spans

    def _candidate_findings(
        self, view: TextView, token: Interval, candidate: Candidate, seconds: dict[int, int]
    ) -> list[Interval]:
        """Return a candidate's findings: each passing run, piece of a route or image reference, else what `_scored` gives.

        A candidate that holds a letter of a script written without blanks is read run by run before
        any other reading, each run of printable ASCII characters read as a candidate of its own, with
        every bracket and mark glued to it, and scored with the run as its token (`_ascii_runs`). The
        other characters of such a candidate are never scored, so a sentence stays as written and a
        value glued to it passes or fails alone at the stage's floors and shape exclusions.

        A piece of a route that is a query value under a code name, and a part of an image reference
        right after the `=` of an assignment under such a name, passes by its own floor
        (`_passing_piece`).

        Returns:
            The findings of the candidate, left to right.
        """
        runs = _ascii_runs(view.text, *candidate.piece)
        if runs is not None:
            return [
                found
                for run in runs
                for found in self._candidate_findings(view, run, read_candidate(view.text, *run), seconds)
            ]
        pieces = _route_reading(view.text, candidate)
        if pieces is None:
            pieces = _image_reading(
                view.text,
                candidate,
                self.random_tag_length,
                self._glued,
                self._uuid_joins,
                view.inert,
                self._endpoints,
                self.min_length,
            )
        if pieces is None:
            scored = self._scored(view, token, candidate, seconds)
            return [] if scored is None else [scored]
        return [passing for piece in pieces if (passing := self._passing_piece(view, token, *piece))]

    def _scored(self, view: TextView, token: Interval, candidate: Candidate, seconds: dict[int, int]) -> Interval | None:
        """Return the finding a candidate gives: its value when that passes, else the whole piece when it passes.

        When the whole piece passes and its name names a secret, ends in a plain ending or ends
        in a key word and `key` (`_names_secret`), the finding is the value alone. A
        piece whose value is empty is scored without its separator and the `=` signs after it, and
        when that passes, the finding is the whole piece without one trailing sentence mark or
        unbalanced closer.
        """
        text = view.text
        split = None if candidate.value is None else split_assignment(text, *candidate.piece)
        if split is not None and candidate.piece[0] < seconds.get(split[0][0], candidate.piece[1]) < candidate.piece[1]:
            return self._passing(view, token, seconds[split[0][0]], candidate.piece[1])
        if candidate.name_end is not None:
            body = self._passing(view, token, candidate.piece[0], candidate.name_end)
            return None if body is None else (body[0], strip_trailing_mark(text, *candidate.piece))
        if candidate.value is None:
            return self._passing(view, token, *candidate.piece)
        value_start, value_end = candidate.value
        value_end = strip_trailing_marks(text, value_start, value_end)
        if excluded(text, value_start, value_end, self._glued, self._uuid_joins, view.inert, self._endpoints, self.min_length):
            return None
        value = self._passing(view, token, *candidate.value)
        if value is not None:
            return value
        if shannon_entropy(text[value_start:value_end]) < self.min_bits_per_char:
            return None
        whole = self._passing(view, token, *candidate.piece)
        if whole is not None and self._names_secret(text, candidate):
            return value_start, whole[1]
        return whole

    def _names_secret(self, text: str, candidate: Candidate) -> bool:
        """Tell whether the name before a candidate's value names it alone.

        Returns:
            Whether the candidate opens with a name that names a secret for `KeyValues`, ends in a
            plain ending of the stage's naming words or ends in a word of their `keys` and `key`
            (`names_value_alone`).
        """
        split = split_assignment(text, *candidate.piece)
        return split is not None and names_value_alone(self.naming_words, text[slice(*split[0])])

    def _passing_piece(self, view: TextView, token: Interval, start: int, end: int) -> Interval | None:
        """Return the form of a piece of a route or part of an image reference that passes, with the lower floor.

        A piece right after a `=` whose name, the text after the last `?` or `&` before that `=`, or
        from the start of the text when there is none, names a secret for `KeyValues` or is `code`
        or `sig` in any letter case, as a query value under such a name is and as the first part of
        an image reference assigned to such a name is, passes, without one
        trailing sentence mark or unbalanced closer, at `code_value_min_length` characters with a
        letter and a digit and `code_value_min_bits_per_char` bits per character, with the same
        shapes excluded; every other piece, and such a value that fails that floor, passes as
        `_passing` says.
        """
        text = view.text
        if start > 0 and text[start - 1] == '=':
            name_start = max(text.rfind('&', 0, start - 1), text.rfind('?', 0, start - 1)) + 1
            name = text[name_start : start - 1]
            if name.lower() in _CODE_NAMES or secret_name_kind(self.naming_words, name) is not None:
                shape_end = strip_trailing_marks(text, start, end)
                value = text[start:shape_end]
                if (
                    len(value) >= self.code_value_min_length
                    and not excluded(
                        text, start, shape_end, self._glued, self._uuid_joins, view.inert, self._endpoints, self.min_length
                    )
                    and any(character.isalpha() for character in value)
                    and any(character.isdigit() for character in value)
                    and shannon_entropy(value) >= self.code_value_min_bits_per_char
                ):
                    return start, shape_end
        return self._passing(view, token, start, end)

    def _passing(self, view: TextView, token: Interval, start: int, end: int) -> Interval | None:
        """Return the form of a candidate that the score is taken on, when it passes.

        The shape exclusions read the candidate as given, which leaves out the token's leading
        bracket, without one unbalanced closer and one sentence mark after it before whitespace or
        the end of the text (`strip_trailing_marks`): a mark or a bracket that the scored form keeps
        never turns an excluded value into a scored one.
        """
        text = view.text
        shape_end = strip_trailing_marks(text, start, end)
        shape_start = start
        start, end = scored_form(text, token, start, end, min_length=self.min_length)
        if end - start < self.min_length:
            return None
        value = text[start:end]
        if (
            excluded(text, shape_start, shape_end, self._glued, self._uuid_joins, view.inert, self._endpoints, self.min_length)
            or not any(character.isalpha() for character in value)
            or not any(character.isdigit() for character in value)
        ):
            return None
        return (start, end) if shannon_entropy(value) >= self.min_bits_per_char else None


def _release_tag(tag: str, random_tag_length: int) -> bool:
    """Tell whether an image tag reads as a release name rather than a random value.

    The tag holds no capital letter, and holds a `.` or `-` or is shorter than `random_tag_length`,
    as `v1.8.2p2`, `20.11.1-alpine3b19` and `stable` are.

    Returns:
        Whether the tag reads as a release name.
    """
    return not any(character.isupper() for character in tag) and (len(tag) < random_tag_length or '.' in tag or '-' in tag)


def _image_reading(
    text: str,
    candidate: Candidate,
    random_tag_length: int,
    glued: GluedBounds,
    uuid_joins: UuidJoinBounds,
    inert: InertValues,
    endpoints: re.Pattern[str] | None,
    min_length: int,
) -> list[Interval] | None:
    """Return the parts of a candidate, or of its value, that reads as an image reference with a release tag.

    The candidate's piece is tried first, then its value, each without the punctuation a sentence
    puts after it (`strip_trailing_marks`); the first that is an image reference (`image_reference`)
    decides. A reference excluded whole by its shape (`excluded`, with the stage's glued bounds, uuid-join bounds,
    inert test, endpoint suffixes and `min_length`), or one whose tag does not read as a release name
    (`_release_tag`), is scored whole, as
    `registry.example.com/team/app:` and a tag of 16 random letters and digits is. Otherwise its
    parts are the registry host, each path component, the tag and the digest, those present, left
    to right.

    Returns:
        The parts left to right, or `None` when the candidate is to be scored whole.
    """
    spans = [candidate.piece] if candidate.value is None else [candidate.piece, candidate.value]
    for start, span_end in spans:
        end = strip_trailing_marks(text, start, span_end)
        reference = image_reference(text, start, end)
        if reference is None:
            continue
        if excluded(text, start, end, glued, uuid_joins, inert, endpoints, min_length) or (
            reference.tag is not None and not _release_tag(text[slice(*reference.tag)], random_tag_length)
        ):
            return None
        return [*reference.parts, *(part for part in (reference.tag, reference.digest) if part is not None)]
    return None


_ASCII_RUN = re.compile(r'[!-~]+')
"""A run of printable ASCII characters other than the blank: letters, digits and marks."""


def _ascii_runs(text: str, start: int, end: int) -> list[Interval] | None:
    """Return the runs of printable ASCII characters of a candidate that holds a letter of a script written without blanks.

    Text in a script written without blanks between words, such as Chinese, Japanese or Thai, is one
    token from blank to blank, so a sentence and a value written straight against it are one
    candidate. Each run of ASCII letters, digits and marks inside such a candidate is a candidate of
    its own, and the letters outside ASCII are never scored.

    Returns:
        The runs left to right, or `None` when the candidate holds no such letter (`holds_unspaced_letter`).
    """
    if not holds_unspaced_letter(text, start, end):
        return None
    return [match.span() for match in _ASCII_RUN.finditer(text, start, end)]


_CODE_NAMES = frozenset({'code', 'sig'})
"""The query parameter names, lowercased, whose value the lower floor of a code value reads."""

_ROUTE_FIRST_SEGMENT = re.compile(r'[a-z]+|v[0-9]+', re.ASCII)
"""The first segment of a route: a word of lowercase ASCII letters, or a version, `v` and ASCII digits."""


def _route_reading(text: str, candidate: Candidate) -> list[Interval] | None:
    """Return the pieces of a candidate that reads as a route, read without the punctuation a sentence puts after it.

    Returns:
        The pieces left to right, or `None` when the candidate is no route.
    """
    start, end = candidate.piece
    return _route_pieces(text, start, strip_trailing_marks(text, start, end))


def _route_pieces(text: str, start: int, end: int) -> list[Interval] | None:
    """Return the pieces of a route: its segments, joined in runs, and then its query values.

    A route starts with `/`, holds no `#`, and has at least three segments before the first `?`,
    or two when a `?` follows the path, none of them empty, the first a word of lowercase ASCII letters
    or a version, `v` and ASCII digits.

    Returns:
        The pieces left to right, or `None` when the value is no route.
    """
    value = text[start:end]
    if not value.startswith('/') or '#' in value:
        return None
    query_at = value.find('?')
    path_end = end if query_at < 0 else start + query_at
    segments = _segment_pieces(text, start, path_end, least=2 if query_at >= 0 else 3)
    if segments is None or query_at < 0:
        return segments
    return segments + _query_pieces(text, path_end + 1, end)


def _segment_pieces(text: str, start: int, end: int, *, least: int) -> list[Interval] | None:
    """Return the segments of the path of a route, each run of neighboring segments that are not identifier-like as one piece.

    A run spans the `/` between its segments.

    Returns:
        The pieces left to right, or `None` when the path has fewer than `least` segments, an empty
        one, or a first segment that is neither a word of lowercase ASCII letters nor a version.
    """
    segments = text[start + 1 : end].split('/')
    if len(segments) < least or not all(segments) or _ROUTE_FIRST_SEGMENT.fullmatch(segments[0]) is None:
        return None
    pieces: list[Interval] = []
    offset = start + 1
    run_open = False
    for segment in segments:
        segment_end = offset + len(segment)
        plain = identifier_like_segment(segment)
        if run_open and not plain:
            pieces[-1] = (pieces[-1][0], segment_end)
        else:
            pieces.append((offset, segment_end))
        run_open = not plain
        offset = segment_end + 1
    return pieces


def _query_pieces(text: str, start: int, end: int) -> list[Interval]:
    """Return the values of a query: per item between `&`, the text after its first `=`, or the whole item without one.

    An empty value gives no piece.

    Returns:
        The pieces left to right.
    """
    pieces: list[Interval] = []
    position = start
    for item in text[start:end].split('&'):
        item_end = position + len(item)
        equals = item.find('=')
        value_start = position if equals < 0 else position + equals + 1
        if value_start < item_end:
            pieces.append((value_start, item_end))
        position = item_end + 1
    return pieces

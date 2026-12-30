"""The kinds the allowlist marks, and the readers of its harmless regions that need no rule stage: link
targets, whole values, header names, list separators, the URLs behind a password placeholder, connection
parts, mail addresses, assigned hex ids, the hex ids a text shows elsewhere, token counts and the link
labels that are abbreviated commit ids.

The allowlist cuts every region these readers return by its exclusions (`_allowlist_exclusions`).
"""

import re
from bisect import bisect_right
from collections.abc import Iterable
from collections.abc import Iterator
from collections.abc import Mapping
from collections.abc import Sequence
from itertools import pairwise

from secret_redactor._intervals import Interval
from secret_redactor._intervals import intersect
from secret_redactor._intervals import subtract
from secret_redactor._intervals import union
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._types import Span
from secret_redactor.stages._assignments import Assignment
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._assignments import port_parameters
from secret_redactor.stages._candidates import link_targets
from secret_redactor.stages._components import token_components
from secret_redactor.stages._connection import endpoint_lists
from secret_redactor.stages._entropy_shapes import UuidJoinBounds
from secret_redactor.stages._entropy_shapes import hashed_path
from secret_redactor.stages._entropy_shapes import uuid_joined
from secret_redactor.stages._harmless import BOT_COMMAND
from secret_redactor.stages._harmless import DIGEST
from secret_redactor.stages._harmless import HEADER_NAME
from secret_redactor.stages._harmless import HEX_ID
from secret_redactor.stages._harmless import ISSUE_REFERENCE
from secret_redactor.stages._harmless import PACKAGE_FILE
from secret_redactor.stages._harmless import STACK_FRAME
from secret_redactor.stages._harmless import UUID
from secret_redactor.stages._harmless import WORKLOAD_NAME
from secret_redactor.stages._harmless import mail_addresses
from secret_redactor.stages._harmless import noreply_address
from secret_redactor.stages._host_names import endpoint_host
from secret_redactor.stages._host_names import host_list
from secret_redactor.stages._host_names import sql_server_value
from secret_redactor.stages._html_comments import html_comments
from secret_redactor.stages._html_comments import inside_any
from secret_redactor.stages._marks import strip_trailing_marks
from secret_redactor.stages._setting_names import name_components
from secret_redactor.stages._text import TextView
from secret_redactor.stages._token_splits import split_markdown
from secret_redactor.stages._urls import Url
from secret_redactor.stages._urls import placeholders_between_colon_and_at
from secret_redactor.stages._urls import starts_url
from secret_redactor.stages._urls import write_as_passwords

LINK_TARGET = 'link target'
URL_PART = 'url part'
HEX = 'hex id'
DIGEST_KIND = 'digest'
UUID_KIND = 'uuid'
JOINED_UUID_KIND = 'joined uuid'
HASHED_PATH_KIND = 'hashed path'
PACKAGE_FILE_KIND = 'package file'
BOT_COMMAND_KIND = 'bot command'
COMMENT_MARKER_KIND = 'comment marker'
HEADER_NAME_KIND = 'header name'
BOX_DRAWING_KIND = 'box drawing'
PROVIDER_PREFIX = 'provider prefix'
RECORD = 'verification record'
COUNT_KIND = 'count'
TOKEN_COUNT_KIND = 'token count'
FILLER_KIND = 'filler'
PORT_KIND = 'port'
ENDPOINTS_KIND = 'endpoints'
HOST_KIND = 'host'
SETTING_NAME_KIND = 'setting name'
SCHEME_WORD_KIND = 'scheme word'
PLACEHOLDER = 'placeholder'
WORKLOAD_NAME_KIND = 'workload name'
STACK_FRAME_KIND = 'stack frame'
NOREPLY_KIND = 'no reply address'
MAIL_KIND = 'mail address'
RESOURCE_NAME_KIND = 'resource name'
ISSUE_REFERENCE_KIND = 'issue reference'
ISSUE_KEY_KIND = 'issue key'

_LINK_AND_URL_LEFT_OUT = frozenset({JOINED_UUID_KIND, HASHED_PATH_KIND})
"""The whole-value kinds left out inside a relative link target and where a piece starts or ends in a URL."""

_WHOLE_VALUES = (
    (HEX_ID, HEX),
    (DIGEST, DIGEST_KIND),
    (UUID, UUID_KIND),
    (PACKAGE_FILE, PACKAGE_FILE_KIND),
    (BOT_COMMAND, BOT_COMMAND_KIND),
    (WORKLOAD_NAME, WORKLOAD_NAME_KIND),
    (ISSUE_REFERENCE, ISSUE_REFERENCE_KIND),
)
"""The shapes a whole token piece is tested against, with the kind each marks."""

_PATH_OR_FILE = re.compile(r'/|\\(?!$)|\.(?=[A-Za-z0-9]{1,5}$)[A-Za-z0-9]*[A-Za-z][A-Za-z0-9]*$')
"""A path separator, or a file extension of one to five ASCII letters and digits with at least one letter.

A `\\` that is the last character of the value is no separator: a quote ends a token, so the `\\` that escapes a quote
ends its piece.
"""


def joined_uuid_path(value: str, uuid_joins: UuidJoinBounds) -> bool:
    """Tell whether a value is a path or a file name that joins a uuid to plain parts.

    The value holds `/`, or a `\\` that is not its last character, or ends in a dot and one to five
    ASCII letters and digits with at least one letter (`_PATH_OR_FILE`), and is a uuid joined to
    plain parts with the bounds given (`uuid_joined`), as in `uploads/<uuid>.png` or
    `session-<uuid>.log`.

    Returns:
        Whether the value is such a path or file name.
    """
    return _PATH_OR_FILE.search(value) is not None and uuid_joined(value, uuid_joins)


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


def assigned_hex_ids(
    view: TextView, records: Sequence[Interval], *, fields: Mapping[str, frozenset[str]] | None = None
) -> list[Interval]:
    """Return the assigned values outside every HTML comment that are a bare hex id and no record value.

    The value is tested without the punctuation a sentence puts after it
    (`strip_trailing_marks`), and the interval returned is the hex id alone. The name plays no
    part here: under a name that names a secret, `Exclusions._assigned_value` keeps a hex id that is no
    filler in the value unmarked whatever the text shows. An assignment whose value starts inside an HTML comment
    (`html_comments`) gives none, and neither does a value in `records`, the value of a public
    verification record or a marked public key token, public key or page cursor, which is marked with its own
    kind instead. Such a value is hex digits followed by at most a sentence
    mark and a closer, and none of them is the `<` that opens a comment, so a value that starts
    outside every comment lies wholly outside every comment. The assignments are read with the
    `[fields]` table `fields`, the built-in one when omitted (`assignments`).
    """
    text = view.text
    comments = list(html_comments(text))
    comment_starts = [start for start, _ in comments]
    taken = set(records)
    found: list[Interval] = []
    for assignment in assignments(view, fields):
        start, end = assignment.value
        form_end = strip_trailing_marks(text, start, end)
        if (
            HEX_ID.fullmatch(text, start, form_end) is not None
            and (start, form_end) not in taken
            and not inside_any(comments, comment_starts, start)
        ):
            found.append((start, form_end))
    return found


def connection_parts(
    view: TextView, endpoints: re.Pattern[str] | None, *, fields: Mapping[str, frozenset[str]] | None = None
) -> list[tuple[Interval, str]]:
    """Return the port values, Redis endpoint lists and host values of a text, each with its kind.

    A port value (`port_parameters`) is marked as `port`, an endpoint list (`endpoint_lists`)
    whose first character lies in no URL as `endpoints`, and an assigned host value
    (`host_values`, with the listed endings `endpoints`) as `host`. All three are freed in the
    value of every assignment that holds them unless that assignment's name names a secret. An
    endpoint list inside a URL is left to the URL reading, which marks it as a `url part` or leaves
    it unmarked as the value of a connection parameter. A host value that lies wholly inside an
    endpoint list returned keeps `endpoints` alone, the narrower reading; the lists, sorted by
    start, are looked up by bisection. The assignments are read with the `[fields]` table
    `fields`, the built-in one when omitted (`assignments`).
    """
    found = assignments(view, fields)
    lists = [(start, end) for start, end in endpoint_lists(view.text) if view.url_containing(start) is None]
    starts = [start for start, _ in lists]
    hosts = [
        (start, end)
        for start, end in host_values(view, found, endpoints)
        if (index := bisect_right(starts, start) - 1) < 0 or lists[index][1] < end
    ]
    return [
        *((port, PORT_KIND) for port in port_parameters(view.text, found)),
        *((endpoint_list, ENDPOINTS_KIND) for endpoint_list in lists),
        *((value, HOST_KIND) for value in hosts),
    ]


def documented_host(value: str, endpoints: re.Pattern[str] | None) -> bool:
    """Tell whether a value is a host list, a SQL Server server value or one host under a listed ending.

    These are the three host values the entropy rule leaves (`_entropy_shapes.excluded`): a host
    list (`host_list`), a SQL Server server value (`sql_server_value`) and one host name, optionally
    with a port, that ends in an ending of `endpoints` (`endpoint_host`). The value may have any
    length: no floor applies, so a value shorter than the entropy rule reads is a host value too.

    Returns:
        Whether the value reads as such a host value.
    """
    return host_list(value) or sql_server_value(value) or endpoint_host(value, endpoints)


def host_values(view: TextView, assigned: Sequence[Assignment], endpoints: re.Pattern[str] | None) -> list[Interval]:
    """Return the values of the assignments `assigned` that are host values (`documented_host`), without trailing marks.

    The value is tested without the punctuation a sentence puts after it (`strip_trailing_marks`).
    No value here lies inside a URL but one that opens with it, since `assignments` leaves a name
    inside a URL to the URL reading, and a value that opens with a scheme is no host value.

    Returns:
        The values, sorted by start.
    """
    text = view.text
    found: list[Interval] = []
    for assignment in assigned:
        start, end = assignment.value
        end = strip_trailing_marks(text, start, end)
        if start < end and documented_host(text[start:end], endpoints):
            found.append((start, end))
    return found


def marked_addresses(view: TextView) -> list[tuple[Interval, str]]:
    """Return the mail addresses of a text that stand apart outside every URL, each with its kind.

    The addresses are those `mail_addresses` yields; one that shares a character with a URL of the
    text is left to the URL reading, which is found by looking up the URL that holds the address's
    first or last character (`TextView.url_containing`): every URL holds `://` and no address holds
    `:` or `/`, so no URL lies wholly inside an address. An address `noreply_address` accepts is a
    `no reply address`, also when `plain_address` accepts it too, because one address is one region
    and that kind names the narrower reason; every other is a `mail address`. Both kinds are freed in
    the value of every assignment that holds them unless that assignment's name names a secret.
    """
    text = view.text
    return [
        ((start, end), NOREPLY_KIND if noreply_address(text[start:end]) else MAIL_KIND)
        for start, end in mail_addresses(text)
        if view.url_containing(start) is None and view.url_containing(end - 1) is None
    ]


def subtract_all(parts: Iterable[Interval], removed: Sequence[Interval]) -> list[Interval]:
    return [piece for part in parts for piece in subtract(part, removed)]


def urls_behind_password_placeholders(view: TextView, placeholder: PlaceholderFormat) -> tuple[TextView, tuple[Url, ...]]:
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
        raw = TextView(
            write_as_passwords(view.text, written),
            placeholder,
            client_ports=view.client_ports,
            mark_kind_words=view.mark_kind_words,
            password_option_clients=view.password_option_clients,
        )
        urls = tuple(url for url in raw.urls if url.password in written)
        passwords = tuple(sorted({url.password for url in urls if url.password is not None}))
        if passwords == written:
            return raw, urls
        written = passwords
    return view, ()


def list_separators(view: TextView) -> list[Interval]:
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


def relative_link_targets(view: TextView) -> Iterator[Interval]:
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


def _relative(text: str, start: int, end: int) -> Iterator[Interval]:
    if start < end and not starts_url(text, start, end):
        yield start, end


def whole_values(
    view: TextView, uuid_joins: UuidJoinBounds, endpoints: re.Pattern[str] | None, min_length: int
) -> Iterator[tuple[Interval, str]]:
    """Yield the token pieces that are a whole hex id, digest, uuid, package file name, bot command, workload name,
    issue reference or stack frame, or a joined uuid, a host value or a hashed path.

    A piece is a token split at Markdown link syntax, without the `[` or `(` it opens with; one
    more opening `<` or `{` is set aside. The piece is tested without the punctuation a sentence
    puts after a value, one unbalanced closer and one sentence mark in either order, before
    whitespace or the end of the text (`strip_trailing_marks`), as in `id.`, `(id)`, `(id).`,
    `(see id).` and `(It is in id.)`; a piece that a closing quote or backtick ends is tested with
    that punctuation. None of these values but the stack frame ends in such a character itself, so
    that one end decides; a stack frame ends in the `)` of its source line, which its own `(`
    balances, so that `)` is no part of the tail.

    A piece that no shape matches whole is a `joined uuid` when it is a path or a file name that
    joins a uuid to plain parts with the bounds `uuid_joins` (`joined_uuid_path`), because the
    entropy rule leaves it. Such a piece is left out when every character of it lies in a relative
    link target, which is marked as a link target already, and when its first or its last character
    lies in a URL, whose parts the URL reading decides. Both tests look the piece up by bisection.

    A piece that is neither is a `host` when it is a host value with the listed endings
    `endpoints` (`documented_host`), because the entropy rule leaves it.

    A piece that is none of these is a `hashed path` when it is a path that the entropy rule leaves
    because of a content address it holds (`hashed_path`, with the bounds `uuid_joins` and the odd
    part shorter than `min_length`), and is left out where a joined uuid is.
    """
    text = view.text
    linked: list[Interval] | None = None
    for token_start, token_end in view.tokens:
        for start, end in split_markdown(text, token_start, token_end):
            if text[start] in _OPENERS:
                start += 1
            form_end = strip_trailing_marks(text, start, end)
            kind = _whole_value_kind(text, start, form_end, uuid_joins, endpoints, min_length)
            if kind in _LINK_AND_URL_LEFT_OUT:
                if linked is None:
                    linked = union(relative_link_targets(view))
                if (
                    not subtract((start, form_end), linked)
                    or view.url_containing(start) is not None
                    or view.url_containing(form_end - 1) is not None
                ):
                    continue
            if kind is not None:
                yield (start, form_end), kind


def _whole_value_kind(
    text: str, start: int, end: int, uuid_joins: UuidJoinBounds, endpoints: re.Pattern[str] | None, min_length: int
) -> str | None:
    for shape, kind in _WHOLE_VALUES:
        if start < end and shape.fullmatch(text, start, end) is not None:
            return kind
    if start < end and text[end - 1] == ')' and STACK_FRAME.fullmatch(text, start, end) is not None:
        return STACK_FRAME_KIND
    if start < end and joined_uuid_path(text[start:end], uuid_joins):
        return JOINED_UUID_KIND
    if start < end and documented_host(text[start:end], endpoints):
        return HOST_KIND
    if start < end and hashed_path(text[start:end], uuid_joins, min_length):
        return HASHED_PATH_KIND
    return None


def shown_hex_ids(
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


DEFAULT_MAX_TOKEN_COUNT_LENGTH = 12
"""The most digits of a token count, unless a caller sets another bound."""

_COUNT_VALUE = re.compile(r'[0-9]+(?=[\])},;]*\Z)', re.ASCII)
"""A count assigned whole: digits with only closers, `,` or `;` after them in the value; `token_counts` bounds how many."""


def token_counts(
    view: TextView, *, max_length: int = DEFAULT_MAX_TOKEN_COUNT_LENGTH, fields: Mapping[str, frozenset[str]] | None = None
) -> list[Interval]:
    """Return the digits of every count of model tokens assigned whole, sorted.

    The name's last component is `tokens`, or its last two are `token count` or `token limit`
    (`name_components`), as in `inputTokens`, `max_output_tokens` and `totalTokenCount`, the usage
    and limit fields of model APIs; the value, as `assignments` ends it, is one to `max_length` ASCII
    digits with only closers, `,` or `;` after them (`_COUNT_VALUE`). A count whose first digit lies
    in a token component (`token_components`) that begins before the end of the name is left out,
    as in `create(max_tokens=1843)`: a widened finding there holds the name and the number, and
    cutting the number out of it would leave the name replaced beside the number in clear. The
    components are read once and searched by bisection, so the work stays linear in the text. A
    `max_length` of 0 marks nothing. The assignments are read with the `[fields]` table `fields`,
    the built-in one when omitted (`assignments`).
    """
    text = view.text
    components: list[Interval] | None = None
    found: list[Interval] = []
    for assignment in assignments(view, fields):
        words = name_components(text[assignment.name[0] : assignment.name[1]])
        if not words or not (words[-1] == 'tokens' or words[-2:] in (['token', 'count'], ['token', 'limit'])):
            continue
        start, end = assignment.value
        match = _COUNT_VALUE.match(text, start, end)
        if match is None or match.end() - match.start() > max_length:
            continue
        if components is None:
            components = token_components(view)
        index = bisect_right(components, (match.start(), len(text))) - 1
        if index >= 0 and components[index][1] > match.start() and components[index][0] < assignment.name[1]:
            continue
        found.append(match.span())
    return sorted(found)


DEFAULT_MIN_HEX_LABEL_LENGTH = 7
"""The fewest hex digits of a link label that is an abbreviated commit id, unless a caller sets another bound."""

_HEX_LABEL = re.compile(r'[0-9a-fA-F]{1,64}', re.ASCII)
"""A link label of one to sixty-four hex digits in either case; `commit_labels` sets the fewest, and no hex
id a target ends in has more."""

_LABEL_OPENERS = ' \t\n('
"""What may stand right before the `[` of such a label: a space, a tab, a line feed or `(`, so a link
glued to a name, as in `NAME=[...]`, or to any other character keeps its label in that token."""


def commit_labels(view: TextView, *, min_length: int = DEFAULT_MIN_HEX_LABEL_LENGTH) -> Iterator[Interval]:
    """Yield the labels of Markdown links that repeat the start of the hex id their own target ends in.

    The label is the whole text between `[` and `](` of a link (`link_targets`), `min_length` to
    sixty-four ASCII hex digits in either case (`_HEX_LABEL`), and its `[` starts the text or
    follows a space, a tab, a line feed or `(` (`_LABEL_OPENERS`), no other character. The target
    is read as its first run of characters other than whitespace, so a title is left out, cut
    before the first `#`, then before the first `?`, and stripped of trailing `/`; its last path
    segment, or the whole target where it holds no `/`, is a hex id (`HEX_ID`) that starts with the
    label in any case, as in `[1a2b3c4d](https://git.example.com/app/-/tree/<40 digits>)`. The `[`
    is looked for no further back than 65 characters before the `]`, so the work stays linear in
    the text. A `min_length` above 64 marks nothing.
    """
    text = view.text
    for middle, close in link_targets(view).items():
        opener = text.rfind('[', max(0, middle - 65), middle)
        if (
            opener < 0
            or (opener > 0 and text[opener - 1] not in _LABEL_OPENERS)
            or middle - opener - 1 < min_length
            or not _HEX_LABEL.fullmatch(text, opener + 1, middle)
        ):
            continue
        target = text[middle + 2 : close].split(maxsplit=1)
        if not target:
            continue
        path = target[0].split('#', 1)[0].split('?', 1)[0].rstrip('/')
        last = path.rsplit('/', 1)[-1]
        if HEX_ID.fullmatch(last) is not None and last.lower().startswith(text[opener + 1 : middle].lower()):
            yield opener + 1, middle


def header_names(text: str) -> Iterator[Interval]:
    for match in _BACKTICKED.finditer(text):
        if HEADER_NAME.fullmatch(text, *match.span('name')) is not None:
            yield match.span('name')
    for match in _HEADER_FLAG.finditer(text):
        yield match.span('name')

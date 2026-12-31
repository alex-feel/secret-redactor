"""Recognizers of values that look like a secret but are none.

The shapes are digests, uuids, files named by a uuid, package file names, stack frames, test names with a
short prefix, .NET member paths with a compiler-generated name, qualified class names, names of Kubernetes
workloads and machines, hex ids, chat commands addressed to a bot, references to an issue or pull request
of another repository, issue keys, header names, runs of box-drawing characters and two shapes of a mail address. Every
shape but the run of box-drawing characters is written to match a whole value, so a secret that merely
contains such a shape is not taken for one; the run is searched for anywhere in a text,
and the allowlist decides itself which runs it marks. The mail addresses are searched for in a text too, by
`mail_addresses`, which yields an address that stands apart where it starts and ends, so the part after the
`=` of a list's bounce address is yielded on its own.
`is_harmless` tests the digest, the uuid, the file named by a uuid, the package file name, the test name,
the .NET member path, the qualified class name, the workload name and the stack frame, the long values the
entropy rule leaves alone, and also takes a stack frame followed by one JSON-escaped line break (`\\n` or
`\\r\\n`, alone or followed by `\\tat`) for harmless, and a frame without a source line in four printed
forms: a file with one dot, as in `(Sender.java)`, a word in angle brackets, as in `(<generated>)`, and the
part before the blank of a
`(Native Method)`, `(Native method)` or `(Unknown Source)` frame when the text goes on with the rest,
whatever follows the tail's `)`; the allowlist uses
every shape but the file named by a uuid, the test name, the .NET member path and the qualified class name, and of
the stack frames only the frame with a source line as a whole value. The
hash a `kubeadm join` command pins after `--discovery-token-ca-cert-hash` is no secret either:
`pinned_hash_values` searches a text for the option with that value, and the named-value readings
drop a value that is that hash. `image_reference` reads a container image reference with a `/` in its
name and a tag, a digest or both into its registry host, path components, tag and digest, for the
readings that judge its parts rather than the whole reference. `noreply_address` and `plain_address` test
a value for the entropy rule, and `mail_addresses` finds the addresses of a text that either accepts, for
the allowlist.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass

from secret_redactor._intervals import Interval

__all__ = [
    'BOT_COMMAND',
    'BOX_DRAWING',
    'CA_CERT_HASH',
    'DIGEST',
    'HEADER_NAME',
    'HEX_ID',
    'ISSUE_KEY',
    'ISSUE_REFERENCE',
    'PACKAGE_FILE',
    'STACK_FRAME',
    'UUID',
    'WORKLOAD_NAME',
    'ImageReference',
    'image_reference',
    'is_harmless',
    'mail_addresses',
    'noreply_address',
    'pinned_hash_values',
    'plain_address',
]

_STANDARD_HEADERS = (
    'Accept',
    'Accept-Charset',
    'Accept-Encoding',
    'Accept-Language',
    'Access-Control-Allow-Credentials',
    'Access-Control-Allow-Headers',
    'Access-Control-Allow-Methods',
    'Access-Control-Allow-Origin',
    'Access-Control-Expose-Headers',
    'Access-Control-Max-Age',
    'Access-Control-Request-Headers',
    'Access-Control-Request-Method',
    'Age',
    'Allow',
    'Api-Key',
    'Authorization',
    'Cache-Control',
    'Connection',
    'Content-Disposition',
    'Content-Encoding',
    'Content-Language',
    'Content-Length',
    'Content-Location',
    'Content-Range',
    'Content-Security-Policy',
    'Content-Type',
    'Cookie',
    'Date',
    'ETag',
    'Expect',
    'Expires',
    'Forwarded',
    'From',
    'Host',
    'If-Match',
    'If-Modified-Since',
    'If-None-Match',
    'If-Range',
    'If-Unmodified-Since',
    'Last-Modified',
    'Link',
    'Location',
    'Max-Forwards',
    'Origin',
    'Pragma',
    'Private-Token',
    'Proxy-Authenticate',
    'Proxy-Authorization',
    'Range',
    'Referer',
    'Retry-After',
    'Server',
    'Set-Cookie',
    'Strict-Transport-Security',
    'TE',
    'Trailer',
    'Transfer-Encoding',
    'Upgrade',
    'User-Agent',
    'Vary',
    'Via',
    'WWW-Authenticate',
)
"""The standard HTTP header names, and the common credential headers without the `X-` prefix."""

HEADER_NAME = re.compile(
    r'X-[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?|(?i:'
    + '|'.join(re.escape(name) for name in sorted(_STANDARD_HEADERS, key=len, reverse=True))
    + ')',
    re.ASCII,
)
"""An HTTP header name: an `X-` name of words joined by `-`, or a standard header name, without regard to case."""

HEX_ID = re.compile(r'[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32}', re.ASCII)
"""A hexadecimal id of 32, 40 or 64 digits, such as an MD5 checksum, a commit id or a SHA-256 digest."""

DIGEST = re.compile(r'(?:[A-Za-z0-9._/:=-]*[@=])?sha(?:1|256|512):[0-9a-fA-F]+', re.ASCII)
"""A `sha1:`, `sha256:` or `sha512:` digest: alone, after an image name and `@`, as in `app@sha256:...`,
or after an option and `=`, as in the hash pin `--hash=sha256:...`."""

CA_CERT_HASH = re.compile(
    r'(?<![^\s`"\'])--discovery-token-ca-cert-hash(?:=|[ \t]+)(?P<hash>sha256:[0-9a-fA-F]{64})'
    r'(?P<marks>[.,;:!?)\]}"\'`]*)(?!\S)',
    re.ASCII,
)
"""The `--discovery-token-ca-cert-hash` option of `kubeadm join` and its value, `sha256:` and 64 hex digits.

The value is a hash of the public key of the cluster's root certificate authority, which a joining
node pins; it is no secret. The option opens a token, and its value follows a `=` or blanks and ends
its token: after the 64th digit only the sentence marks, closers and quotes of the `marks` group may
stand before whitespace or the end of the text. The `hash` group is the hash, and the `marks` group
what follows it in its token. Only this option and this shape are read: the bootstrap token and the
`--certificate-key` of the same command are secrets and stay values."""


def pinned_hash_values(text: str) -> list[tuple[int, int]]:
    """Return the values of a text that pin a public key by its hash, so no rule reads them as a secret.

    The one such value is the `sha256:` hash after the `--discovery-token-ca-cert-hash` option of
    `kubeadm join` (`CA_CERT_HASH`), where it ends its token. A value a rule reads that lies wholly
    inside one of these intervals is no value, whichever naming word or name it follows, while a
    longer value that holds the hash, and every other value of the same command, the bootstrap token
    and the certificate key included, is read as before.

    Args:
        text: The text to search.

    Returns:
        The intervals of the hashes, each with the sentence marks, closers and quotes after it, sorted
        by start; they never overlap or touch, each standing behind its own option.
    """
    return [(match.start('hash'), match.end('marks')) for match in CA_CERT_HASH.finditer(text)]


UUID = re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', re.ASCII)
"""A uuid in its usual 8-4-4-4-12 form."""

_UUID_FILE = re.compile(UUID.pattern + r'\.(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{1,5}', re.ASCII)
"""A file named by a uuid: a uuid, a dot and an extension of one to five ASCII letters and digits with at least one
letter, as upload and export services name a stored file (`.png`, `.mp4`, `.m4a`, `.7z`, `.woff2`)."""

PACKAGE_FILE = re.compile(
    r'[A-Za-z0-9_.]+-[0-9][A-Za-z0-9_.+!]*'
    r'(?:(?:-[0-9][A-Za-z0-9_]*)?-[A-Za-z0-9_.]+-[A-Za-z0-9_.]+-[A-Za-z0-9_.]+\.whl'
    r'|\.(?:tar\.gz|tar\.bz2|tgz|zip))',
    re.ASCII,
)
"""A wheel file name (`name-version(-build)-python-abi-platform.whl`) or a source archive name."""

_FRAME_HEAD = (
    r'(?:[\w$.-]+/(?:[\w$.-]+(?:@[\w.+-]+)?)?/|[\w$.-]+(?:@[\w.+-]+)?/)?'
    r'(?![\w$.]*\.\.)[\w$][\w$.]*\.(?:<init>|<clinit>|[\w$-]*[\w$])'
)

STACK_FRAME = re.compile(
    _FRAME_HEAD
    + r'\((?:'
    + r'[\w$-]+(?:\.[\w$-]+)?\.[A-Za-z]+:[0-9]+'
    + r'|[\w$.-]+@[\w.+-]+/[\w$-]+\.[A-Za-z]+:[0-9]+'
    + r'|SourceFile:[0-9]+'
    + r'|r8-map-id-[0-9a-f]+:[0-9]+'
    + r')\)'
)
"""A stack frame as the JVM prints it with a source line, as in `org.example.queue.Sender.runOnce(Sender.java:243)`.

An optional prefix names a class loader, a module or both and ends in `/`: `module/` or
`module@version/`, `loader/module/` or `loader/module@version/`, or `loader//` for the unnamed
module of a named class loader. Then come the class name, its package parts joined by single dots
(`$` allowed), a dot, the method name or `<init>` or `<clinit>`, and the file and the line number in
parentheses. Names may hold letters of any alphabet, as Java names do. The method name may hold `-`
anywhere but at its end, as Kotlin writes `send-Q7xK2mP`. The file name may hold one more dot before
its extension, as in `(Scopes.common.kt:28)`. The file may follow a module, `@`, a version and `/`,
as in `(java.base@17.0.2/Thread.java:833)`, with one dot in its name. In place of a file the
parentheses may hold one of the names a code shrinker writes, `SourceFile` or `r8-map-id-` and
lowercase hexadecimal digits, as in `(SourceFile:12)` and `(r8-map-id-3fa9:3)`. Every form carries a
source line. A frame printed without one is not this shape: `is_harmless` reads a file with one dot, a
word in angle brackets, `(Native Method)` and `(Unknown Source)` through shapes of their own, while
`(SourceFile)`, an `r8-map-id-` name or a two-dot file without a line is no harmless shape.
"""

_ESCAPED_LINE_ENDINGS = (r'\n\tat', r'\r\n\tat', r'\n', r'\r\n')
"""The JSON-escaped line break, alone or with the escaped indent and `at` of the next frame, that a
JSON string glues to a frame: `\\n`, `\\r\\n`, `\\n\\tat` or `\\r\\n\\tat`."""

_FRAME_WITHOUT_LINE = re.compile(_FRAME_HEAD + r'\([\w$-]+\.[A-Za-z]+\)')
"""A stack frame printed without a line number, its file name with exactly one dot and an extension of
letters, as in `org.example.queue.Sender.runOnce(Sender.java)`."""

_GENERATED_CODE_FRAME = re.compile(_FRAME_HEAD + r'\(<[\w-]+>(?::[0-9]+)?\)')
"""A stack frame of generated code, a word in angle brackets in place of the file, with or without a
line, as in `(<generated>)` or `(<notebook>:4)`."""

_SPACED_TAIL_FRAME_HEAD = re.compile(_FRAME_HEAD + r'\((?:Native(?= [Mm]ethod\))|Unknown(?= Source(?::[0-9]+)?\)))')
"""The part before the blank of a frame whose tail holds one, `(Native Method)`, `(Native method)` or
`(Unknown Source)` with or without `:` and a line, up to `(Native` or `(Unknown`; the rest of the tail
must follow in the text, and what stands after its `)` is not read."""

_GENERATED = '[bcdfghjklmnpqrstvwxz2456789]'
"""A character of the alphabet Kubernetes draws generated name suffixes from (`k8s.io/apimachinery/pkg/util/rand`)."""
_TEMPLATE_HASH = '[4-9bcdf]{6,10}'
"""A pod-template hash: the decimal form of a 32-bit hash with each digit mapped into that alphabet, so only
`4` to `9`, `b`, `c`, `d` and `f` occur; six or more of them, as all but about one in forty thousand hashes have."""
_LETTERED_HASH = '(?=[4-9]{0,9}[bcdf])[4-9bcdf]{6,10}'
"""A pod-template hash that holds at least one of `b`, `c`, `d` and `f`, as all but about one hash in 95 does,
so that words and then six to ten digits alone are no such name."""
_FIRST_WORD = '[a-z]{1,63}(?:[0-9]{1,61}[a-z]{1,61})?[0-9]{0,61}'
_WORD = '(?:[a-z]{1,63}(?:[0-9]{1,61}[a-z]{1,61})?[0-9]{0,61}|[0-9]{1,63})'

WORKLOAD_NAME = re.compile(
    r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?/)?'
    rf'(?:{_FIRST_WORD}(?:-{_WORD})*-(?:{_TEMPLATE_HASH}-{_GENERATED}{{5}}|{_LETTERED_HASH})'
    rf'|{_FIRST_WORD}(?:-{_WORD})+-{_GENERATED}{{5}}(?:-{_GENERATED}{{5}})?)',
    re.ASCII,
)
"""The name of a Kubernetes workload or of a machine it runs on, with the generated tail Kubernetes gives it.

An optional namespace and `/` (`payments/`), then words joined by `-`: lowercase ASCII letters with
optional digits after them and at most one run of digits between them, as in `k8s` and `e2e`, or
digits alone, the first word starting with a letter; then the generated tail:
a pod-template hash, alone as a ReplicaSet name ends, where it holds at least one of `b`, `c`, `d` and `f`,
or followed by a five-character suffix as a Deployment pod ends; or, after at least two words, one
five-character suffix, as a DaemonSet, Job or CronJob pod ends (the scheduled minute of a CronJob is a
word of digits), or two of them, as the name of a machine created from a generated machine set ends.
The suffixes and the hash are drawn from an alphabet without vowels, so no word of a language ends a
name of this shape by chance.
"""

BOT_COMMAND = re.compile(r'/[A-Za-z0-9_]{1,32}@[A-Za-z][A-Za-z0-9_]{1,28}(?i:bot)', re.ASCII)
"""A chat command addressed to a bot, as in `/stop@ExampleHelperBot`.

A `/`, a command of 1 to 32 Latin letters, digits or underscores, an `@`, and a bot user name of 5 to
32 such characters that starts with a letter and ends in `bot` in any case.
"""

ISSUE_REFERENCE = re.compile(
    r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?(?:_[A-Za-z0-9]{3,8})?/[A-Za-z0-9._-]{1,100}#[0-9]+', re.ASCII
)
"""A reference to an issue or pull request of another repository in the form GitHub links, as in `octo-org/octo-repo#26`.

An account name of 1 to 39 ASCII letters, digits and hyphens that neither starts nor ends with a hyphen,
optionally followed by the `_` and the short code of a managed account, 3 to 8 more letters and digits; a
`/` and a repository name of 1 to 100 ASCII letters, digits, `.`, `-` and `_`; a `#` and the number of the
issue or pull request, one or more digits.
"""

ISSUE_KEY = re.compile(r'[A-Za-z][A-Za-z0-9_]+-[0-9]+', re.ASCII)
"""An issue key, as in `PROJ-1234` or `cBilling-37`: a project key of a letter and one or more ASCII
letters, digits or underscores, a hyphen and the number of the issue."""

BOX_DRAWING = re.compile('[\u2500-\u257f]+')
"""A run of characters of the Unicode block Box Drawing, U+2500 to U+257F, such as the bars and corners of
a table drawn in a terminal."""

_TEST_NAME = re.compile(r'[A-Za-z]{1,8}[0-9]{1,4}_(?P<sentence>[a-z][A-Za-z0-9]*|[A-Z][a-z][A-Za-z0-9]*)(?:\(\))?', re.ASCII)
"""A test name with a short prefix, as in `p3_aParcelScannedAtTheDoorIsMarkedDelivered`: one to eight ASCII
letters, one to four digits and `_`, a sentence of ASCII letters and digits that opens with a lowercase letter
or with a capital and a lowercase letter, and optionally `()`."""

_WORD_START = re.compile('[A-Z]|[0-9]+', re.ASCII)
"""The start of a word inside a sentence in camel case: one capital or one run of digits."""

_THREE_CAPITALS = re.compile('[A-Z]{3}', re.ASCII)
"""Three capitals in a row, as an acronym is written."""

_DIGIT_BEFORE_LOWER = re.compile('[0-9][a-z]', re.ASCII)
"""A digit right before a lowercase letter."""


def _test_name(text: str, start: int, end: int) -> bool:
    """Tell whether a value is a test name with a short prefix whose sentence reads as words in camel case.

    After its first character the sentence holds at least three word starts, each one capital or one run of
    digits; no digit stands right before a lowercase letter; no three capitals stand in a row; and at least
    three in four of its letters are lowercase.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the whole value reads as such a test name.
    """
    match = _TEST_NAME.fullmatch(text, start, end)
    if match is None:
        return False
    sentence = match['sentence']
    lower = sum(character.islower() for character in sentence)
    letters = sum(character.isalpha() for character in sentence)
    return (
        len(_WORD_START.findall(sentence, 1)) >= 3
        and _DIGIT_BEFORE_LOWER.search(sentence) is None
        and _THREE_CAPITALS.search(sentence) is None
        and lower * 4 >= letters * 3
    )


_CLASS_NAME = re.compile(r'[A-Z][A-Za-z0-9]*', re.ASCII)
"""A capital followed by ASCII letters and digits."""

_VERSION = re.compile(r'v[0-9]+(?:(?:alpha|beta|rc)[0-9]*)?', re.ASCII)
"""A version inside a class name: `v`, digits and an optional `alpha`, `beta` or `rc` part with digits."""


def _class_name(value: str) -> bool:
    """Tell whether a value is a class name in Pascal case.

    It opens with a capital and holds ASCII letters and digits; no digit stands right before a lowercase letter
    but inside a version, as in `Cartv1beta2Item`, while `Shelf2Reader` holds a digit after a word; and at least
    half its characters are lowercase letters.

    Args:
        value: The value to test.

    Returns:
        Whether the value reads as such a class name.
    """
    if _CLASS_NAME.fullmatch(value) is None:
        return False
    lower = sum(character.islower() for character in value)
    return _DIGIT_BEFORE_LOWER.search(_VERSION.sub('0', value)) is None and lower * 2 >= len(value)


_NAME_SEPARATORS = re.compile(r'[.-](?:[.-]|$)')
"""A `.` or `-` next to another `.` or `-`, or at the end of a name."""


def _source_name(name: str) -> bool:
    """Tell whether a name inside a generated name reads as a name of the source code, as the compiler writes it.

    It holds no `.` or `-` at its end or next to another `.` or `-`, no digit right before a lowercase letter,
    and at least half of its letters and digits are lowercase, as in `PushShelf` and `LoadDB`, while `Run2fa` and
    `HTTPGet` fail.

    Args:
        name: The name between the angle brackets, or the name of a local function before `|`.

    Returns:
        Whether the name reads as a name of the source code.
    """
    if _NAME_SEPARATORS.search(name) is not None:
        return False
    alphanumeric = [character for character in name if character.isalnum()]
    lower = sum(character.islower() for character in alphanumeric)
    return _DIGIT_BEFORE_LOWER.search(name) is None and lower * 2 >= len(alphanumeric)


_GENERATED_NAME = re.compile(
    r'<(?:(?P<method>[A-Za-z_][A-Za-z0-9_.-]*)|\.c?ctor|<[A-Za-z_][A-Za-z0-9_]*>\$)?>[0-9A-Za-z]'
    r'(?:__(?:(?P<local>[A-Za-z_][A-Za-z0-9_]*)\|)?[A-Za-z]*(?:[0-9]+(?:#[0-9]+)?)?(?:_[0-9]+(?:#[0-9]+)?)?)?',
    re.ASCII,
)
"""A name the C# compiler generates.

`<`, then the method name, `.ctor`, `.cctor`, the entry point of top-level statements `<Main>$` or nothing, `>`, a
letter or digit that tells the kind, and an optional `__` with a local function's name and `|`, a suffix of
letters, a method ordinal and an entity ordinal after `_`, each ordinal with an optional `#` and a generation, as in
`<PushShelf>b__12_0`, `<>c`, `<>c__DisplayClass9_0`, `<DrainAsync>d__7`, `<.ctor>b__7_1`, `<Count>k__BackingField`
and `<Main>g__Configure|0_1`. The method name and the local function's name are captured for the word test.
"""

_MEMBER_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]*', re.ASCII)
"""An identifier of ASCII letters, digits and `_` that opens with a letter or `_`."""

_PARAMETER = re.compile(
    r'\((?:(?P<namespace>[A-Za-z0-9_.]*\.)?(?P<type>[A-Z][A-Za-z0-9]*)(?:\[\])?[&*]?)?\)?',
    re.ASCII,
)
"""What a token of a .NET frame holds after the member path: `(`, the type of the first parameter with its
namespace, `[]`, `&` or `*`, and `)`, any of them left out."""


def _dotnet_member(text: str, start: int, end: int) -> bool:
    """Tell whether a value is the member path of a .NET stack frame that holds a compiler-generated name.

    The path is two or more names joined by single dots, each a name the compiler generates (`_GENERATED_NAME`)
    or an identifier, at least one of them generated, as in `Library.Catalog.ShelfSync.<PushShelf>b__12_0`; a
    method name or a local function's name inside a generated name must pass the word test (`_source_name`). The
    path may be followed by `(`, the type of the first parameter, a class name in Pascal case (`_class_name`), and
    `)`.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the value reads as such a member path.
    """
    position, parts, generated = start, 0, False
    while True:
        match = _GENERATED_NAME.match(text, position, end)
        if match is not None:
            names = (match['method'], match['local'])
            if any(name is not None and not _source_name(name) for name in names):
                return False
            generated = True
        else:
            match = _MEMBER_NAME.match(text, position, end)
            if match is None:
                return False
        parts += 1
        position = match.end()
        if position + 1 < end and text[position] == '.':
            position += 1
            continue
        break
    if parts < 2 or not generated:
        return False
    if position == end:
        return True
    rest = _PARAMETER.fullmatch(text, position, end)
    return rest is not None and (rest['type'] is None or _class_name(rest['type']))


_QUALIFIED_NAME = re.compile(r'(?P<package>[a-z][a-z0-9_.]*)\.(?P<name>[A-Z][A-Za-z0-9]*)', re.ASCII)
"""A qualified class name as Java writes it, as in `org.northwind.protocol.cart.ProtoCartv1ItemAddReq`."""

_PACKAGE_PART = re.compile(r'[a-z][a-z0-9_]*', re.ASCII)
"""A package name: lowercase ASCII letters, digits and `_`, opening with a letter."""


def _qualified_name(text: str, start: int, end: int) -> bool:
    """Tell whether a value is a qualified class name: two or more package names and a class name in Pascal case.

    Each package name is lowercase ASCII letters, digits and `_` and opens with a letter; the names are joined by
    single dots, and a dot joins the class name (`_class_name`), as in `io.northwind.codec.http2.Http2FrameCodec`.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the value reads as a qualified class name.
    """
    match = _QUALIFIED_NAME.fullmatch(text, start, end)
    if match is None:
        return False
    parts = match['package'].split('.')
    return len(parts) >= 2 and all(_PACKAGE_PART.fullmatch(part) for part in parts) and _class_name(match['name'])


_SHAPES = (DIGEST, UUID, _UUID_FILE, PACKAGE_FILE, STACK_FRAME, _FRAME_WITHOUT_LINE, _GENERATED_CODE_FRAME, WORKLOAD_NAME)


def is_harmless(text: str, start: int, end: int) -> bool:
    """Tell whether a value is a digest, a uuid, a file named by a uuid, a package file name, a test name with a
    short prefix, a .NET member path with a compiler-generated name, a qualified class name, the name of a workload
    or machine with its generated tail, or a stack frame as the JVM prints it, as a whole.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether one of the harmless shapes, the test name, the .NET member path or the qualified class name matches
        the whole value, the stack frame matches it up to a JSON-escaped line break (`\\n` or `\\r\\n`, alone or
        followed by `\\tat`), or the value is the part of a `(Native Method)`, `(Native method)` or
        `(Unknown Source)` frame before its blank and the text goes on with the rest of that tail.
    """
    if any(shape.fullmatch(text, start, end) is not None for shape in _SHAPES):
        return True
    if _test_name(text, start, end):
        return True
    if _dotnet_member(text, start, end):
        return True
    if _qualified_name(text, start, end):
        return True
    frame = STACK_FRAME.match(text, start, end)
    if frame is not None and text[frame.end() : end] in _ESCAPED_LINE_ENDINGS:
        return True
    head = _SPACED_TAIL_FRAME_HEAD.match(text, start)
    return head is not None and head.end() == end


_HOST = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?', re.ASCII)
"""A registry host: ASCII letters, digits, `.` and `-`, neither at its ends, with an optional port of 1 to 5 digits."""
_COMPONENT = re.compile(r'[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?', re.ASCII)
"""A path component: lowercase ASCII letters and digits, with `.`, `_` and `-` between them, never at its ends."""
_TAG = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}', re.ASCII)
"""A tag: 1 to 128 ASCII letters, digits, `_`, `.` and `-` that do not start with `.` or `-`."""
_DIGEST = re.compile(r'[a-z0-9][a-z0-9+._-]*:[0-9a-fA-F]{32,}', re.ASCII)
"""A digest: an algorithm of lowercase letters, digits, `+`, `.`, `_` and `-`, a `:` and 32 or more hex digits."""


@dataclass(frozen=True, slots=True)
class ImageReference:
    """The parts of a container image reference, as intervals of the text read.

    Attributes:
        parts: The registry host, when there is one, then the path components, left to right.
        tag: The tag after the `:`, or `None`.
        digest: The digest after the `@`, or `None`.
    """

    parts: tuple[Interval, ...]
    tag: Interval | None
    digest: Interval | None


def image_reference(text: str, start: int, end: int) -> ImageReference | None:
    """Read a range of a text as a container image reference, as `registry.example.com:5000/team/app:v1.2.3` is one.

    Everything after the first `@` is a digest, and the tag is what follows the first `:` after the
    last `/`; a reference has a tag, a digest or both. Its name holds two or more parts joined by
    `/`: the first is a registry host when it holds a `.` or a `:` or is `localhost`, and every
    other part is a lowercase path component.

    Returns:
        The reference's parts, or `None` when the range is no such reference.
    """
    digest: Interval | None = None
    at = text.find('@', start, end)
    if at >= 0:
        if _DIGEST.fullmatch(text, at + 1, end) is None:
            return None
        digest, end = (at + 1, end), at
    slash = text.rfind('/', start, end)
    if slash < 0:
        return None
    tag: Interval | None = None
    colon = text.find(':', slash, end)
    if colon >= 0:
        if _TAG.fullmatch(text, colon + 1, end) is None:
            return None
        tag, end = (colon + 1, end), colon
    if tag is None and digest is None:
        return None
    parts: list[Interval] = []
    position = start
    for index, part in enumerate(text[start:end].split('/')):
        part_end = position + len(part)
        host = index == 0 and ('.' in part or ':' in part or part == 'localhost')
        if (_HOST if host else _COMPONENT).fullmatch(text, position, part_end) is None:
            return None
        parts.append((position, part_end))
        position = part_end + 1
    return ImageReference(tuple(parts), tag, digest)


_LOGIN = r'[A-Za-z0-9_.](?:[A-Za-z0-9_.-]{0,37}[A-Za-z0-9_-])?'
"""An account login: 1 to 39 ASCII letters, digits, `_`, `.` and `-`, not opening with `-` and, when longer
than one character, not ending in `.`."""
_NOREPLY_ADDRESS = re.compile(r'[0-9]+[+-]' + _LOGIN + r'(?:\[bot\])?@([A-Za-z0-9.-]*[A-Za-z0-9])')
"""An account id of digits, `+` or `-`, a login, optionally `[bot]`, `@` and, captured, a host of ASCII
letters, digits, `.` and `-` that ends in a letter or a digit; `noreply_address` tests the host's labels."""
_NOREPLY_LABEL = 'noreply'

_PLAIN_ADDRESS = re.compile(r'[A-Za-z0-9._+-]+(?:\[bot\])?@[A-Za-z0-9-]+\.[A-Za-z0-9.-]*[A-Za-z0-9]')
"""A mail address: a local part of ASCII letters, digits, `.`, `_`, `+` and `-`, optionally ending in `[bot]`,
`@`, and a host whose first label is ASCII letters, digits and `-`, then a `.` and letters, digits, `.` and
`-` that end in a letter or a digit."""
_PLAIN_SEPARATORS = re.compile(r'[-_.@+]+')
_PLAIN_PART = re.compile(r'[A-Za-z]+[0-9]*|[0-9]+')
"""A part of a plain address: ASCII letters followed by optional ASCII digits, or ASCII digits alone."""
_BOT_SUFFIX = '[bot]@'

_ADDRESS = re.compile(
    r'(?:(?<=mailto:)|(?<=MAILTO:)|(?<![A-Za-z0-9._%+\-/@:]))'
    r'[A-Za-z0-9._+-]+(?:\[bot\])?@[A-Za-z0-9-]+\.[A-Za-z0-9.-]*[A-Za-z0-9]'
)
"""A mail address as it stands in a text: at the start of the text, right after `mailto:` or `MAILTO:`, or
after a character that is none of an ASCII letter or digit, `.`, `_`, `%`, `+`, `-`, `/`, `@` and `:`."""
_GLUED_AFTER = re.compile(r'[_%+@-]')
"""A character after a run that refuses it: `_`, `%`, `+`, `@`, or a `-` the pattern did not take into the host."""


def _unbracketed(value: str) -> str | None:
    """Return a value without one pair of angle brackets around it, or `None` when a bracket stands unpaired."""
    if value.startswith('<') != value.endswith('>'):
        return None
    return value[1:-1] if value.startswith('<') else value


def noreply_address(value: str) -> bool:
    """Tell whether a value is an account's no-reply address, bare or in one pair of angle brackets.

    Such an address is one or more ASCII digits, `+` or `-`, a login of 1 to 39 ASCII letters, digits,
    `_`, `.` and `-` that does not open with `-` and, when longer than one character, does not end in
    `.`, optionally `[bot]`, `@`, and a host of ASCII letters, digits, `.` and `-` ending in a letter or a
    digit in which one whole label, not the last, is the lowercase word `noreply`, as in
    `12345+jdoe@users.noreply.example.com`. The host is tested by its labels, so the test reads a value
    in time linear in its length.

    Returns:
        Whether the value reads as such an address.
    """
    address = _unbracketed(value)
    match = None if address is None else _NOREPLY_ADDRESS.fullmatch(address)
    return match is not None and _NOREPLY_LABEL in match.group(1).split('.')[:-1]


def plain_address(value: str) -> bool:
    """Tell whether a value is a mail address whose parts are words and digits, bare or in one pair of angle brackets.

    The value fullmatches a local part of ASCII letters, digits, `.`, `_`, `+` and `-`, optionally ending
    in `[bot]` written in lowercase, `@`, and a host with a dot that ends in a letter or a digit, as in
    `support+billing-issue-4821@help.example.com`; split at every run of `-`, `_`, `.`, `@` and `+`,
    with the first `[bot]@` read as `@`, it gives at least three nonempty parts, each ASCII
    letters followed by optional ASCII digits, or ASCII digits alone. So `alice@example.com` is one, while
    `alice@example` (no dot in the host), `-@b.c` (two parts), `j0hn@example.com` (letters around digits),
    `alice@2fa.example.com` (digits then letters) and a reply address whose key mixes letters and digits
    are none.

    Returns:
        Whether the value reads as such an address.
    """
    address = _unbracketed(value)
    if address is None or _PLAIN_ADDRESS.fullmatch(address) is None:
        return False
    parts = [part for part in _PLAIN_SEPARATORS.split(address.replace(_BOT_SUFFIX, '@', 1)) if part]
    return len(parts) >= 3 and all(_PLAIN_PART.fullmatch(part) for part in parts)


def mail_addresses(text: str) -> Iterator[Interval]:
    """Yield the mail addresses of a text that stand apart and that `noreply_address` or `plain_address` accepts.

    A run that reads as a mail address starts at the start of the text, right after `mailto:` or
    `MAILTO:` written exactly so, or after a character that is none of an ASCII letter or digit, `.`, `_`,
    `%`, `+`, `-`, `/`, `@` and `:`, and reaches as far as it can; it is refused when `_`, `%`, `+`, `@`, or
    a `-` that no letter or digit follows, comes right after it, and it is yielded only when one of the two
    tests accepts it whole. So a letter, `.`, `_`, `+` or `-` glued before an address belongs to the run,
    and a letter or a digit glued after its host, or a `-` or `.` before one, makes a longer host. A URL's
    userinfo, after `/` or `:`, an address glued after a colon and an address that is a segment of a route
    or a path are no address here.

    Yields:
        The interval of each such address, without angle brackets around it.
    """
    for match in _ADDRESS.finditer(text):
        run = match.group()
        if _GLUED_AFTER.match(text, match.end()) is None and (noreply_address(run) or plain_address(run)):
            yield match.span()

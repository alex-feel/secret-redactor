"""Recognizers of values that look like a secret but are none.

The shapes are digests, uuids, package file names, stack frames, test names with a short prefix, hex
ids, chat commands addressed to a bot, header names and runs of box-drawing characters. Every shape but
the run of box-drawing characters is written to match a whole value, so a secret that merely contains
such a shape is not taken for one; the run is searched for anywhere in a text, and the allowlist
decides itself which runs it marks. `is_harmless` tests the digest, the uuid, the package file name,
the test name and the stack frame, the long values the entropy rule leaves alone, and also takes a
stack frame followed by one JSON-escaped line break (`\\n` or `\\r\\n`, alone or followed by `\\tat`)
for harmless; the allowlist uses every shape but the stack frame and the test name. The hash a
`kubeadm join` command pins after `--discovery-token-ca-cert-hash` is no secret either:
`pinned_hash_values` searches a text for the option with that value, and the named-value readings drop
a value that is that hash.
"""

import re

__all__ = [
    'BOT_COMMAND',
    'BOX_DRAWING',
    'CA_CERT_HASH',
    'DIGEST',
    'HEADER_NAME',
    'HEX_ID',
    'PACKAGE_FILE',
    'STACK_FRAME',
    'UUID',
    'is_harmless',
    'pinned_hash_values',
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
source line: a frame without a line number, as in `(Sender.java)`, `(SourceFile)`, `(Unknown Source)`
or `(Native Method)`, is not this shape.
"""

_ESCAPED_LINE_ENDINGS = (r'\n\tat', r'\r\n\tat', r'\n', r'\r\n')
"""The JSON-escaped line break, alone or with the escaped indent and `at` of the next frame, that a
JSON string glues to a frame: `\\n`, `\\r\\n`, `\\n\\tat` or `\\r\\n\\tat`."""

BOT_COMMAND = re.compile(r'/[A-Za-z0-9_]{1,32}@[A-Za-z][A-Za-z0-9_]{1,28}(?i:bot)', re.ASCII)
"""A chat command addressed to a bot, as in `/stop@ExampleHelperBot`.

A `/`, a command of 1 to 32 Latin letters, digits or underscores, an `@`, and a bot user name of 5 to
32 such characters that starts with a letter and ends in `bot` in any case.
"""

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


_SHAPES = (DIGEST, UUID, PACKAGE_FILE, STACK_FRAME)


def is_harmless(text: str, start: int, end: int) -> bool:
    """Tell whether a value is a digest, a uuid, a package file name, a test name with a short prefix, or a
    stack frame with a source line, alone or before a JSON-escaped line break, as a whole.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether one of the harmless shapes or the test name matches the whole value, or the stack frame
        matches it up to such a line break (`\\n` or `\\r\\n`, alone or followed by `\\tat`).
    """
    if any(shape.fullmatch(text, start, end) is not None for shape in _SHAPES):
        return True
    if _test_name(text, start, end):
        return True
    frame = STACK_FRAME.match(text, start, end)
    return frame is not None and text[frame.end() : end] in _ESCAPED_LINE_ENDINGS

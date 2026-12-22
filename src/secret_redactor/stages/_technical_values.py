"""Shape tests for technical values written with a blank: an HTTP status line and an SQL column definition.

The shared value-shape test (`TextView.has_value_shape`) rejects a value one of these accepts.
"""

import re

__all__ = ['is_column_definition', 'is_http_status']

_HTTP_STATUS = re.compile(r'([1-5][0-9][0-9]) ([A-Za-z](?:[A-Za-z]|[-_ ](?=[A-Za-z]))*)', re.ASCII)
"""A three-digit HTTP status code, one space and letters joined by single `-`, `_` or spaces."""
_HTTP_STATUS_LINES = frozenset(
    {
        '100 continue',
        '101 switching protocols',
        '102 processing',
        '103 early hints',
        '200 ok',
        '201 created',
        '202 accepted',
        '203 non authoritative information',
        '204 no content',
        '205 reset content',
        '206 partial content',
        '207 multi status',
        '208 already reported',
        '226 im used',
        '300 multiple choices',
        '301 moved permanently',
        '302 found',
        '303 see other',
        '304 not modified',
        '305 use proxy',
        '307 temporary redirect',
        '308 permanent redirect',
        '400 bad request',
        '401 unauthorized',
        '402 payment required',
        '403 forbidden',
        '404 not found',
        '405 method not allowed',
        '406 not acceptable',
        '407 proxy authentication required',
        '408 request timeout',
        '409 conflict',
        '410 gone',
        '411 length required',
        '412 precondition failed',
        '413 content too large',
        '413 payload too large',
        '413 request entity too large',
        '414 uri too long',
        '414 request uri too long',
        '415 unsupported media type',
        '416 range not satisfiable',
        '416 requested range not satisfiable',
        '417 expectation failed',
        '421 misdirected request',
        '422 unprocessable content',
        '422 unprocessable entity',
        '423 locked',
        '424 failed dependency',
        '425 too early',
        '426 upgrade required',
        '428 precondition required',
        '429 too many requests',
        '431 request header fields too large',
        '451 unavailable for legal reasons',
        '500 internal server error',
        '501 not implemented',
        '502 bad gateway',
        '503 service unavailable',
        '504 gateway timeout',
        '505 http version not supported',
        '506 variant also negotiates',
        '507 insufficient storage',
        '508 loop detected',
        '510 not extended',
        '511 network authentication required',
    }
)
"""The HTTP status codes with the reason phrases the IANA HTTP Status Code Registry gives them, without the
temporary registration of 104, and the five earlier phrases of RFC 7231, RFC 2616 and RFC 4918.

Each phrase is in lowercase with its `-` written as a space, as `is_http_status` compares it.
"""


def is_http_status(text: str, start: int, end: int) -> bool:
    """Tell whether a value is an HTTP status code, one space and the reason phrase of that code.

    The phrase is compared without regard to case, with `-`, `_` and a space between its words
    read alike, so `401 Unauthorized`, `401 UNAUTHORIZED` and `429 TOO_MANY_REQUESTS` are such
    values, while a phrase the code is not registered with, as in `401 Token Expired`, is none.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the whole value is a status code and its reason phrase.
    """
    status = _HTTP_STATUS.fullmatch(text, start, end)
    if status is None:
        return False
    phrase = status.group(2).replace('-', ' ').replace('_', ' ').casefold()
    return f'{status.group(1)} {phrase}' in _HTTP_STATUS_LINES


_SQL_COLUMN = re.compile(
    r'(?:[A-Za-z_][A-Za-z0-9_]* )?'
    r'(?:TEXT|CHAR|VARCHAR|NCHAR|NVARCHAR|CHARACTER VARYING|CLOB|BLOB|BYTEA|BINARY|VARBINARY|UUID|JSONB?'
    r'|(?:TINY|SMALL|MEDIUM|BIG)?INT(?:EGER)?|(?:SMALL|BIG)?SERIAL|BOOL(?:EAN)?|DATE|DATETIME|TIME(?:STAMP)?(?:TZ)?'
    r'|NUMERIC|DECIMAL|REAL|FLOAT|DOUBLE PRECISION|DOUBLE|INET|CITEXT|(?:TINY|MEDIUM|LONG)TEXT)'
    r'(?:\([0-9]+(?:, ?[0-9]+)?\))?(?:\[\])?'
    r'(?: NOT NULL| NULL| UNIQUE| PRIMARY KEY| AUTO_INCREMENT| AUTOINCREMENT){0,4},?',
    re.ASCII,
)
"""An SQL column definition: an optional column name and one space, a type in capitals and its size, then constraints."""


def is_column_definition(text: str, start: int, end: int) -> bool:
    """Tell whether a value is an SQL column definition, as a schema writes `api_key TEXT NOT NULL`.

    The value is an optional name of letters, digits and `_` with one space after it, an SQL
    type in capitals with an optional size such as `(64)` and an optional `[]`, then up to four of
    `NOT NULL`, `NULL`, `UNIQUE`, `PRIMARY KEY`, `AUTO_INCREMENT` and `AUTOINCREMENT`, each after
    one space, and an optional `,`. So the type alone, as `VARCHAR(64)` after the column name
    `api_key`, is one too.
    A default value or any other word makes no column definition.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the whole value is a column definition.
    """
    return _SQL_COLUMN.fullmatch(text, start, end) is not None

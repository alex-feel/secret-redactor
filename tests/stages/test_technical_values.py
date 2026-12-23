"""Tests of the two technical shapes the shared value-shape test rejects: an HTTP status line and an SQL column definition."""

from collections.abc import Callable

import pytest

from secret_redactor.stages._technical_values import is_column_definition
from secret_redactor.stages._technical_values import is_http_status
from secret_redactor.stages._text import TextView
from secret_redactor.stages._written_forms import builtin_written_forms

STATUS_LINES = (
    '100 Continue',
    '101 Switching Protocols',
    '102 Processing',
    '103 Early Hints',
    '200 OK',
    '201 Created',
    '202 Accepted',
    '203 Non-Authoritative Information',
    '204 No Content',
    '205 Reset Content',
    '206 Partial Content',
    '207 Multi-Status',
    '208 Already Reported',
    '226 IM Used',
    '300 Multiple Choices',
    '301 Moved Permanently',
    '302 Found',
    '303 See Other',
    '304 Not Modified',
    '305 Use Proxy',
    '307 Temporary Redirect',
    '308 Permanent Redirect',
    '400 Bad Request',
    '401 Unauthorized',
    '402 Payment Required',
    '403 Forbidden',
    '404 Not Found',
    '405 Method Not Allowed',
    '406 Not Acceptable',
    '407 Proxy Authentication Required',
    '408 Request Timeout',
    '409 Conflict',
    '410 Gone',
    '411 Length Required',
    '412 Precondition Failed',
    '413 Content Too Large',
    '414 URI Too Long',
    '415 Unsupported Media Type',
    '416 Range Not Satisfiable',
    '417 Expectation Failed',
    '421 Misdirected Request',
    '422 Unprocessable Content',
    '423 Locked',
    '424 Failed Dependency',
    '425 Too Early',
    '426 Upgrade Required',
    '428 Precondition Required',
    '429 Too Many Requests',
    '431 Request Header Fields Too Large',
    '451 Unavailable For Legal Reasons',
    '500 Internal Server Error',
    '501 Not Implemented',
    '502 Bad Gateway',
    '503 Service Unavailable',
    '504 Gateway Timeout',
    '505 HTTP Version Not Supported',
    '506 Variant Also Negotiates',
    '507 Insufficient Storage',
    '508 Loop Detected',
    '510 Not Extended',
    '511 Network Authentication Required',
    '413 Payload Too Large',
    '413 Request Entity Too Large',
    '414 Request-URI Too Long',
    '416 Requested Range Not Satisfiable',
    '422 Unprocessable Entity',
)
"""Every code of the HTTP status code registry with its reason phrase, but a temporary one, and five earlier phrases."""

STATUS_VALUES = (
    '401 Unauthorized',
    '401 unauthorized',
    '429 TOO_MANY_REQUESTS',
    '429 Too-Many-Requests',
    '226 IM Used',
    '200 OK',
    '200 ok',
    '510 Not Extended',
)
"""Status lines the rule rejects and the shared value-shape test passes without it."""

NO_STATUS_VALUES = (
    '401 Token Expired',
    '401  Unauthorized',
    '401 Unauthorized.',
    "418 I'm a teapot",
    '418 im a teapot',
    '104 Upload Resumption Supported',
    '599 Network Timeout',
    ' 401 Unauthorized',
    '401 Unauthorized ',
)
"""Values that are no status line and that the shared value-shape test passes with the rule and without it."""

TYPES = (
    'TEXT',
    'CHAR',
    'VARCHAR',
    'NCHAR',
    'NVARCHAR',
    'CHARACTER VARYING',
    'CLOB',
    'BLOB',
    'BYTEA',
    'BINARY',
    'VARBINARY',
    'UUID',
    'JSON',
    'JSONB',
    'INT',
    'TINYINT',
    'SMALLINT',
    'MEDIUMINT',
    'BIGINT',
    'INTEGER',
    'TINYINTEGER',
    'SMALLINTEGER',
    'MEDIUMINTEGER',
    'BIGINTEGER',
    'SERIAL',
    'SMALLSERIAL',
    'BIGSERIAL',
    'BOOL',
    'BOOLEAN',
    'DATE',
    'DATETIME',
    'TIME',
    'TIMESTAMP',
    'TIMETZ',
    'TIMESTAMPTZ',
    'NUMERIC',
    'DECIMAL',
    'REAL',
    'FLOAT',
    'DOUBLE PRECISION',
    'DOUBLE',
    'INET',
    'CITEXT',
    'TINYTEXT',
    'MEDIUMTEXT',
    'LONGTEXT',
)
"""The spellings of the SQL types a column definition holds."""

COLUMN_VALUES = (
    'VARCHAR(64)',
    'VARCHAR(255)[]',
    'NUMERIC(10,2)',
    'DOUBLE PRECISION',
    'name DOUBLE',
    'CHARACTER VARYING',
    'tiger UUID',
    'api_key TEXT,',
    'id INT PRIMARY KEY',
    'id INT UNIQUE UNIQUE UNIQUE UNIQUE',
)
"""Column definitions the rule rejects and the shared value-shape test passes without it."""

NO_COLUMN_VALUES = (
    'api_key TEXT ,',
    'api_key  TEXT',
    'api_key text',
    'api_key TEXT not null',
    'a.b TEXT',
    'api-key TEXT',
    'kéy TEXT',
    'id INT PRIMARY  KEY',
    'id INT UNIQUE UNIQUE UNIQUE UNIQUE UNIQUE',
)
"""Values that are no column definition and that the shared value-shape test passes with the rule and without it."""


def verdict(function: Callable[[str, int, int], bool], value: str) -> bool:
    """Return the verdict on the whole text, after asserting the same verdict on the value inside a longer text."""
    text = f'see `{value}` here'
    start = text.index(value)
    inside = function(text, start, start + len(value))
    assert function(value, 0, len(value)) is inside, value
    return inside


def shaped(value: str) -> bool:
    return TextView(value).is_value_shaped(0, len(value), min_length=1, forms=builtin_written_forms())


def test_the_status_lines_are_sixty_six_distinct_lines() -> None:
    assert len(STATUS_LINES) == 66
    assert len(set(STATUS_LINES)) == 66


@pytest.mark.parametrize('line', STATUS_LINES)
def test_each_registered_status_line_is_one_as_written_in_lowercase_and_in_capitals_with_underscores(line: str) -> None:
    code, phrase = line.split(' ', 1)
    shouted = f'{code} {phrase.upper().replace(" ", "_").replace("-", "_")}'

    assert verdict(is_http_status, line)
    assert verdict(is_http_status, line.lower())
    assert verdict(is_http_status, shouted)


def test_a_phrase_in_capitals_with_underscores_for_its_hyphen_is_one() -> None:
    assert verdict(is_http_status, '203 NON_AUTHORITATIVE_INFORMATION')


@pytest.mark.parametrize('value', STATUS_VALUES)
def test_a_status_line_is_one(value: str) -> None:
    assert verdict(is_http_status, value)


@pytest.mark.parametrize(
    'value',
    (*NO_STATUS_VALUES, '099 Continue', '600 Continue', '401 Unauthorized-', '401 -Unauthorized', '401 Un__authorized'),
)
def test_a_value_that_is_no_registered_status_line_is_none(value: str) -> None:
    assert not verdict(is_http_status, value)


@pytest.mark.parametrize('value', (*COLUMN_VALUES, 'FOR REAL', 'START DATE', 'NUMERIC(10, 2)'))
def test_a_column_definition_is_one(value: str) -> None:
    assert verdict(is_column_definition, value)


@pytest.mark.parametrize('name', TYPES)
def test_each_type_is_a_column_definition_with_a_size_and_after_a_name(name: str) -> None:
    assert len(TYPES) == 46
    assert verdict(is_column_definition, f'{name}(8)')
    assert verdict(is_column_definition, f'c {name}')


def test_up_to_four_constraints_make_a_column_definition() -> None:
    assert verdict(is_column_definition, 'id BIGINT NOT NULL UNIQUE PRIMARY KEY AUTO_INCREMENT')
    assert verdict(is_column_definition, 'id INT NULL AUTOINCREMENT')


@pytest.mark.parametrize(
    'value',
    (
        *NO_COLUMN_VALUES,
        'id INT NULL NULL NULL NULL NULL',
        'NUMERIC(10,  2)',
        'varchar(64)',
        'VARCHAR2(255)',
        'api_key TEXT DEFAULT NULL',
    ),
)
def test_a_value_that_is_no_column_definition_is_none(value: str) -> None:
    assert not verdict(is_column_definition, value)


@pytest.mark.parametrize('value', STATUS_VALUES + COLUMN_VALUES)
def test_the_shared_value_shape_test_rejects_a_status_line_and_a_column_definition(value: str) -> None:
    assert not shaped(value)


@pytest.mark.parametrize('value', NO_STATUS_VALUES + NO_COLUMN_VALUES)
def test_the_shared_value_shape_test_passes_a_value_that_is_neither(value: str) -> None:
    assert shaped(value)

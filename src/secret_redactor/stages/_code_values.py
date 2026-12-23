"""The two shapes of code that the shared value-shape test rejects: a query clause and a code call.

A query clause is a value with blanks made of capital SQL and boolean keywords, operators, calls,
names, numbers and single-quoted literals, and a code call is a value without blanks that opens
with a lowercase call or holds `()` or `::`. Settings, queries and code put both after secret names
and naming words, so `_value_shapes.has_value_shape` reads neither as a secret.
"""

import re

__all__ = ['is_code_call', 'is_query_clause']

_KEYWORDS = frozenset(
    (
        'AND',
        'OR',
        'NOT',
        'IS',
        'NULL',
        'IN',
        'LIKE',
        'BETWEEN',
        'WHERE',
        'SELECT',
        'FROM',
        'JOIN',
        'ON',
        'AS',
        'SET',
        'UPDATE',
        'INSERT',
        'INTO',
        'VALUES',
        'DELETE',
        'ORDER',
        'GROUP',
        'BY',
        'HAVING',
        'LIMIT',
        'CASE',
        'WHEN',
        'THEN',
        'ELSE',
        'END',
        'EXISTS',
        'DISTINCT',
        'TRUE',
        'FALSE',
    )
)
"""The SQL and boolean keywords in capitals that make a run of names and numbers a query clause."""
_OPERATORS = frozenset(('=', '==', '!=', '<>', '<', '>', '<=', '>=', '&&', '||'))
"""The comparison and boolean operators, written apart from their operands, that make such a run a query clause."""
_NAME = r'[A-Za-z_][A-Za-z0-9_.]*'
_CODE_OPERAND = re.compile(rf"{_NAME}|-?[0-9]+(?:\.[0-9]+)?|'[^'\s]*'", re.ASCII)
"""A name, possibly dotted, a number, or a single-quoted literal without blanks."""
_CODE_CALL = re.compile(rf'{_NAME}\(\S*', re.ASCII)
"""A call: a name, possibly dotted, and an opening parenthesis glued to it, with whatever follows up to the next blank."""
_CODE_CHARACTERS = re.compile(r"[A-Za-z0-9_.,:'\"()]+;?", re.ASCII)
"""The characters of a code call: letters, digits, `_ . , : ' "` and parentheses, and one `;` at the end."""
_CODE_CALL_START = re.compile(r'[a-z_][A-Za-z0-9_.]*\(', re.ASCII)
"""The start of a call by a name that opens with a lowercase letter or `_`, possibly dotted."""
_CODE_MARK = re.compile(r'\(\)|::')
"""Empty parentheses or a `::` cast."""


def is_query_clause(text: str, start: int, end: int) -> bool:
    """Tell whether a value with a blank in it is a query clause, as a condition or a query is written.

    Every blank-separated part, read without the `(` that open it and the `)`, `,` and `;` that
    close it, is an SQL or boolean keyword in capitals (`AND`, `NOT`, `WHERE`, `IS`, `NULL`, ...),
    a comparison or boolean operator written apart (`=`, `<>`, `>=`, `&&`, ...), a call (a name
    glued to `(`, with every character up to the next blank), a name of ASCII letters, digits, `_`
    and `.` that opens with a letter or `_`, a number such as `-1.5`, or a literal in single quotes
    without blanks; at least one part is a keyword, an operator or a call. So `partition = 3`,
    `AND NOT enabled`, `expires_at < now()` and `status = 'active'` are query clauses, while a
    passphrase of plain words and numbers, such as `Blue Moon 5255 Rising`, a value holding any
    other character, such as `P@ss w0rd!` or `used + spare`, and a clause with a literal in double
    quotes, such as `status = "active"`, are not.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the value holds a blank and is such a clause.
    """
    parts = text[start:end].split()
    if len(parts) < 2:
        return False
    signal = False
    for raw in parts:
        part = raw.lstrip('(').rstrip(');,')
        if part in _KEYWORDS or part in _OPERATORS or _CODE_CALL.fullmatch(part):
            signal = True
        elif part and _CODE_OPERAND.fullmatch(part) is None:
            return False
    return signal


def is_code_call(text: str, start: int, end: int) -> bool:
    """Tell whether a value is a code call: a call, or a value holding empty parentheses or a `::` cast.

    The value is made only of ASCII letters, digits, `_`, `.`, `,`, `:`, quotes and parentheses,
    with one `;` allowed at its end, and it opens with a name that starts with a lowercase letter
    or `_`, glued to `(`, or it holds `()` or `::` anywhere. So `gen_random_uuid()`,
    `secrets.token_hex(32)`, `os.environ.get(`, `x::int` and the piece `uuid_in(md5(random()::text`
    that the shared value end cuts at the first blank of a longer expression are code calls, while
    a generated password that holds `(` beside any other mark, as `aB(9x*Qz~7k`, one that opens
    with a capital and holds neither `()` nor `::`, as `Summer(2024)`, and a value with a blank are
    not.

    Args:
        text: The text holding the value.
        start: The offset of the value's first character.
        end: The offset just past the value.

    Returns:
        Whether the value is such a call.
    """
    return _CODE_CHARACTERS.fullmatch(text, start, end) is not None and (
        _CODE_CALL_START.match(text, start, end) is not None or _CODE_MARK.search(text, start, end) is not None
    )

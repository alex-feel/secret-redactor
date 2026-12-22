"""Made-up values that the tests of the query clause and the code call read, each list written once.

A value that looks like a secret is joined from parts at run time, so no file holds it whole.
"""

TOK = 'Ab3dE5' + 'gH7jK9m'
"""Thirteen letters and digits, as a short token is written."""
HIGH = 'a8F3kQ9zX2' + 'mV7pL4wR1t' + 'Y6nB0cH5jD'
"""Thirty random letters and digits, which the entropy stage finds standing alone."""
GEN = 'aB(9x' + '*Qz~7k'
"""A generated password with a parenthesis beside other marks."""
WORD = 'maple' + 'Harbor' + '27'
"""A password of words and digits."""
UUID = '3f2a8c1e-' + '9b4d-4e7a-' + 'a1c5-' + '7d9e2f4b6a80'
"""A uuid."""
HEX_40 = 'c' + '4e1f9a2b7d' + '3c8e5f0a6b' + '9d2e4f1a7c' + '3b8e5d0a2'
"""Forty hexadecimal digits that open with a letter, as a commit id is written."""

QUERY_CLAUSES = (
    'partition = 3',
    'AND NOT enabled',
    'expires_at < now()',
    'Rock AND ' + 'Roll 8470',
    'pin = ' + '763399',
    "status = 'active'",
    'a <> b',
    'a && b',
    'a || b',
    'x = -1.5',
    '(a = 1)',
    'a = 1,',
    'NULL NULL',
    'a = b;',
)
"""Values with blanks that the query clause rejects and the shared value-shape test passes without it."""

QUERY_READINGS = (
    'Rock = Roll',
    'A = B',
    'Moon <> Sun 7',
    'blue(moon) river 42',
    'ab(c!d ef',
    'ref = ' + TOK,
    "value = '" + TOK + "'",
)
"""Values the bounds of the query clause read as clauses.

Only a keyword needs capitals, one operator is enough, a call part takes every character up to the
next blank, and a name or a single-quoted literal takes a run of letters and digits.
"""

NO_QUERY_CLAUSES = (
    'Blue Moon ' + '5255 Rising',
    'P@ss ' + 'w0rd!',
    'status = "active"',
    'x === 5',
    'and or',
    'used + spare',
    'a - b',
    'a = 1.',
    'a = .5',
    'a = 1e5',
    'a = 0x1f',
    'цена = 3',
    'x = ٣',
)
"""Values with blanks that are no query clause.

Each is a run of names and numbers alone, or holds a part that is none of the allowed parts.
"""

CODE_CALLS = (
    'gen_random_uuid()',
    'secrets.token_hex(32)',
    'os.environ.get(',
    'uuid_in(md5(random()::text',
    'monkey' + '(123)abc',
    'hello()' + 'world7',
    'dragon::' + 'fire99',
    '_priv(x)',
    'a()',
    'f(x);',
    'x::int',
    'abc(',
    'a.b(c)',
    'f("x")',
    "f('x')",
    'v1.2(3)',
)
"""Values without a blank that the code call rejects and the shared value-shape test passes without it."""

CODE_READINGS = ('Summer()' + '2024', 'Dragon::' + 'Fire99')
"""Values that open with a capital and are code calls all the same, because they hold `()` or `::`."""

NO_CODE_CALLS = (
    GEN,
    'Summer' + '(2024)',
    'Get(x)',
    'f(x);;',
    'f(x);y',
    'a-b(c)',
    'f(a-b)',
    'get-token()',
    'f(x)!',
    'é(x)',
    'f(é)',
)
"""Values without a blank that are no code call.

Each holds another mark, opens with a capital without `()` or `::`, holds a `;` twice or before its
end, or holds a letter outside ASCII.
"""

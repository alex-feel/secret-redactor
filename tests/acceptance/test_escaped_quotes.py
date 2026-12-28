"""Acceptance tests of JSON escaped inside a string: paired escaped quotes read as quotes, and every escape kept.

A run of backslashes before `"` is read level by level, as nested JSON strings are unescaped; an escaped
quote paired with the next one of its level on its line is read by the built-in rules as a plain quote, and
a finding of any step that reaches into the escape of a quote ends before it. Every value is drawn at run
time; the lines are made up.
"""

import random

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

_DRAW = random.Random(20261227)
S = 'Q' + ''.join(_DRAW.choice('ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789') for _ in range(39))
"""A drawn random value of 40 characters, written `<S>` below."""
H = ''.join(_DRAW.choice('0123456789abcdef') for _ in range(64))
"""Drawn hex digits, 64 of them, written `<H>` below; `<H40>` is their first 40."""
U = '-'.join(''.join(_DRAW.choice('0123456789abcdef') for _ in range(n)) for n in (8, 4, 4, 4, 12))
"""A drawn uuid, written `<U>` below."""
_CLASSES = ('ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!#%*')
P = ''.join(_DRAW.choice(alphabet) for alphabet in _CLASSES) + ''.join(_DRAW.choice(''.join(_CLASSES)) for _ in range(9))
"""A drawn password of 13 characters, letters of both cases, digits and marks, written `<P>` below."""

B1, B3, B7 = '\\', '\\' * 3, '\\' * 7
"""The escapes of a quote of level 1, 2 and 3."""

RULES = Redactor(default_rules())


def fill(template: str) -> str:
    return template.replace('<H40>', H[:40]).replace('<S>', S).replace('<H>', H).replace('<U>', U).replace('<P>', P)


def document(run: str, name: str, value: str) -> str:
    quote = run + '"'
    return '{' + quote + name + quote + ':' + quote + value + quote + '}'


# Each line: (text, output of the default rules on the port), templates as `fill` reads them.
RULE_LINES = [
    pytest.param('{"token":"<S>"}', '{"token":"[redacted token 1]"}', id='plain twin'),
    pytest.param(document(B1, 'token', '<S>'), document(B1, 'token', '[redacted token 1]'), id='level 1 pair'),
    pytest.param(document(B1, 'api_key', '<H>'), document(B1, 'api_key', '[redacted api key 1]'), id='level 1 pair, hex'),
    pytest.param(document(B1, 'token', '<U>'), document(B1, 'token', '[redacted token 1]'), id='level 1 pair, uuid'),
    pytest.param(
        'INFO body={\\"password\\": \\"<S>\\"} sent',
        'INFO body={\\"password\\": \\"[redacted password 1]\\"} sent',
        id='level 1 in a log line',
    ),
    pytest.param(
        'curl -d "{\\"client_secret\\":\\"<S>\\"}" https://api.example.com',
        'curl -d "{\\"client_secret\\":\\"[redacted secret 1]\\"}" https://api.example.com',
        id='level 1 in a curl body',
    ),
    pytest.param('export DB_PASSWORD=\\"<S>\\"', 'export DB_PASSWORD=\\"[redacted password 1]\\"', id='level 1 export'),
    pytest.param(
        '"' + document(B3, 'token', '<S>') + '"', '"' + document(B3, 'token', '[redacted token 1]') + '"', id='level 2 pair'
    ),
    pytest.param(
        '"' + document(B3, 'password', '<H>') + '"',
        '"' + document(B3, 'password', '[redacted password 1]') + '"',
        id='level 2 pair, hex',
    ),
    pytest.param(
        '"' + document(B7, 'token', '<S>') + '"', '"' + document(B7, 'token', '[redacted token 1]') + '"', id='level 3 pair'
    ),
    pytest.param(
        '{\\"doc\\":\\"{\\\\\\"token\\\\\\":\\\\\\"<S>\\\\\\"}\\"}',
        '{\\"doc\\":\\"{\\\\\\"token\\\\\\":\\\\\\"[redacted token 1]\\\\\\"}\\"}',
        id='level 1 value holds a level 2 pair',
    ),
    pytest.param(document(B1, 'status', 'deployed'), document(B1, 'status', 'deployed'), id='harmless level 1 pair'),
    pytest.param(
        '"' + document(B3, 'request_id', '<U>') + '"',
        '"' + document(B3, 'request_id', '<U>') + '"',
        id='harmless level 2 pair, uuid',
    ),
    pytest.param(
        '{\\"path\\":\\"C:' + B1 * 4 + 'dir' + B1 * 5 + '"}',
        '{\\"path\\":\\"C:' + B1 * 4 + 'dir' + B1 * 5 + '"}',
        id='run of five, path ending in a backslash',
    ),
    pytest.param(
        '{\\"password\\":\\"<S>' + B1 * 5 + '"}',
        '{\\"password\\":\\"[redacted password 1]\\"}',
        id='password ending in a backslash, run of five',
    ),
    pytest.param(
        '{\\"password\\":\\"<S>' + B3 + '"}',
        '{\\"password\\":\\"[redacted password 1]' + B3 + '"}',
        id='level 2 quote after level 1 quotes',
    ),
    pytest.param('{"path":"C:\\\\dir\\\\"}', '{"path":"C:\\\\dir\\\\"}', id='even run before a plain quote'),
    pytest.param(
        '"cmd": "redis-cli -a \\"<S> ping"', '"cmd": "redis-cli -a \\"[redacted secret 1] ping"', id='unpaired after an option'
    ),
    pytest.param(
        '"cmd": "redis-cli -a \\"$REDIS_PASSWORD ping"',
        '"cmd": "redis-cli -a \\"$REDIS_PASSWORD ping"',
        id='unpaired stand-in after an option',
    ),
    pytest.param(
        '"cmd": "redis-cli -a \\"<S>\\" ping"',
        '"cmd": "redis-cli -a \\"[redacted password 1]\\" ping"',
        id='paired after a password option',
    ),
    pytest.param(
        'note \\"a\\" and \\"token\\":\\"<S>\\"',
        'note \\"a\\" and \\"token\\":\\"[redacted token 1]\\"',
        id='pairs in order on a line',
    ),
    pytest.param(
        '{\\"token\\":\\"<S>' + B3 + '"}', '{\\"token\\":\\"[redacted token 1]' + B3 + '"}', id='opens level 1, closes level 2'
    ),
    pytest.param(
        '{' + B3 + '"token' + B3 + '":' + B3 + '"<S>\\"}',
        '{' + B3 + '"token' + B3 + '":' + B3 + '"[redacted token 1]\\"}',
        id='opens level 2, closes level 1',
    ),
    pytest.param('{\\"token\\":\\"<S>\n\\"}', '{\\"token\\":\\"[redacted secret 1]\n\\"}', id='no partner on the line'),
    pytest.param(
        '{\\"password\\":\\"Xy7pw' + B3 + '"rd9Kq2\\"}',
        '{\\"password\\":\\"[redacted password 1]' + B3 + '"rd9Kq2\\"}',
        id='deeper quote inside a value',
    ),
    pytest.param("{\\'token\\':\\'<S>\\'}", "{\\'token\\':\\'[redacted secret 1]\\'}", id='escaped single quotes'),
    pytest.param(
        "echo 'export TOKEN=<S>\\' >> ~/.bashrc",
        "echo 'export TOKEN=[redacted token 1]\\' >> ~/.bashrc",
        id='single-quoted value ending in a backslash',
    ),
    pytest.param('token: <S>', 'token: [redacted token 1]', id='no escaped quote'),
    pytest.param('token=<S>\\" rest', 'token=[redacted token 1]\\" rest', id='unpaired after a value'),
    pytest.param(
        '{"password":"Xy7pw\\"rd9Kq2"}',
        '{"password":"[redacted password 1]\\"rd9Kq2"}',
        id='plain document, quote escaped inside the value',
    ),
    pytest.param(
        '<add key="Password" value="<P>\\" />',
        '<add key="Password" value="[redacted password 1]\\" />',
        id='attribute value ending in a backslash',
    ),
    pytest.param(
        "mysql --password='<S>\\' -h db.example.com",
        "mysql --password='[redacted password 1]\\' -h db.example.com",
        id='single-quoted option value ending in a backslash',
    ),
]


@pytest.mark.parametrize(('template', 'expected'), RULE_LINES)
def test_the_default_rules_read_a_paired_escaped_quote_as_a_quote_and_keep_its_escape(template: str, expected: str) -> None:
    text = fill(template)

    first = RULES.redact(text)

    assert first == fill(expected)
    assert RULES.redact(first) == first


MARK_LINES = [
    pytest.param('items: [\\"<U>\\", \\"<U>\\"]', [('uuid', '<U>'), ('uuid', '<U>')], id='uuids'),
    pytest.param('shas: [\\"<H40>\\", \\"<H40>\\"]', [('hex id', '<H40>'), ('hex id', '<H40>')], id='hex ids'),
    pytest.param('{\\"path\\":\\"uploads/<U>.png\\"}', [('joined uuid', 'uploads/<U>.png')], id='joined uuid'),
    pytest.param(document(B1, 'token', '<U>'), [], id='uuid under a secret name'),
]


@pytest.mark.parametrize(('template', 'expected'), MARK_LINES)
def test_the_allowlist_marks_a_value_between_paired_escaped_quotes_as_between_plain_ones(
    template: str, expected: list[tuple[str, str]]
) -> None:
    text = fill(template)

    marks = sorted(Allowlist().detect(text), key=lambda span: span.start)

    assert [(str(span.kind), text[span.start : span.end]) for span in marks] == [(kind, fill(part)) for kind, part in expected]


# Each line: (text, the piece a stage reports wherever it occurs, output), templates as `fill` reads them.
STAGE_LINES = [
    pytest.param(document(B1, 'id', '<H>'), '<H>\\', document(B1, 'id', '[redacted token 1]'), id='ends on an escape'),
    pytest.param(
        '"' + document(B3, 'id', '<H>') + '"',
        '<H>\\\\',
        '"' + document(B3, 'id', '[redacted token 1]') + '"',
        id='ends inside a level 2 escape',
    ),
    pytest.param(
        '"' + document(B3, 'id', '<H>') + '"',
        '<H>' + B3,
        '"' + document(B3, 'id', '[redacted token 1]') + '"',
        id='ends at a level 2 escape end',
    ),
    pytest.param(
        '{\\"id\\":\\"<H>' + B1 * 5 + '"}',
        '<H>' + B1 * 5,
        '{\\"id\\":\\"[redacted token 1]\\"}',
        id='takes the value backslashes before the escape',
    ),
    pytest.param('{"id":"<H>\\\\"}', '<H>\\\\', '{"id":"[redacted token 1]"}', id='ends on an even run before a plain quote'),
    pytest.param("{\\'id\\':\\'<H>\\'}", '<H>\\', "{\\'id\\':\\'[redacted token 1]\\'}", id='ends before an apostrophe'),
    pytest.param(document(B1, 'x', 'ab'), 'ab\\', document(B1, 'x', '[redacted token 1]'), id='short value and the escape'),
    pytest.param(document(B1, 'id', '<H>'), '\\"<H>', '{\\"id\\":[redacted token 1]\\"}', id='starts inside an escape'),
    pytest.param(
        document(B1, 'id', '<H>'),
        '\\',
        document(B1, 'id', '<H>').replace('\\', '[redacted token 1]'),
        id='each piece is an escape alone',
    ),
    pytest.param("a\\' b", '\\', "a[redacted token 1]' b", id='a backslash alone before an apostrophe'),
    pytest.param(
        '{\\"id\\":\\"<H>' + B1 * 5 + '"}',
        '<H>\\\\',
        '{\\"id\\":\\"[redacted token 1]' + B3 + '"}',
        id='ends among the value backslashes',
    ),
    pytest.param('x <H>\\" y', '<H>\\', 'x [redacted token 1]\\" y', id='ends on an unpaired escape'),
]


@pytest.mark.parametrize(('template', 'piece', 'expected'), STAGE_LINES)
def test_a_finding_of_any_step_that_reaches_the_escape_of_a_quote_ends_before_it(
    template: str, piece: str, expected: str
) -> None:
    text = fill(template)
    redactor = Redactor([FakeStage('reports', values={fill(piece): Kind.TOKEN})])

    first = redactor.redact(text)

    assert first == fill(expected)

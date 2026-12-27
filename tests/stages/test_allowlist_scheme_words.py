"""Tests of the allowlist's `scheme word` marks: the word and its blanks before a value the header rule reports."""

from collections.abc import Callable

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import Allowlist
from secret_redactor.stages import AuthHeaders
from secret_redactor.stages import TokenShape
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import builtin_token_shapes
from secret_redactor.stages import default_rules
from secret_redactor.stages._closed_tokens import ClosedTokens
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView
from tests.stages.allowlist_marks import ALLOWLIST
from tests.stages.allowlist_marks import marked
from tests.stages.code_values import HEX_40
from tests.stages.code_values import UUID

V = 'q7' + 'Lm2xR9' + 'vT4kWp8'
"""A made-up credential of letters and digits."""
PAIR = 'YWxpY2U6' + 'czNjcjN0UGFzcw=='
"""A made-up user and password pair in base64."""
SHAPED = Allowlist(
    token_shapes=[
        *builtin_token_shapes(),
        TokenShape(id='scheme-test', pattern=r'Bearer [A-Za-z0-9]{15}', kind='token', prefixes=('Bearer',)),
    ]
)
"""An allowlist given a token shape whose match covers the scheme word."""
RULES = Redactor(default_rules())

UNCHANGED = None
"""The rule stages leave the line as written."""

CASES: list[tuple[str, list[str], str | None]] = [
    (f'Authorization: Bearer {V}', ['Bearer '], 'Authorization: Bearer [redacted token 1]'),
    (f'Authorization: Token {V}', ['Token '], 'Authorization: Token [redacted token 1]'),
    (f'Authorization: Basic {PAIR}', ['Basic '], 'Authorization: Basic [redacted password 1]'),
    (
        f'curl -H "Authorization: Bearer {V}" https://api.example.com/v1/items',
        ['Bearer '],
        'curl -H "Authorization: Bearer [redacted token 1]" https://api.example.com/v1/items',
    ),
    (f'{{"Authorization": "Bearer {V}"}}', ['Bearer '], '{"Authorization": "Bearer [redacted token 1]"}'),
    (f'"Authorization": "Bearer {V}",', ['Bearer '], '"Authorization": "Bearer [redacted token 1]",'),
    (f'Authorization: "Bearer {V}"', ['Bearer '], 'Authorization: "Bearer [redacted token 1]"'),
    (f'authorization:\tbearer\t{V}', ['bearer\t'], 'authorization:\tbearer\t[redacted token 1]'),
    (
        f'I sent Authorization: Bearer {V} and got 401.',
        ['Bearer '],
        'I sent Authorization: Bearer [redacted token 1] and got 401.',
    ),
    (f'Authorization: Bearer  {V}', ['Bearer  '], 'Authorization: Bearer  [redacted token 1]'),
    (f'Authorization: Bearer {V} {V[::-1]}', ['Bearer '], f'Authorization: Bearer [redacted token 1] {V[::-1]}'),
    (f'Authorization: Bearer Bearer{V}', ['Bearer '], 'Authorization: Bearer [redacted token 1]'),
    (f'Authorization: Splunk {UUID}', ['Splunk '], 'Authorization: Splunk [redacted token 1]'),
    (f'Authorization: GenieKey {HEX_40}', ['GenieKey '], 'Authorization: GenieKey [redacted api key 1]'),
    (f'Authorization: SSWS 00{V}', ['SSWS '], 'Authorization: SSWS [redacted token 1]'),
    ('Authorization: SSWS abcdefghijklmnop', [], UNCHANGED),
    ('Authorization: Splunk ab12', [], UNCHANGED),
    (f'Authorization: SplunkHEC {UUID}', [], UNCHANGED),
    ('Authorization: Splunk 00000000-0000-0000-0000-000000000000', [], UNCHANGED),
    ('Authorization: Bearer $TOKEN', [], UNCHANGED),
    ('Authorization: Bearer <your token>', [], UNCHANGED),
    ('Authorization: Bearer [REDACTED:token]', [], UNCHANGED),
    ('Authorization: Bearer ' + 'x' * 20, [], UNCHANGED),
    ('Authorization: Bearer [redacted token 1]', [], UNCHANGED),
    ('Authorization: Basic [redacted password 1]', [], UNCHANGED),
    (f'X-Api-Key: Bearer {V}', [], f'X-Api-Key: [redacted api key 1] {V}'),
    (f'token = "Bearer {V}"', [], 'token = "[redacted token 1]"'),
    (f'proxy_set_header Authorization "Bearer {V}";', [], UNCHANGED),
    (f'Authorization: Bearer{V}', [], UNCHANGED),
    ('Authorization: Bearer', [], UNCHANGED),
    (
        f'curl https://api.example.com/v1/token -H "Authorization: Bearer {V}"',
        ['Bearer '],
        'curl https://api.example.com/v1/token -H "[redacted token 1]"',
    ),
    (f'the token is `Authorization: Bearer {V}` here', ['Bearer '], 'the token is `[redacted token 1]` here'),
    (f'curl -u "admin:Authorization: Bearer {V}"', [], 'curl -u "admin:[redacted password 1]"'),
    (f'sqlcmd -P "Authorization: Bearer {V}"', [], 'sqlcmd -P "[redacted password 1]"'),
    (
        f'curl -u admin:Bearer -H "Authorization: Bearer {V}"',
        ['Bearer '],
        'curl -u admin:[redacted password 1] -H "Authorization: [redacted password 1] [redacted token 1]"',
    ),
    (f'Authorization: Bearer {V}$(cat suffix)', ['Bearer '], 'Authorization: Bearer [redacted token 1] suffix)'),
    (f'Authorization: Bearer {V}<token>', ['Bearer '], 'Authorization: Bearer [redacted token 1]'),
    (f'Authorization: Bearer {V}{{{{ x }}}}', ['Bearer '], 'Authorization: Bearer [redacted token 1] x }}'),
    ('Authorization: Bearer $(gcloud auth print-access-token)', [], UNCHANGED),
    (f'Authorization: Bearer {V}[redacted token 1]', [], UNCHANGED),
    (
        f'mysql -uroot -p{V[::-1]} -e "x" && curl -H "Authorization: Token {V}"',
        ['Token '],
        'mysql -uroot -p[redacted password 1] -e "x" && curl -H "Authorization: Token [redacted token 1]"',
    ),
    (
        'Authorization: Bearer $(gcloud auth print-access-token --account=<service account>)',
        [],
        'Authorization: Bearer [redacted token 1]<service account>)',
    ),
    (
        'Authorization: Bearer $(vault read {{ secret path }})',
        [],
        'Authorization: Bearer [redacted token 1]{{ secret path }})',
    ),
    (
        f'TOKEN=$(curl -s -H "Authorization: Bearer {V}" https://api.example.com/v1/items)',
        ['Bearer '],
        'TOKEN=$(curl -s -H "Authorization: Bearer [redacted token 1]" https://api.example.com/v1/items)',
    ),
    (f'Authorization: Bearer {V}=<your token>', ['Bearer '], 'Authorization: Bearer [redacted token 1]<your token>'),
    (
        f'Authorization: Bearer {V} logs/session-{UUID}.log',
        ['Bearer '],
        f'Authorization: Bearer [redacted token 1] logs/session-{UUID}.log',
    ),
    (f'Authorization: Splunk uploads/{UUID}.png', ['Splunk '], 'Authorization: Splunk [redacted token 1]'),
]
MARKED = [text for text, words, _ in CASES if words]


def scheme_words(text: str, stage: Allowlist = ALLOWLIST) -> list[str]:
    return [found for found, kind in marked(text, stage) if kind == 'scheme word']


@pytest.mark.parametrize(('text', 'words'), [(text, words) for text, words, _ in CASES])
def test_the_scheme_word_before_a_reported_value_is_marked(text: str, words: list[str]) -> None:
    assert scheme_words(text) == words


def test_a_token_shape_match_over_the_scheme_word_cuts_the_mark() -> None:
    text = f'Authorization: Bearer {V}'

    assert scheme_words(text, SHAPED) == []
    assert scheme_words(text) == ['Bearer ']


@pytest.mark.parametrize('text', MARKED)
def test_no_mark_touches_the_value_after_a_marked_scheme_word(text: str) -> None:
    values = [(span.start, span.end) for span in AuthHeaders().detect(text)]

    assert values
    assert not [span for span in ALLOWLIST.detect(text) for start, end in values if span.start < end and start < span.end]


@pytest.mark.parametrize(('text', 'expected'), [(text, expected) for text, _, expected in CASES])
def test_the_rule_stages_give_the_same_text_beside_the_mark(text: str, expected: str | None) -> None:
    assert RULES.redact(text) == (text if expected is None else expected)


def test_a_path_that_joins_a_uuid_keeps_its_mark_beside_a_scheme_word() -> None:
    text = f'Authorization: Bearer {V} logs/session-{UUID}.log'

    assert marked(text) == [('Bearer ', 'scheme word'), (f'logs/session-{UUID}.log', 'joined uuid')]


@pytest.mark.parametrize('text', MARKED)
def test_a_second_pass_marks_no_scheme_word(text: str) -> None:
    assert scheme_words(RULES.redact(text)) == []


class Calls:
    """Count the calls of a wrapped function."""

    def __init__(self, function: Callable[..., object]) -> None:
        self.function = function
        self.count = 0

    def __call__(self, *args: object) -> object:
        self.count += 1
        return self.function(*args)


@pytest.mark.parametrize(
    ('text', 'calls'),
    [
        (f'Authorization: Bearer {V}\nAuthorization: Token {V[::-1]}\nAuthorization: Splunk {UUID}', 1),
        ('No header in this line.', 0),
        ('Authorization: Bearer $TOKEN', 0),
        ('Authorization: Bearer [redacted token 1]', 0),
    ],
)
def test_the_mark_reads_the_credential_positions_once_per_text_and_only_beside_a_reported_value(
    monkeypatch: pytest.MonkeyPatch, text: str, calls: int
) -> None:
    counter = Calls(credential_positions)
    monkeypatch.setattr('secret_redactor.stages.allowlist.credential_positions', counter)

    Allowlist().detect(text)

    assert counter.count == calls


THREE_HEADERS = f'Authorization: Bearer {V}\nAuthorization: Token {V[::-1]}\nAuthorization: Splunk {UUID}'
"""A text of three headers whose values the header rule reports."""


@pytest.mark.parametrize(
    ('text', 'calls'),
    [
        (THREE_HEADERS, 1),
        ('Authorization: Bearer $TOKEN', 1),
        ('No header in this line.', 0),
        ('Authorization: Bearer [redacted token 1]', 0),
    ],
)
def test_the_mark_builds_the_closed_tokens_once_and_only_beside_a_header_pair(
    monkeypatch: pytest.MonkeyPatch, text: str, calls: int
) -> None:
    counter = Calls(ClosedTokens)
    monkeypatch.setattr('secret_redactor.stages.auth_headers.ClosedTokens', counter)

    Allowlist().detect(text)

    assert counter.count == calls


def test_the_mark_indexes_no_text_of_its_own(monkeypatch: pytest.MonkeyPatch) -> None:
    counter = Calls(TextView)
    monkeypatch.setattr('secret_redactor.stages.auth_headers.TextView', counter)

    assert ('Bearer ', 'scheme word') in marked(THREE_HEADERS)
    assert counter.count == 0


@pytest.mark.parametrize(('text', 'calls'), [(THREE_HEADERS, 2), ('No header in this line.', 1)])
def test_the_mark_reads_the_token_shape_matches_once_per_text(monkeypatch: pytest.MonkeyPatch, text: str, calls: int) -> None:
    original = TokenShapes.matches
    count = 0

    def counted(stage: TokenShapes, value: str) -> object:
        nonlocal count
        count += 1
        return original(stage, value)

    monkeypatch.setattr(TokenShapes, 'matches', counted)

    Allowlist().detect(text)

    assert count == calls

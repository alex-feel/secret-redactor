"""Tests of a stand-in that spans tokens, read whole wherever a value starts with one.

The inert data marks four of its forms as forms that may span tokens: a name in angle brackets, as
in `<your api key>`, a template reference in double braces, as in `{{ secrets.token }}` or, with
a `$` in front, the GitHub Actions expression `${{ secrets.token }}`, and a shell command
substitution, as in `$(gcloud auth print-access-token)`, which may hold spaces, and a Python
environment lookup, as in `os.environ['DB_PASSWORD']`, whose key may hold quotes. A value
that opens with such a stand-in which closes on the same line past the end of its token runs to
its closing bracket, in the shared value end, in every credential position and in the candidate
scan, so every rule tests the stand-in whole and finds it inert. Where a token ends, what `TextView.tokens` and `TextView.urls`
hold and the components a finding widens to stay as they are.
"""

import random
import re
import tomllib
from importlib.resources import files

import pytest
from hypothesis import given
from hypothesis import strategies as st

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import Allowlist
from secret_redactor.stages import AuthHeaders
from secret_redactor.stages import Entropy
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords
from secret_redactor.stages import PasswordShapes
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages import builtin_token_shapes
from secret_redactor.stages import default_rules
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._candidates import token_candidates
from secret_redactor.stages._components import token_components
from secret_redactor.stages._inert import DEFAULT_INERT_VALUES
from secret_redactor.stages._inert import find_stand_ins
from secret_redactor.stages._positions import credential_positions
from secret_redactor.stages._text import TextView
from tests.stages import russian

is_inert = DEFAULT_INERT_VALUES.is_inert

WORDS = (
    'your',
    'api',
    'key',
    'password',
    'token',
    'access',
    'secret',
    'database',
    'here',
    'insert',
    'new',
    'value',
    'db',
    'deploy',
    'the',
    'admin',
)
"""The words of a generated stand-in: the words people write in one, naming words included."""

POSITIONS = (
    'API_KEY={v}',
    'export DB_PASSWORD={v}',
    'api_token: {v}',
    '"api_key": {v}',
    'the password: {v}',
    'the password {v}',
    'the new password is {v}',
    russian.PASSWORD + ': {v}',
    'login: admin / {v}',
    'Authorization: Bearer {v}',
    'Authorization: Basic {v}',
    'curl -H "X-Api-Key: {v}" https://api.example.com/v1',
    'Server=db.example.com;Database=app;User Id=app;Password={v};',
    'Server=db.example.com;Password={v};Database=app',
    'host=db.example.com port=5432 dbname=app user=app password={v}',
    'redis.example.com:6380,password={v},ssl=True',
    'https://api.example.com/v1?token={v}&page=2',
    'https://app.example.com/callback#access_token={v}&state=xyz',
    'curl -u admin:{v} https://api.example.com/v1',
    'mysql --password={v} app',
    'tool --token={v} run',
)
"""Every position a rule reads a value from, with `{v}` where the value goes."""

USERINFO = 'https://admin:{v}@db.example.com/app'
"""A URL userinfo password: a stand-in that holds spaces ends the URL at its first space, so no rule
reads a value there, and the allowlist judges what is left of the URL, `https://admin:<your`, as it
judges any URL."""


def make_stand_in(rng: random.Random) -> str:
    """Make a stand-in of one to five words in one of the three forms that may hold spaces.

    The double-brace form opens with a `$` in some draws, as a GitHub Actions expression does.

    Returns:
        The stand-in.
    """
    words = ' '.join(rng.choice(WORDS) for _ in range(rng.randint(1, 5)))
    if rng.random() < 0.25:
        return f'$({words})'
    if rng.random() < 0.5:
        return f'<{words}>'
    dollar = '$' if rng.random() < 0.3 else ''
    return dollar + (f'{{{{ {words} }}}}' if rng.random() < 0.8 else f'{{{{{words}}}}}')


def make_secret(rng: random.Random) -> str:
    """Make a generated value that every position reads whole and reports.

    Returns:
        The value.
    """
    return synth.random_string(rng, synth.ALNUM, rng.randint(10, 30)) + rng.choice(synth.DIGITS) + rng.choice(synth.UPPER)


def placed(seed: int) -> tuple[str, tuple[int, int], tuple[int, int] | None]:
    """Build a text with a stand-in in one position and, in some draws, a generated secret elsewhere.

    Returns:
        The text, the stand-in's interval and the secret's interval, `None` when the text holds none.
    """
    rng = random.Random(seed)
    stand_in = make_stand_in(rng)
    head, tail = rng.choice((*POSITIONS, USERINFO)).split('{v}')
    line = head + stand_in + tail
    secret = make_secret(rng)
    where = rng.randrange(4)
    if where == 0:
        return line, (len(head), len(head) + len(stand_in)), None
    if where == 3:
        prefix = f'NEW_KEY={secret} '
        start = len(prefix) + len(head)
        return prefix + line, (start, start + len(stand_in)), (8, 8 + len(secret))
    joint = ' NEW_KEY=' if where == 1 else '\nNEW_KEY='
    text = line + joint + secret
    return text, (len(head), len(head) + len(stand_in)), (len(text) - len(secret), len(text))


def check_stand_in(seed: int) -> None:
    """Assert that no default rule reports a character of the stand-in and that the secret is reported whole.

    The allowlist marks no character of the secret, and none of a stand-in that a rule reads as a
    value: a bracket form is one value it never marks, and a command substitution, whose inside it
    judges part by part, holds only plain words here, which it marks nowhere; a stand-in in a URL
    userinfo is no such value (`USERINFO`).
    """
    text, stand_in, secret = placed(seed)
    findings = [(finding.start, finding.end) for finding in Redactor(default_rules()).find(text)]
    assert all(end <= stand_in[0] or start >= stand_in[1] for start, end in findings), (text, findings)
    marks = [(span.start, span.end) for span in Allowlist().detect(text)]
    if USERINFO.split('{v}')[0] not in text:
        assert all(end <= stand_in[0] or start >= stand_in[1] for start, end in marks), (text, marks)
    if secret is not None:
        assert secret in findings, (text, findings)
        assert all(end <= secret[0] or start >= secret[1] for start, end in marks), (text, marks)


@given(st.integers(min_value=0, max_value=2**32))
def test_no_default_rule_reports_a_stand_in_in_any_position(seed: int) -> None:
    check_stand_in(seed)


SHAPES = tuple(shape for shape in builtin_token_shapes() if shape.prefixes)
SECOND_PASS_PIPELINES = (default_rules, lambda: [AuthHeaders()], lambda: [UrlCredentials()])
"""The default rules, and the two rules that report a value of any length, which a cut stand-in would expose."""


def make_inner_secret(rng: random.Random) -> str:
    """Make what a rule reports inside a stand-in: a provider token, a named value or a password.

    Returns:
        The words to place among the stand-in's words.
    """
    secret = make_secret(rng)
    return rng.choice(
        (
            synth.make_token(rng.choice(SHAPES), rng),
            synth.make_password(rng, rng.randint(10, 24), alphabet=synth.ALNUM + '!#%*+^~'),
            'password ' + secret,
            'password=' + secret,
            'db password: ' + secret,
            'X-Api-Key: ' + secret,
            'Server=db.example.com;Password=' + secret,
            'curl -u admin:' + secret,
        )
    )


def stand_in_holding_a_secret(seed: int) -> str:
    """Build a text with a stand-in in one position whose words hold something a rule reports.

    The inner value may stand right before the closing bracket, and a value may stand glued before
    the opening bracket, so a finding may end or start right at a bracket.

    Returns:
        The text.
    """
    rng = random.Random(seed)
    words = [rng.choice(WORDS) for _ in range(rng.randint(1, 4))]
    words.insert(rng.randrange(len(words) + 1), make_inner_secret(rng))
    body = ' '.join(words)
    forms = ('<{}>', '<{}>', '<{}>', '$({})', '{{{{ {} }}}}', '{{{{ {}}}}}', '{{{{{}}}}}')
    stand_in = rng.choice(forms).format(body)
    glued = rng.choice(('', '', make_secret(rng) + rng.choice(':=')))
    return rng.choice((*POSITIONS, USERINFO)).replace('{v}', glued + stand_in)


def check_second_pass(seed: int) -> None:
    """Assert that a second pass changes nothing when a rule reports something inside a stand-in."""
    text = stand_in_holding_a_secret(seed)
    for pipeline in SECOND_PASS_PIPELINES:
        redactor = Redactor(pipeline())
        first = redactor.redact(text)
        assert redactor.redact(first) == first, (text, first)


@given(st.integers(min_value=0, max_value=2**32))
def test_a_second_pass_changes_nothing_when_a_rule_reports_inside_a_stand_in(seed: int) -> None:
    check_second_pass(seed)


# the data and the shared value end


def test_the_data_names_the_forms_that_may_span_tokens_by_whether_their_inside_is_read() -> None:
    data = tomllib.loads((files('secret_redactor') / 'data' / 'inert_values.toml').read_text(encoding='utf-8'))
    spaced = [*data['spaced_patterns'], *data['substitution_patterns']]

    assert set(data) == {'words', 'patterns', 'filler_patterns', 'spaced_patterns', 'substitution_patterns'}
    assert len(data['spaced_patterns']) == 4
    assert data['substitution_patterns'] == ['\\$\\$?\\(((?:[^()\\n]|\\$\\([A-Za-z_][A-Za-z0-9_]{0,63}\\))*)\\)']
    assert all(isinstance(pattern, str) for pattern in spaced)
    assert all(re.compile(pattern).groups == 1 for pattern in spaced)


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('<a b> {{ c }}', [(0, 5, 4, False), (6, 13, 11, False)]),
        ('{{a b}}x <your api key>', [(0, 7, 5, False), (9, 23, 22, False)]),
        ('<a\nb> {{}}', [(6, 10, 8, False)]),
        ('x ${{ a b }}', [(2, 12, 10, False)]),
        ('a${{ b c }}', [(1, 11, 9, False)]),
        ("os.environ['AB'] x", [(0, 16, 15, False)]),
        ("password: <%= ENV['DB_PASSWORD'] %> next", [(10, 35, 33, False)]),
        ('x $(cat a b) $(c', [(2, 12, 11, True)]),
        ('$(echo $(cat f))', [(7, 15, 14, True)]),
        ('$((1+2))', []),
        ('<a b> $(c d)', [(0, 5, 4, False), (6, 12, 11, True)]),
        ('$(echo <a b> {{ c }})', [(0, 21, 20, True), (7, 12, 11, False), (13, 20, 18, False)]),
        ("$(echo os.environ['K'] x)", [(0, 25, 24, True), (7, 22, 21, False)]),
        ('{{ $(a b) }}', [(0, 12, 10, False)]),
    ],
)
def test_each_stand_in_carries_where_its_closing_bracket_starts_and_whether_it_is_a_command_substitution(
    text: str, expected: list[tuple[int, int, int, bool]]
) -> None:
    assert list(find_stand_ins(text)) == expected


@pytest.mark.parametrize(
    ('text', 'offset', 'expected'),
    [
        ('API_KEY=<your api key>', 14, (8, 22)),
        ('API_KEY=<your api key>', 8, (8, 22)),
        ('see {{ a b }} c', 7, (4, 13)),
        ('see ${{ a b }} c', 4, (4, 14)),
        ("K = os.environ['AB'] c", 16, (4, 20)),
        ('API_KEY=<your api key>', 22, None),
        ('API_KEY=<your api key>', 3, None),
        ('X=$(echo a b)', 9, None),
        ('X=$(echo a b)', 2, None),
        ('X=$(echo a b)', 12, None),
        ('X=$(echo <a b>)', 11, (9, 14)),
        ('X=$(echo <a b>)', 6, None),
        ('X=$(echo <a b> c)', 15, None),
    ],
)
def test_the_view_tells_which_stand_in_hides_an_offset(text: str, offset: int, expected: tuple[int, int] | None) -> None:
    assert TextView(text).hiding_stand_in(offset) == expected


@pytest.mark.parametrize(
    ('text', 'offset', 'expected'),
    [
        ('X=$(echo a b)', 9, 12),
        ('X=$(echo a b)', 3, 12),
        ('X=$(echo a b)', 11, 12),
        ('X=$(echo a b)', 2, None),
        ('X=$(echo a b)', 12, None),
        ('X=$(echo a b) c', 14, None),
        ('X=(echo a b)', 8, None),
        ('API_KEY=<your api key>', 14, None),
        ('X={{ a b }}', 6, None),
        ('X=$(echo $(cat f))', 12, 16),
        ('X=$(echo $(cat f))', 6, None),
        ('X=$(echo a\nb)', 6, None),
        ('X=$(echo <a b> c)', 15, 16),
        ('X=$(echo <a b> c)', 11, 16),
    ],
)
def test_the_view_tells_where_the_command_substitution_that_holds_an_offset_closes(
    text: str, offset: int, expected: int | None
) -> None:
    assert TextView(text).substitution_closer(offset) == expected


@pytest.mark.parametrize(
    'value',
    ['<your api key>', '<db-pass.1 here>', '{{ secrets.token }}', '{{a b}}', '${{ secrets.token }}', '$(gcloud auth token)'],
)
def test_the_spaced_forms_are_inert(value: str) -> None:
    assert is_inert(value)


@pytest.mark.parametrize('value', ['$(cat a\nb)', '$(echo $(cat f))', '$((1+2))', '$(cat f', '`cat key.txt`'])
def test_a_command_substitution_that_holds_a_line_break_a_nested_command_or_another_parenthesis_is_no_inert_value(
    value: str,
) -> None:
    assert not is_inert(value)


@pytest.mark.parametrize(
    ('text', 'start', 'end'),
    [
        ('<your api key> more', 0, 14),
        ('{{ secrets.token }} more', 0, 19),
        ('{{a b}}', 0, 7),
        ('${{ secrets.token }} more', 0, 20),
        ('API_KEY=${{ a b }}', 8, 18),
        ('a${{ b c }}', 0, 4),
        ('<a b>xyz', 0, 5),
        ('API_KEY=<a b>', 8, 13),
        ('user:<a b>', 5, 10),
        ('"<a b>"', 1, 6),
        ('<a b;c>', 0, 2),
        ('<your api key', 0, 5),
        ('<your\napi key>', 0, 5),
        ('{{ a\nb }}', 0, 2),
        ('<your api! key>', 0, 5),
        ('{{ a } b }}', 0, 2),
        ('<key>abc', 0, 8),
        ('x<a b>', 1, 3),
        ('x#<a b>', 2, 4),
        ('[redacted token 1]<a b>', 18, 23),
        ('[redacted token 1] <a [redacted token 2] b>', 19, 43),
    ],
)
def test_a_value_runs_to_the_end_of_a_stand_in_that_opens_where_a_value_can_and_closes_on_its_line(
    text: str, start: int, end: int
) -> None:
    view = TextView(text)

    assert view.value_end(start) == end
    assert view.value_at(start) == (start, end)


def test_a_parameter_value_runs_to_the_end_of_a_stand_in_past_a_parameter_boundary() -> None:
    text = 'Server=h;Password={{ a;Database=b }};Database=app'
    start = text.index('{{')

    assert TextView(text).value_at(start, parameters=True) == (start, text.index('}};') + 2)


def test_a_value_that_starts_inside_a_token_reads_no_stand_in() -> None:
    text = 'x<your api key>'

    assert TextView(text).value_at(0) == (0, 6)


@pytest.mark.parametrize(
    ('text', 'value', 'expected'),
    [
        ('X-Api-Key: abc:{{ password x }}', 'abc', 'abc:'),
        ('API_KEY=abc={{ a b }}', 'abc', 'abc='),
        ('{{ a password=Xy7pQ2wR9zLm}}', 'Xy7', 'Xy7pQ2wR9zLm'),
        ('{{ a password=}}', '}}', ''),
    ],
)
def test_a_value_keeps_clear_of_the_brackets_of_a_stand_in(text: str, value: str, expected: str) -> None:
    start = text.index(value)

    assert text[slice(*TextView(text).value_at(start))] == expected


def test_a_stand_in_opens_right_after_a_placeholder() -> None:
    text = '[redacted token 1]{{ a b }}'

    assert TextView(text).stand_ins == ((18, len(text)),)


def test_a_value_inside_double_braces_is_read_up_to_the_closing_braces() -> None:
    text = 'Authorization: Bearer {{ a password=Xy7pQ2wR9zLm}}'
    values = [text[position.start : position.end] for position in credential_positions(TextView(text))]

    assert values == ['{{ a password=Xy7pQ2wR9zLm}}', 'Xy7pQ2wR9zLm']
    assert [text[finding.start : finding.end] for finding in Redactor(default_rules()).find(text)] == ['Xy7pQ2wR9zLm']


def test_a_url_query_value_inside_double_braces_is_read_up_to_the_closing_braces() -> None:
    text = 'API_URL={{ https://api.example.com/v1?token=Xy7pQ2wR9zLm}}'
    values = [text[position.start : position.end] for position in credential_positions(TextView(text))]

    assert values == ['Xy7pQ2wR9zLm']


def test_a_candidate_keeps_clear_of_the_opening_bracket_of_a_stand_in() -> None:
    assert detected(PasswordShapes(), 'see aB3$kL9xQ2:{{ a b }}') == ['aB3$kL9xQ2:']


def test_a_provider_token_inside_a_stand_in_is_still_found_by_its_shape() -> None:
    token = synth.make_token(next(shape for shape in SHAPES if shape.id == 'github-pat'), random.Random(7))
    text = f'API_TOKEN={{{{ {token} }}}} and Authorization: Bearer <paste {token} here>'
    redactor = Redactor(default_rules())

    assert [text[finding.start : finding.end] for finding in redactor.find(text)] == [token, token]
    first = redactor.redact(text)
    assert first == 'API_TOKEN={{ [redacted token 1] }} and Authorization: Bearer <paste [redacted token 1] here>'
    assert redactor.redact(first) == first


def test_tokens_urls_and_components_stay_as_they_are() -> None:
    text = 'API_KEY=<your api key> https://api.example.com/v1?token=<your token>&page=2'
    view = TextView(text)

    assert [text[start:end] for start, end in view.tokens] == [
        'API_KEY=<your',
        'api',
        'key>',
        'https://api.example.com/v1?token=<your',
        'token>&page=2',
    ]
    assert [text[url.start : url.end] for url in view.urls] == ['https://api.example.com/v1?token=<your']
    assert 'key>' in [text[start:end] for start, end in token_components(view)]


# every reader


def test_assignments_read_the_stand_in_whole() -> None:
    text = 'API_KEY=<insert your api key> NEW_KEY=Xy7pQ2wR9z'

    assert [text[slice(*item.value)] for item in assignments(TextView(text))] == ['<insert your api key>', 'Xy7pQ2wR9z']


def test_assignments_read_the_stand_in_of_an_option_whole() -> None:
    text = 'tool --token={{ secrets.deploy_token }} --key=Xy7pQ2wR9z run'

    assert [text[slice(*item.value)] for item in assignments(TextView(text))] == ['{{ secrets.deploy_token }}', 'Xy7pQ2wR9z']


@pytest.mark.parametrize(
    'text',
    [
        'Authorization: Bearer <your access token>',
        'Server=db.example.com;Password={{ db_password }};',
        'host=db.example.com password=<your password>',
        'redis.example.com:6380,password=<your password>,ssl=True',
        'https://api.example.com/v1?token=<your token>&page=2',
        'https://app.example.com/cb#token={{ secrets.token }}',
        'curl -u admin:<your password> https://api.example.com/v1',
        'mysql --password=<your password> app',
    ],
)
def test_credential_positions_read_the_stand_in_whole(text: str) -> None:
    values = [text[position.start : position.end] for position in credential_positions(TextView(text))]

    assert values
    assert all(value.startswith(('<', '{{')) and value.endswith(('>', '}}')) for value in values)


def test_the_candidate_scan_reads_the_stand_in_whole_and_the_text_after_it() -> None:
    text = 'see {{ aB3$kL9xQ2 }} and API_KEY=<your api key> then x9Kq#2LmZ7pR4!vT'
    pieces = [
        text[slice(*(candidate.piece if candidate.value is None else candidate.value))]
        for token in token_candidates(TextView(text), NamingWords.builtin())
        for candidate in token.pieces
    ]

    assert '{{ aB3$kL9xQ2 }}' in pieces
    assert '<your api key>' in pieces
    assert 'x9Kq#2LmZ7pR4!vT' in pieces
    assert 'aB3$kL9xQ2' not in pieces


def test_a_token_that_runs_on_past_a_stand_in_gives_the_rest_as_a_candidate() -> None:
    text = 'see <your key>x9Kq#2LmZ7pR4!vT'
    tokens = token_candidates(TextView(text), NamingWords.builtin())
    pieces = [text[slice(*candidate.piece)] for token in tokens for candidate in token.pieces]

    assert pieces == ['see', '<your key>', 'x9Kq#2LmZ7pR4!vT']


type ValueStage = KeyValues | Keywords | AuthHeaders | UrlCredentials | Entropy | PasswordShapes


def detected(stage: ValueStage, text: str) -> list[str]:
    return [text[span.start : span.end] for span in stage.detect(text)]


@pytest.mark.parametrize(
    ('stage', 'text'),
    [
        (KeyValues(), 'DB_PASSWORD=<database password here>'),
        (KeyValues(), 'API_TOKEN={{ secrets.deploy_token }}'),
        (Keywords(), 'password: <database password here>'),
        (Keywords(), 'the password {{ vault:secret/data/app }}'),
        (Keywords(), 'login: admin / <your password>'),
        (Keywords(), 'see <paste the token Xy7pQ2wR9zLm here>'),
        (Keywords(), 'see {{ password: Xy7pQ2wR9zLm }}'),
        (AuthHeaders(), 'Authorization: Bearer {{ secrets.deploy_token }}'),
        (AuthHeaders(), '-H "X-Api-Key: <your api key>"'),
        (UrlCredentials(), 'Server=db.example.com;User Id=app;Password=<your password>;'),
        (UrlCredentials(), 'curl -u admin:{{ db_password }} https://api.example.com/v1'),
        (UrlCredentials(), 'https://api.example.com/v1?token=<your token>&page=2'),
        (Entropy(), 'API_KEY={{ x9Kq2LmZ7pR4vTa8sDf3gHj6kLz1QwE5 }}'),
        (PasswordShapes(), 'API_KEY={{ aB3$kL9xQ2 }}'),
        (PasswordShapes(), 'see <aB3-kL9xQ2 here>'),
        (PasswordShapes(), 'see <Ab1 [redacted token 1] here>'),
        (Entropy(), 'see <Ab1 [redacted token 1] x9Kq2LmZ7pR4vTa8sDf3gHj6kLz1QwE5 here>'),
        (Entropy(), 'API_KEY=${{ x9Kq2LmZ7pR4vTa8sDf3gHj6kLz1QwE5 }}'),
        (PasswordShapes(), 'see ${{ aB3$kL9xQ2 here }}'),
        (Keywords(), 'X=$(echo the password <your password here>)'),
        (Keywords(), 'X=$(echo <the password Xy7pQ2wR9zLm here>)'),
        (Keywords(), 'X=$(echo the password is {{ vault: Xy7pQ2wR9zLm }})'),
        (Entropy(), 'X=$(x9Kq2LmZ7pR4vTa8sDf3gHj6kLz1QwE5 arg)'),
        (PasswordShapes(), 'X=$(aB3$kL9xQ2 arg)'),
        (Entropy(), 'echo $(cat f)x9Kq2LmZ7pR4vTa8sDf3gHj6kLz1QwE5'),
        (PasswordShapes(), 'see $(cat f)aB3$kL9xQ2'),
    ],
)
def test_no_rule_stage_reports_a_stand_in(stage: ValueStage, text: str) -> None:
    assert detected(stage, text) == []


@pytest.mark.parametrize(
    ('stage', 'text', 'expected'),
    [
        (Entropy(), 'X=$(echo x9Kq2LmZ7pR4vTa8sDf3gHj6kLz1QwE5)', ['x9Kq2LmZ7pR4vTa8sDf3gHj6kLz1QwE5']),
        (Entropy(), 'X=$(echo a x9Kq2LmZ7pR4vTa8sDf3gHj6kLz1QwE5 b)', ['x9Kq2LmZ7pR4vTa8sDf3gHj6kLz1QwE5']),
        (PasswordShapes(), 'see $(echo aB3$kL9xQ2 here)', ['aB3$kL9xQ2']),
        (PasswordShapes(), 'see $(echo aB3$kL9xQ2)', ['aB3$kL9xQ2']),
        (KeyValues(), 'X=$(echo the password: Xy7pQ2wR9zLm)', ['Xy7pQ2wR9zLm']),
    ],
)
def test_the_tokens_inside_a_command_substitution_after_its_first_are_still_scored(
    stage: ValueStage, text: str, expected: list[str]
) -> None:
    assert detected(stage, text) == expected


@pytest.mark.parametrize(
    'command',
    [
        'docker login -u ci --password Xy7pQ2wR9zLm registry.example.com',
        'echo the password Xy7pQ2wR9zLm',
        'echo the password is Xy7pQ2wR9zLm',
        'echo creds admin:Xy7pQ2wR9zLm',
        'echo login: admin / Xy7pQ2wR9zLm',
    ],
)
def test_keywords_reads_a_naming_word_or_a_pair_word_inside_a_command_substitution_as_in_the_command_alone(
    command: str,
) -> None:
    assert detected(Keywords(), command) == ['Xy7pQ2wR9zLm']
    assert detected(Keywords(), f'X=$({command})') == ['Xy7pQ2wR9zLm']


def test_a_quote_inside_a_later_command_substitution_counts_for_nothing_after_a_naming_word_inside_one() -> None:
    assert detected(Keywords(), 'X=$(echo the password) $(cat "Xy7pQ2wR9zLm")') == []
    assert detected(Keywords(), 'X=$(echo the password x) $(cat "Xy7pQ2wR9zLm")') == []
    assert detected(Keywords(), 'X=$(echo the password "Xy7pQ2wR9zLm")') == ['Xy7pQ2wR9zLm']


# the allowlist


def test_the_allowlist_marks_no_character_of_a_stand_in_and_keeps_its_other_marks() -> None:
    commit = synth.make_hex(random.Random(5), 40)
    text = f'API_KEY=<your api key> commit {commit}'
    marks = [(text[span.start : span.end], span.kind) for span in Allowlist().detect(text)]

    assert marks == [(commit, 'hex id')]


@pytest.mark.parametrize('name', ['TOKEN', 'RESULT', 'export DB_PASSWORD'])
@pytest.mark.parametrize(
    'command',
    [
        'curl -s -u admin:Xy7pQ2wR9zLm https://auth.example.com/token',
        'curl -s https://api.example.com/v1/items?page=2',
        'echo postgres://app:Xy7pQ2wR9zLm@db.example.com/orders',
    ],
)
def test_the_allowlist_marks_a_url_inside_an_assigned_command_substitution_as_it_marks_the_command(
    name: str, command: str
) -> None:
    head = f'{name}=$('
    text = f'{head}{command})'
    inside = [
        (span.start - len(head), min(span.end - len(head), len(command)), span.kind)
        for span in Allowlist().detect(text)
        if span.kind == 'url part'
    ]
    alone = [(span.start, span.end, span.kind) for span in Allowlist().detect(command) if span.kind == 'url part']

    assert alone
    assert inside == alone


@pytest.mark.parametrize(
    'text',
    ['DB_PASSWORD={{ https://vault.example.com/v1/db }}', 'API_URL=${{ https://api.example.com/v1 }}'],
)
def test_the_allowlist_marks_nothing_inside_an_assigned_stand_in_that_hides_its_tokens(text: str) -> None:
    stand_in = (text.index('=') + 1, len(text))
    marked = {offset for span in Allowlist().detect(text) for offset in range(span.start, span.end)}

    assert TextView(text).hiding_stand_in(stand_in[0]) == stand_in
    assert not marked.intersection(range(*stand_in))


def test_the_allowlist_leaves_a_stand_in_after_a_naming_word_unmarked() -> None:
    text = 'the password: <database password here>'
    stand_in = (text.index('<'), len(text))
    marked = {offset for span in Allowlist().detect(text) for offset in range(span.start, span.end)}

    assert not marked.intersection(range(*stand_in))

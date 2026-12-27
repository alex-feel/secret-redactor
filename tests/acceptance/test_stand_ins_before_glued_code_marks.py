"""A stand-in value with a run of code marks glued after it stays as written.

A value that ends in a run of `,`, `;`, `)`, `]`, `}`, `.` and `:` is judged without that run, or
without a tail of it, in an assignment, after a naming word, in every credential place, in a header
and in the copies of a found value. A value that is no stand-in once the marks are set aside stays
replaced with its marks, and a stand-in followed by any other mark or by more text is judged as a
whole. All values are made up.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules

RULES = Redactor(default_rules())
PH = '[redacted password 1]'
BARE = ''.join(['Xy7', 'pQ2', 'wR9', 'zLm'])
"""A made-up random value written inside stand-in shapes below."""
HUNTER = ''.join(['hun', 'ter2', 'Secret'])
SECRET = ''.join(['s3c', 'r3t', 'Value'])
TROUBADOR = ''.join(['Tr0', 'ub4', 'dor'])
REDIS = ''.join(['Qz7', 'mwK', '2pLx'])
BEARER = ''.join(['abcDEF', '123456', '789xyz'])
VALUE = ''.join(['Vk4', 'tR8', 'mQ2', 'xL'])
"""A made-up value of letters and digits that only a naming word marks."""


def redact(text: str) -> tuple[str, list[tuple[str, tuple[str, ...]]]]:
    """Redact a text with the default rules and check that a second pass changes nothing.

    Returns:
        The redacted text and the text and stages of each finding.
    """
    redaction = RULES.redact_with_findings(text)
    assert RULES.redact(redaction.text) == redaction.text
    return redaction.text, [(text[finding.start : finding.end], finding.stages) for finding in redaction.findings]


@pytest.mark.parametrize(
    'text',
    [
        '  auth: false,',
        'allowCredentials = false;',
        'fetch(url, {credentials: true});',
        'const cfg = {token: null};',
        'password: xxxxx,',
        'token: $TOKEN,',
        'export DB_PASSWORD=changeme;',
        'secret: [REDACTED],',
        'password: ${DB_PASSWORD},',
        'token: ${TOKEN}};',
        'connect(host, password=null);',
        'session.login(user, password=None);',
        'mysql -u app --password=$PW;',
        'curl -u admin:$PW; echo ok',
        '(use --password=changeme)',
        'Authorization: Bearer xxxxx,',
        'Authorization: Bearer P2,',
        'password=P2,',
        'set password=P2, then retry',
        'mysql --password=P4; echo done',
        'password=PA.',
        'def connect(host, password=None):',
        'auth: false.',
        'Set auth: false. Then restart.',
        'auth: false:',
        'sets showpassword: false.',
        'token: ${NAME}.',
        'the password ${NAME}, is unset',
        'password=os.environ[NAME],',
        'password=os.environ[NAME])',
        'the password os.environ[NAME]).',
        'DB_PASSWORD=os.environ[NAME].',
        'pwd: abcd****wxyz,',
        'password: example2024,',
        'password: ' + '7' * 16 + ',',
        'password: changeme:',
        'password: ........',
        'password: changeme)',
        '--password=changeme.',
        'password: false-flag,',
        'password = None,',
        'auth: false"',
        'api_key: $API_KEY.',
        'password: Pw1.',
        'password: os.environ[NAME].',
        'Server=db;Pwd=${DB_PASSWORD};',
        'sqlcmd -S db -U sa -P $PASS;',
        'password: P123,',
    ],
)
def test_a_stand_in_before_a_run_of_code_marks_comes_back_as_written(text: str) -> None:
    assert redact(text) == (text, [])


@pytest.mark.parametrize(
    ('text', 'expected', 'found'),
    [
        (f'password: {HUNTER},', f'password: {PH}', f'{HUNTER},'),
        (f'password: {SECRET});', f'password: {PH}', f'{SECRET});'),
        ('password: changeme!', f'password: {PH}', 'changeme!'),
        ('password: Changeme?', f'password: {PH}', 'Changeme?'),
        ('password: undefined,', f'password: {PH}', 'undefined,'),
        ('auth: false,true', 'auth: [redacted secret 1]', 'false,true'),
        ('auth: false>', 'auth: [redacted secret 1]', 'false>'),
        (f'Authorization: Bearer {BEARER},', 'Authorization: Bearer [redacted token 1]', f'{BEARER},'),
        ('Server=db;Pwd={1};', f'Server=db;Pwd={PH};', '{1}'),
        (f'mysql -u app --password={TROUBADOR};', f'mysql -u app --password={PH}', f'{TROUBADOR};'),
        (f'curl -u admin:{TROUBADOR}; echo ok', f'curl -u admin:{PH} echo ok', f'{TROUBADOR};'),
        (f'redis-cli -a {REDIS};', f'redis-cli -a {PH};', REDIS),
    ],
)
def test_a_value_that_is_no_stand_in_without_its_marks_stays_replaced(text: str, expected: str, found: str) -> None:
    redacted, findings = redact(text)
    assert redacted == expected
    assert [value for value, _ in findings] == [found]


def test_a_stand_in_with_glued_marks_on_several_lines_gives_no_finding_and_no_copy() -> None:
    text = 'secret: false,\nenabled: false,\nverbose: false,'
    assert redact(text) == (text, [])


def test_a_positional_field_before_a_semicolon_and_a_value_before_another_mark_stay_replaced() -> None:
    assert redact('Server=db;Pwd={1};')[0] == f'Server=db;Pwd={PH};'
    assert redact('password={0};')[0] == f'password={PH};'
    assert redact('password: changeme!')[0] == f'password: {PH}'


@pytest.mark.parametrize(
    'text',
    [
        'password: "false,"',
        "password: 'changeme.'",
        'password: `${NAME},`',
        'password="None);"',
        'https://example.com/cb?token=$TOKEN,',
        'postgres://app:changeme.@db.example.com/x',
        'Authorization: Bearer $TOKEN.',
        'X-Api-Key: <key>;',
        'password={0}:',
        'password=null:',
        'password: [REDACTED:password],',
        'session.login(user, password=None);\nfoo(x=None);\nbar(None)\nbaz=None)',
    ],
)
def test_a_quoted_or_credential_place_stand_in_before_glued_marks_comes_back_as_written(text: str) -> None:
    assert redact(text) == (text, [])


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('password={0};', f'password={PH};'),
        ('password: ,,,,,,,,', f'password: {PH}'),
        ('password: changeme!,', f'password: {PH}'),
        ('password: changeme,!', f'password: {PH}'),
        ('password: null;x', f'password: {PH}'),
        ('auth: false|', 'auth: [redacted secret 1]'),
    ],
)
def test_a_value_beside_the_glued_marks_reading_stays_replaced(text: str, expected: str) -> None:
    assert redact(text)[0] == expected


@pytest.mark.parametrize('stand_in', ['$secret,', '$secret'])
def test_a_naming_word_after_a_stand_in_before_marks_reads_on_as_after_the_bare_stand_in(stand_in: str) -> None:
    text = f'X-Api-Key: {stand_in} x\nuse {stand_in} then `{VALUE}` ok'
    redacted, findings = redact(text)
    assert redacted == text.replace(VALUE, '[redacted secret 1]')
    assert findings == [(VALUE, ('keywords',))]


@pytest.mark.parametrize(
    'text',
    [
        'password: abcd****wxyz)',
        'password: abcd****wxyz,',
        'token: abcd****wxyz,',
        'password: example2024,',
        'password: your_api_key_123,',
        'TOKEN=Sample-123;',
        'DB_PASSWORD=[REDACTED].',
        'password=P2)',
        'password=P2,',
        'password=P2.',
        'password=PA)',
        'password=PA.',
        'password=Pw1,',
        'password=Pw1.',
        'set password=P2, then retry',
        'set password=PA, then retry',
        'mysql --password=P4; echo done',
        'Authorization: Bearer P2,',
        '(password=@db.password@)',
        'password = @db.password@;',
        'password=@db.password@.',
        'my $password = $ENV{DB_PASSWORD};',
        'password=$ENV{DB_PASSWORD}.',
        'password=#{password}.',
        'password={0})',
        'password={0},',
        'password={0}.',
        "    'PASSWORD': os.environ[DB_PASSWORD_VAR],",
        'connect(password=os.environ[name])',
        'the password os.environ[NAME]).',
        'X-Api-Key: os.environ[NAME]. next',
        'Server=db.example.com;Password=os.environ[NAME]. next',
        'password=os.environ[NAME],',
        'show_password: false,',
        '--password=P4, --region=eu',
        'sets showpassword: false.',
        'sets showpassword: false, then restarts',
        'sets showpassword: false; then restarts',
        '(sets showpassword: false)',
        'sets password: false.',
        'sets show_password: false.',
        'sets showPassword: false.',
        'API_KEY=' + '0' * 16 + '.',
        'password: ' + '7' * 16 + ',',
        'the password ${NAME}, is unset',
        'mysql -u app -p${DB_PASS}, shop',
        'mysql -u app --password=${DB_PASS}, shop',
        'password: false.',
        'sets showpassword: false. then restarts',
        'token: ${NAME}.',
        'DB_PASS: "changeme."',
        'password: `<password>.`',
        'пароль: `<пароль>.` next',
        'password: <password>.`,',
        '| password: <password>.`|',
        'X-Api-Key: <password>.`',
        f'DB_PASSWORD=<{BARE}>.',
        f'password = <{BARE}>.',
        f'DB_PASSWORD=${BARE}. next',
        f'db_password = ${BARE}. next',
        'DB_PASSWORD=os.environ[NAME]. next',
        'creds admin:<password>.`',
        'password = <password>.`',
        'password=<password>.`',
    ],
)
def test_a_stand_in_line_that_was_replaced_with_its_glued_mark_now_comes_back_as_written(text: str) -> None:
    assert redact(text) == (text, [])

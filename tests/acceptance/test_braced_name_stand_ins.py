"""A single-braced name written in place of a secret stays as written.

`str.format` and an f-string write a field as a name in single braces, as `{password}` or
`{api_key!r}`, and a template pasted with such a field holds no secret, so the default rules leave
it as written in every credential position outside a parameter of a `;`-separated connection
string. Inside such a parameter, where the drivers read braces as the quotes of a real value, the
field is left only when, letters and digits compared without case, it holds the parameter's own
name or sits inside it, as `Password={db_password};`, while `Pwd={Summer};` stays replaced. A run
of the code marks `,`, `;`, `)`, `]`, `}`, `.` and `:` glued after the name leaves it a stand-in,
as in `password={password},`. A braced value that is no single name, or a value glued to one,
stays replaced, and a token of a built-in shape in braces is still found. The cost: a secret of
letters, digits and `_` written in single braces outside a connection-string parameter, a word or
a generated value alike, is not reported, and neither is a braced password that holds the
parameter's name or sits inside it.
"""

import random

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import builtin_token_shapes
from secret_redactor.stages import default_rules

SEED = 20261228
"""The fixed seed of the generated values."""

PH = '[redacted ' + 'password 1]'
REPLACED = 'password=' + PH
LONG_NAME = 'x' * 240
WORD = 'Qx7' + 'r'
TAIL = 'x9Kq' + '2mZw'

_rng = random.Random(SEED)
GENERATED = [
    'Q' + synth.random_string(_rng, synth.ALNUM, 23),
    'Q' + synth.random_string(_rng, synth.ALNUM, 31),
    'a' + synth.random_string(_rng, synth.LOWER_HEX, 39),
]
"""Made-up generated values of 24 to 40 letters and digits, each opening with a letter."""

TOKEN = synth.make_token(next(shape for shape in builtin_token_shapes() if shape.id == 'github-pat'), _rng)
"""A made-up token of a built-in shape, made of letters, digits and `_`."""

AS_WRITTEN = [
    'password={password}',
    'DB_PASS={db_pass}',
    'api_key: {api_key}',
    'mysql --password={password} app',
    'Authorization: Bearer {token}',
    'https://admin:{password}@db.example.com/app',
    'password="{password}"',
    'password={api_key!r}',
    'Server=db,Password={db_password}',
    'password={dragon}',
    'password={Summer2024}',
    'Authorization: Bearer {football}',
    'password={p}',
    'Server=db;Password={db_password};',
    'Server=db;Uid=sa;Pwd={pwd};',
    'Server=db;Uid=sa;Password={password}',
    'Password={db_password};Server=db',
    'Server=db; Pwd={pwd}',
    'Server=db;Database=app;User Id=sa;Password={password};',
    'Server=db;Password={Password1};',
    'Server=db;Password={pass};',
    'Server=db;Pwd={p};',
    'Server=db;Database=app;User Id=sa;Password="{password}";',
    'Server=db;Port=3306;Database=app;Uid=sa;Pwd="{db_password}";',
    'Server=db;' + LONG_NAME + '_password={password}',
    'password={0}',
    'password=#{password}',
    'token={.data.token}',
    'secret = f"{secret}"',
    'The connection string:\nPassword={db_password};Server=db',
    'conn = "Password={db_password};Server=db"',
    'connect("Pwd={pwd};Server=db")',
    'Pwd = {pwd};Server=db',
    'a;b\nPwd={pwd};',
    'x: Pwd={pwd};',
    'user=bob&password={password};x=1',
    'My test setup: Pwd={test};Server=db',
    'Server=db;Uid=sa;Pwd="{Summer}";',
    "Server=db;Uid=sa;Pwd='{Summer}';",
    'Pwd="{Summer}";Server=db',
    'Server=db;\nPwd={Summer}',
    'password={' + WORD + '}&' + TAIL + '&mode=1',
    'password={password},',
    'token = {token}:',
    'secret={secret}),',
    'api_key={api_key!r}.',
    'DB_PASS: "{db_pass}."',
    'connect(user=name, password={password}),',
    'Server=db;Password={db_password},',
    *(
        template.format('{' + value + '}')
        for template in (
            'key={}',
            'secret: {}',
            'password={}',
            'api_key={}',
            'x-api-key: {}',
            'Authorization: Bearer {}',
            'https://admin:{}@db.example.com/app',
        )
        for value in GENERATED
    ),
]

KEPT_REPLACED = {
    'Server=db;Pwd={Summer};': 'Server=db;Pwd=' + PH + ';',
    'Pwd={letmein};': 'Pwd=' + PH + ';',
    'Server=db;Uid=sa;Pwd={db_password};': 'Server=db;Uid=sa;Pwd=' + PH + ';',
    'Server=db;Port=3306;Database=app;Uid=sa;Pwd={password};': 'Server=db;Port=3306;Database=app;Uid=sa;Pwd=' + PH + ';',
    'Driver={ODBC Driver 18 for SQL Server};Server=tcp:db,1433;Database=app;Uid=sa;Pwd={db_password};': (
        'Driver={ODBC Driver 18 for SQL Server};Server=tcp:db,1433;Database=app;Uid=sa;Pwd=' + PH + ';'
    ),
    'Server=db;Uid=sa;Password={Bluebird}': 'Server=db;Uid=sa;Password=' + PH,
    'Server=db; Pwd={Summer}': 'Server=db; Pwd=' + PH,
    'Data Source=db;User ID=sa;User Password={db_password};Pooling=true;': (
        'Data Source=db;User ID=sa;User Password=' + PH + ';Pooling=true;'
    ),
    'Server=db;' + LONG_NAME + '_pwd={Summer}': 'Server=db;' + LONG_NAME + '_pwd=' + PH,
    'password={1abc}': REPLACED,
    'password={cfg.password}': REPLACED,
    'password={password!x}': REPLACED,
    'password={password}x': REPLACED,
    'password=x{password}': REPLACED,
    'password={pass word}': REPLACED,
    'Server=db;Pwd={ab;cd};': 'Server=db;Pwd=' + PH + ';',
    'Server=db;Pwd={0};': 'Server=db;Pwd=' + PH + ';',
    'password=Summer2024x': REPLACED,
    'My test setup:\nPwd={test};Server=db': 'My test setup:\nPwd=' + PH + ';Server=db',
    'The summer release database\nPwd={Summer};Server=db': 'The summer release database\nPwd=' + PH + ';Server=db',
    'db_pass = "x"\nconn = f"Pwd={db_pass};Server=db"': 'db_pass = "x"\nconn = f"Pwd=' + PH + ';Server=db"',
    'Pwd={test};Server=db': 'Pwd=' + PH + ';Server=db',
    'conn = "Pwd={test};Server=db"': 'conn = "Pwd=' + PH + ';Server=db"',
    'conn = "Pwd={db_password};Server=db"': 'conn = "Pwd=' + PH + ';Server=db"',
    'connect("Pwd={test};Server=db")': 'connect("Pwd=' + PH + ';Server=db")',
    'connect("Password={db_password};Server=db")': 'connect("Password=' + PH + ';Server=db")',
    'Pwd = {Summer};Server=db': 'Pwd = ' + PH + ';Server=db',
    'a;b\nPwd={Summer};': 'a;b\nPwd=' + PH + ';',
    'Server=db;Uid=sa;\n  Pwd={Summer};': 'Server=db;Uid=sa;\n  Pwd=' + PH + ';',
    'password={' + WORD + '};' + TAIL: REPLACED + ';' + TAIL,
    'Pwd={password};Server=db.example.com': 'Pwd=' + PH + ';Server=db.example.com',
    'Server=db;Pwd={Summer},': 'Server=db;Pwd=' + PH,
    'password={password}!': REPLACED,
    **{
        template.format('{' + value + '}'): template.format(PH)
        for template in ('Server=db;Uid=sa;Pwd={};', 'Server=db;Uid=sa;Pwd={}', 'Pwd={};Server=db')
        for value in GENERATED
    },
    'api_key={' + TOKEN + '}': 'api_key={[redacted token 1]}',
    'token: {' + TOKEN + '}': 'token: {[redacted token 1]}',
    'Server=db;Uid=sa;Pwd={' + TOKEN + '};': 'Server=db;Uid=sa;Pwd=[redacted token 1];',
}


def redacted(text: str) -> str:
    redactor = Redactor(default_rules())
    first = redactor.redact(text)
    assert redactor.redact(first) == first
    return first


@pytest.mark.parametrize('text', AS_WRITTEN)
def test_a_braced_name_stays_as_written(text: str) -> None:
    assert redacted(text) == text


@pytest.mark.parametrize(('text', 'expected'), KEPT_REPLACED.items())
def test_a_braced_value_that_is_no_stand_in_where_it_stands_is_replaced(text: str, expected: str) -> None:
    assert redacted(text) == expected

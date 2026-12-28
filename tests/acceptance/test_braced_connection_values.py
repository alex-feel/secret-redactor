"""Acceptance: a value a connection string quotes in braces is read to its closing brace.

The JDBC and ODBC connection-string forms quote a value that holds a `;` in braces and write a `}`
inside it doubled. Such a value is one piece from its `{` to its closing brace, so no `;` or `&`
inside it starts a parameter. Every value is made up and built from parts at run time.
"""

from pathlib import Path

import pytest

from secret_redactor import Redactor
from secret_redactor import Step
from secret_redactor.stages import Entropy
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import PasswordShapes
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages import default_rules
from tests.helpers import check_redaction

PH = '[redacted ' + 'password 1]'
PART = 'Fy6' + 'q'
REST = 'Hk3' + 'w'
VALUE = '{' + PART + ';Gz=' + REST + '}'
BODY = 'Qx7r' + 'T2mVb9'
STORE = 'x9Kq' + '2mZw'
KQ = 'Kq7' + 'r'
ZW = 'zW9' + 'x'
DRIVER = 'Driver={ODBC Driver 18 for SQL Server};'


def redacts_to(text: str, expected: str) -> None:
    redactor = Redactor(default_rules())

    redaction = redactor.redact_with_findings(text)

    assert redaction.text == expected
    assert redactor.redact(redaction.text) == redaction.text
    check_redaction(text, redaction)


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        pytest.param(
            'Server=db.example.com;Database=app;Pwd=' + VALUE + ';',
            'Server=db.example.com;Database=app;Pwd=' + PH + ';',
            id='ado',
        ),
        pytest.param(
            DRIVER + 'Server=db.example.com;UID=app;PWD=' + VALUE + ';',
            DRIVER + 'Server=db.example.com;UID=app;PWD=' + PH + ';',
            id='odbc',
        ),
        pytest.param(
            'jdbc:sqlserver://db.example.com:1433;databaseName=app;password=' + VALUE + ';encrypt=true',
            'jdbc:sqlserver://db.example.com:1433;databaseName=app;password=' + PH + ';encrypt=true',
            id='jdbc parameter',
        ),
        pytest.param(
            'jdbc:sqlserver://db.example.com;encrypt=true;username=app;password={' + 'Kq7' + '";{}}' + ZW + '};',
            'jdbc:sqlserver://db.example.com;encrypt=true;username=app;password=' + PH + ';',
            id='jdbc doubled closer',
        ),
        pytest.param(
            'Server={tcp:db.example.com,1433};Initial Catalog={app};Password={' + PART + ' x;Gz=' + REST + '}',
            'Server={tcp:db.example.com,1433};Initial Catalog={app};Password=' + PH,
            id='blank inside',
        ),
        pytest.param(
            'Password={ ' + PART + ';Gz=' + REST + ' };Server=db.example.com',
            'Password=' + PH + ';Server=db.example.com',
            id='blank padded',
        ),
        pytest.param(
            'Pwd={' + PART + ';Initial Catalog=' + REST + '};Server=db.example.com',
            'Pwd=' + PH + ';Server=db.example.com',
            id='inner name of several words',
        ),
        pytest.param(
            'Server=db.example.com;Password={' + PART + '&Gz=' + REST + '};Database=app',
            'Server=db.example.com;Password=' + PH + ';Database=app',
            id='ampersand inside',
        ),
        pytest.param('"Pwd=' + VALUE + '"', '"Pwd=' + PH + '"', id='closing quote after'),
        pytest.param('Pwd=' + VALUE + '`', 'Pwd=' + PH + '`', id='closing backtick after'),
        pytest.param('Pwd=' + VALUE + '\nServer=db.example.com', 'Pwd=' + PH + '\nServer=db.example.com', id='newline after'),
        pytest.param(
            'Uid=app;Pwd=' + VALUE + ';Key={k7;Zp=' + 'Qr4' + 'w};',
            'Uid=app;Pwd=' + PH + ';Key=[redacted secret 1];',
            id='two values',
        ),
        pytest.param(
            'Server=db.example.com;ApiKey={' + PART + ' x;Gz=' + REST + '};Database=app',
            'Server=db.example.com;ApiKey=[redacted api key 1];Database=app',
            id='blank inside under another secret name',
        ),
        pytest.param('DB_PASSWORD=' + VALUE, 'DB_PASSWORD=' + PH, id='setting outside a connection string'),
        pytest.param('my-key=' + VALUE, 'my-key=[redacted secret 1]', id='hyphenated setting'),
        pytest.param(
            'export DB_PASSWORD={' + KQ + ';name=' + ZW + '}; echo done',
            'export DB_PASSWORD=' + PH + ' echo done',
            id='shell export',
        ),
        pytest.param(
            'DB_PASSWORD={' + PART + ';Initial Catalog=' + REST + '}',
            'DB_PASSWORD=' + PH + ' Catalog=' + REST + '}',
            id='setting with an inner name of several words',
        ),
    ],
)
def test_a_braced_value_holding_a_parameter_start_is_replaced_whole(text: str, expected: str) -> None:
    redacts_to(text, expected)


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        pytest.param('Pwd={password};...', 'Pwd=' + PH + ';...', id='template value'),
        pytest.param(
            'Server=db.example.com;Pwd={' + BODY + '};tail',
            'Server=db.example.com;Pwd=' + PH + ';tail',
            id='password parameter',
        ),
        pytest.param(
            'Server=db.example.com;Token={' + BODY + '};tail',
            'Server=db.example.com;Token=[redacted token 1];tail',
            id='token parameter',
        ),
        pytest.param(
            'password={' + 'Qx7' + 'r}&' + STORE + '&mode=1',
            'password={' + 'Qx7' + 'r}&' + STORE + '&mode=1',
            id='cost where no braces quote a value',
        ),
        pytest.param(
            'password={' + 'Qx7' + 'r};' + STORE,
            'password=' + PH + ';' + STORE,
            id='braced word that a semicolon closes',
        ),
    ],
)
def test_a_braced_parameter_value_ends_at_its_closing_brace(text: str, expected: str) -> None:
    """A braced connection-string parameter ends at its closing brace, and what follows the brace stays.

    The cost: a password that itself opens with `{` and holds `};` or `}&`, written where no braces
    quote a value, is found only up to that brace, and when the braces before `}&` hold a single
    name, which is an inert template field, it is not found at all.
    """
    redacts_to(text, expected)


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        pytest.param('Pwd={' + 'Qx7r;' + 'T2mVb9' + '}', 'Pwd=' + PH, id='no parameter inside'),
        pytest.param('Pwd=' + VALUE + '.', 'Pwd=' + PH + ';Gz=' + REST + '}.', id='full stop after the closer'),
        pytest.param('Pwd={' + PART + ';Gz=' + REST, 'Pwd=' + PH + ';Gz=' + REST, id='no closer'),
        pytest.param('Password={{' + PART + ';Gz=' + REST + '}', 'Password=' + PH + ';Gz=' + REST + '}', id='double brace'),
        pytest.param(
            'jdbc:mysql://db.example.com/app?password=' + VALUE + '&ssl=true',
            'jdbc:mysql://db.example.com/app?password=' + PH + ';Gz=' + REST + '}&ssl=true',
            id='url query',
        ),
        pytest.param('token={{ db_password }}', 'token={{ db_password }}', id='template stand-in'),
        pytest.param('opts={a;b=c} and more', 'opts={a;b=c} and more', id='harmless braced value'),
        pytest.param(
            'Server=db.example.com;Database={app;Server=db.example.org};Pwd=' + STORE,
            'Server=db.example.com;Database={app;Server=db.example.org};Pwd=' + PH,
            id='harmless braced database',
        ),
        pytest.param(
            'Password={password};Server=db.example.com', 'Password={password};Server=db.example.com', id='format field'
        ),
        pytest.param(
            'Pwd={password};Server=db.example.com',
            'Pwd=' + PH + ';Server=db.example.com',
            id='format field the parameter name does not hold',
        ),
        pytest.param('format: Password={0};Server={1}', 'format: Password=' + PH + ';Server={1}', id='numbered format fields'),
        pytest.param(
            'api_key={' + PART + 'T2 x;Gz=' + REST + '}',
            'api_key=[redacted api key 1] x;Gz=' + REST + '}',
            id='blank inside outside a connection string',
        ),
        pytest.param('DB_PASSWORD={' + BODY + '};tail', 'DB_PASSWORD=' + PH, id='tail under a setting'),
        pytest.param('mysql --password={' + BODY + '};x9 app', 'mysql --password=' + PH + ' app', id='tail under an option'),
    ],
)
def test_a_value_outside_the_braced_form_is_read_as_before(text: str, expected: str) -> None:
    redacts_to(text, expected)


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        pytest.param('Password={ password }', 'Password=' + PH, id='padded field under a password name'),
        pytest.param(
            'Password={ };Server=db.example.com', 'Password=' + PH + ';Server=db.example.com', id='blank padded empty'
        ),
        pytest.param(
            'Server=db.example.com;Token={ token }',
            'Server=db.example.com;Token=[redacted token 1]',
            id='padded field under a token name',
        ),
    ],
)
def test_a_template_field_with_blanks_inside_its_braces_is_replaced_whole(text: str, expected: str) -> None:
    """A template field with blanks inside the braces is a documented cost of reading a braced value whole."""
    redacts_to(text, expected)


@pytest.mark.model
@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        pytest.param(
            DRIVER + 'Server=db.example.com;Uid=app;Pwd={' + 'tr0ub' + '4dor;Database=x}',
            DRIVER + 'Server=db.example.com;Uid=app;Pwd=' + PH,
            id='odbc',
        ),
        pytest.param(
            'jdbc:sqlserver://sql01.example.com;user=app;password={' + 'Kq7' + ';Server=' + 'Wm2Px' + '}',
            'jdbc:sqlserver://sql01.example.com;user=app;password=' + PH,
            id='jdbc',
        ),
    ],
)
def test_the_default_pipeline_replaces_a_braced_password_whole(text: str, expected: str, model_dir: Path) -> None:
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)
        again = redactor.redact(redaction.text)

    assert redaction.text == expected
    assert again == expected


ADO = 'Data Source=db.example.com,1433;Initial Catalog=app;User ID=app;Password=' + BODY + ';TrustServerCertificate=True'


@pytest.mark.parametrize(
    'text',
    [
        pytest.param(
            'Driver={ODBC Driver 18 for SQL ' + 'Xq7$Lm2}' + 'pR9#vK4wZ8;Server}; then ' + ADO + ' and ' + DRIVER,
            id='closer replaced',
        ),
        pytest.param('Pwd={' + PH + ' Password=' + STORE + KQ + ' ' + ADO + '} done', id='arriving placeholder'),
        pytest.param(
            'Pwd={ab ' + PH + ' Authorization: Bearer ' + BODY + STORE + '} next',
            id='closer inside a later finding',
        ),
    ],
)
def test_a_second_pass_changes_nothing_where_a_placeholder_stands_between_a_brace_and_its_closer(text: str) -> None:
    redactor = Redactor([*default_rules(), PasswordShapes()])

    redaction = redactor.redact_with_findings(text)

    assert redactor.redact(redaction.text) == redaction.text
    check_redaction(text, redaction)


def test_a_new_password_behind_a_placeholder_inside_braces_is_replaced_alone() -> None:
    text = 'Pwd={' + PH + ';Data Source=db.example.com;User ID=app;Password=' + BODY + ';Encrypt=True} done'

    redacts_to(
        text, 'Pwd={' + PH + ';Data Source=db.example.com;User ID=app;Password=[redacted password 2];Encrypt=True} done'
    )


@pytest.mark.parametrize(
    ('text', 'stages'),
    [
        pytest.param(
            'Options={mode=r;secret=' + 'Zk4#wQ8' + 'vLm3' + ' ' + 'Xq7$Lm2}' + 'pR9#vK4wZ8' + ';Server=db} tail',
            [PasswordShapes()],
            id='assignment inside braces',
        ),
        pytest.param(
            'Description={a;Pwd=' + 'Gt5#nQ8' + 'wK2$vL' + ' ' + 'Rk7$Wm2}' + 'xP9#qL4vZ8' + '};Server=db;Driver={SQL Server}',
            [Entropy()],
            id='password inside braces',
        ),
    ],
)
def test_a_second_pass_changes_nothing_on_braces_that_held_no_placeholder_before_the_first(
    text: str, stages: list[Step]
) -> None:
    redactor = Redactor(stages)

    redaction = redactor.redact_with_findings(text)

    assert redactor.redact(redaction.text) == redaction.text
    check_redaction(text, redaction)


ADDED_PASSWORD = 'Vb6Nq2Wx8' + 'Kz4Lm7Rt3Hy9'
ADDED = (
    'Driver={ODBC Driver 18 for SQL '
    + PH
    + ';Data Source=db.example.com,1433;Initial Catalog=orders;User ID=app;Password='
    + ADDED_PASSWORD
    + ';Encrypt=True and Driver={SQL Server}'
)


@pytest.mark.parametrize(
    ('stages', 'kept'),
    [
        pytest.param([Entropy()], True, id='entropy'),
        pytest.param([PasswordShapes()], True, id='password-shapes'),
        pytest.param(default_rules(), False, id='default-rules'),
        pytest.param([UrlCredentials()], False, id='url-credentials'),
        pytest.param([KeyValues()], False, id='key-values'),
        pytest.param([Keywords()], False, id='keywords'),
    ],
)
def test_a_password_added_behind_a_placeholder_inside_braces_is_read_as_without_the_brace(
    stages: list[Step], kept: bool
) -> None:
    redactor = Redactor(stages)
    twin = ADDED.replace('={ODBC', '=(ODBC', 1)

    redacted = redactor.redact(ADDED)

    assert redacted == redactor.redact(twin).replace('=(ODBC', '={ODBC', 1)
    assert redactor.redact(redacted) == redacted
    assert (ADDED_PASSWORD in redacted) is kept


def test_the_characters_between_such_a_brace_and_the_placeholder_are_a_value_of_their_own() -> None:
    redacts_to('Pwd={ab ' + PH + ' cd}', 'Pwd=[redacted password 2] ' + PH + ' cd}')


def test_a_password_inside_braces_before_a_placeholder_is_replaced() -> None:
    redacts_to('Pwd={' + 'Lq2#vT8' + 'mK5$wZ' + ' ' + PH + '}', 'Pwd=[redacted password 2] ' + PH + '}')

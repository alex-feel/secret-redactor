"""Acceptance tests of values written in a list of assignments, as in `login=..., password=..., region=...`.

A value that ends in one `,` before blanks and the next `NAME=` or `NAME :=` ends before that comma: the
comma that separates two assignments stays outside the placeholder, and a word, a stand-in or a value
below a stage's `min_length` written before such a comma reads as it does before a blank. Outside a Redis
connection string, a comma glued to the next name, one before a line break or a dashed name, and a value
that is the comma alone stay in the value. Every secret-like value is made up and built from parts at run time.
"""

from pathlib import Path

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import default_steps
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.helpers import check_redaction
from tests.stages import russian

SECRET = 'Kq7r' + 'T2mVb9xW'
TOKEN = 'Zp4wQ9' + 'xLm2Rt8Vy6'
SHORT = 'Kq7' + 'rT2m'
"""Seven characters, one below the `min_length` of `Keywords`."""
FIVE = 'x7' + 'K9q'
"""Five characters, one below the `min_length` of `KeyValues`."""
PASSWORD = '[redacted ' + 'password 1]'
TOKEN_PH = '[redacted ' + 'token 1]'
API_KEY = '[redacted ' + 'api key 1]'

RULES = Redactor(default_rules())


def redact(text: str) -> str:
    """Redact with the default rules, check the invariants, and check that a second call changes nothing.

    Returns:
        The redacted text.
    """
    redaction = RULES.redact_with_findings(text)
    check_redaction(text, redaction)
    assert RULES.redact(redaction.text) == redaction.text
    return redaction.text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        pytest.param('login=L2, password=Pw7q, region=eu1', 'login=L2, password=' + PASSWORD + ', region=eu1', id='short'),
        pytest.param('login=L2, pwd=Pw7q, region=eu1', 'login=L2, pwd=' + PASSWORD + ', region=eu1', id='short-pwd'),
        pytest.param(
            'connect(host=db.example.com, password=' + SECRET + ', port=5432)',
            'connect(host=db.example.com, password=' + PASSWORD + ', port=5432)',
            id='call-arguments',
        ),
        pytest.param('api_key=' + TOKEN + ', region=eu0', 'api_key=' + API_KEY + ', region=eu0', id='setting-name'),
        pytest.param('token=' + TOKEN + ',\tretries=3', 'token=' + TOKEN_PH + ',\tretries=3', id='tab'),
        pytest.param('password=' + SECRET + ', region := eu1', 'password=' + PASSWORD + ', region := eu1', id='walrus-next'),
        pytest.param('--password=' + SECRET + ', region=eu1', '--password=' + PASSWORD + ', region=eu1', id='option'),
        pytest.param(
            'host=db.example.com password=' + SECRET + ', sslmode=require',
            'host=db.example.com password=' + PASSWORD + ', sslmode=require',
            id='space-separated-connection-string',
        ),
        pytest.param(
            'Server=db.example.com;Password=' + SECRET + ', Database=app',
            'Server=db.example.com;Password=' + PASSWORD + ', Database=app',
            id='connection-string-after-semicolon',
        ),
        pytest.param(
            'cache.example.net:6380,password=' + SECRET + ', ssl=True',
            'cache.example.net:6380,password=' + PASSWORD + ', ssl=True',
            id='redis-form-with-a-blank-after-the-comma',
        ),
        pytest.param(
            'password=' + SECRET + ', region=eu1, token=' + TOKEN + ', mode=1',
            'password=' + PASSWORD + ', region=eu1, token=' + TOKEN_PH + ', mode=1',
            id='two-secrets',
        ),
        pytest.param('api_key: ' + TOKEN + ', region=eu1', 'api_key: ' + API_KEY + ', region=eu1', id='colon-form'),
        pytest.param('"password": ' + SECRET + ', region=eu1', '"password": ' + PASSWORD + ', region=eu1', id='quoted-name'),
        pytest.param(
            'password = ' + SECRET + ', region=eu1',
            'password = ' + PASSWORD + ', region=eu1',
            id='blanks-around-equals',
        ),
        pytest.param('token := ' + TOKEN + ', retries=3', 'token := ' + TOKEN_PH + ', retries=3', id='walrus'),
        pytest.param(
            'export PASSWORD=' + SECRET + ', REGION=eu1',
            'export PASSWORD=' + PASSWORD + ', REGION=eu1',
            id='export',
        ),
        pytest.param(
            russian.PASSWORD + '=' + SECRET + ', region=eu1',
            russian.PASSWORD + '=' + PASSWORD + ', region=eu1',
            id='naming-word-outside-ascii',
        ),
        pytest.param('password=' + SECRET + ', region=', 'password=' + PASSWORD + ', region=', id='next-without-value'),
        pytest.param('password="' + SECRET + ', region=eu1', 'password="' + PASSWORD + ', region=eu1', id='unclosed-quote'),
    ],
)
def test_the_comma_that_separates_listed_assignments_stays_outside_the_placeholder(text: str, expected: str) -> None:
    assert redact(text) == expected


def test_a_closer_before_the_list_comma_leaves_the_comma_outside() -> None:
    output = redact('f(password=' + SECRET + '), region=eu1')
    assert output.startswith('f(password=' + PASSWORD)
    assert output.endswith(', region=eu1')
    assert SECRET not in output


@pytest.mark.parametrize(
    'text',
    [
        pytest.param('run(password=changeme, user=admin)', id='inert-word'),
        pytest.param('make(password=secret, user=x)', id='word'),
        pytest.param('run(secret=SECRET, mode=1)', id='capitals-word'),
        pytest.param('run(token=self.token, retries=3)', id='attribute'),
        pytest.param('run(password=$PASSWORD, user=x)', id='shell-reference'),
        pytest.param('run(password=<password>, user=x)', id='angle-stand-in'),
        pytest.param('run(user=x, password=***, port=1)', id='masked-credential-position'),
        pytest.param('login=admin, password=xxxx, region=eu1', id='dummy-credential-position'),
        pytest.param('user=app, password=$DB_PASSWORD, host=db', id='reference-credential-position'),
        pytest.param('Client(api_key=api_key, timeout=30)', id='own-name'),
        pytest.param('show_password: false, debug=1', id='five-characters-under-a-setting-name'),
        pytest.param('run(password=os.environ[NAME], user=x)', id='environment-lookup'),
        pytest.param('password=${NAME}, region=eu1', id='braced-reference'),
        pytest.param('db_password=password, user=user', id='word-under-a-secret-name'),
        pytest.param('token=aaaaaaaaaaaaaaaa, retries=3', id='one-repeated-character'),
    ],
)
def test_a_value_before_a_list_comma_reads_as_it_does_before_a_blank(text: str) -> None:
    """A word, a name, a stand-in or a value below the stage's `min_length` before a list comma reads as before a blank."""
    assert redact(text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        pytest.param('password=' + SECRET + ',region=eu1', 'password=' + PASSWORD, id='glued-to-next-name'),
        pytest.param(
            'password=' + SECRET + ' , region=eu1',
            'password=' + PASSWORD + ' , region=eu1',
            id='blank-before-comma',
        ),
        pytest.param(
            'password=' + SECRET + ', region: eu1',
            'password=' + PASSWORD + ' region: eu1',
            id='next-without-equals',
        ),
        pytest.param('password=' + SECRET + ',\nregion=eu1', 'password=' + PASSWORD + '\nregion=eu1', id='line-break'),
        pytest.param('password=' + SECRET + ', -Dregion=eu1', 'password=' + PASSWORD + ' -Dregion=eu1', id='dashed-name'),
        pytest.param('--password=P4, --region=eu', '--password=' + PASSWORD + ' --region=eu', id='option-then-option'),
        pytest.param('password=' + SECRET + ', region==eu1', 'password=' + PASSWORD + ' region==eu1', id='double-equals'),
        pytest.param(
            'password=' + SECRET + ', ' + russian.LOGIN + '=app',
            'password=' + PASSWORD + ' ' + russian.LOGIN + '=app',
            id='next-name-outside-ascii',
        ),
        pytest.param(
            'password=' + SECRET + ', user name=app', 'password=' + PASSWORD + ' user name=app', id='next-name-of-two-words'
        ),
        pytest.param('password=' + SECRET + ', x>=1', 'password=' + PASSWORD + ' x>=1', id='comparison'),
        pytest.param('api_key: ' + TOKEN + ', region: eu1', 'api_key: ' + API_KEY + ' region: eu1', id='colon-list'),
        pytest.param(
            'Server=db.example.com;Password=' + SECRET + ',;Database=app',
            'Server=db.example.com;Password=' + PASSWORD + ';Database=app',
            id='comma-before-semicolon',
        ),
        pytest.param(
            'https://example.com/?token=' + TOKEN + ', region=eu1',
            'https://example.com/?token=' + TOKEN_PH + ' region=eu1',
            id='url-query',
        ),
        pytest.param(
            'Authorization: Bearer ' + TOKEN + ', region=eu1', 'Authorization: Bearer ' + TOKEN_PH + ' region=eu1', id='header'
        ),
        pytest.param('password=, region=eu1', 'password=' + PASSWORD + ' region=eu1', id='comma-alone'),
        pytest.param('token="' + TOKEN + ',", region=eu1', 'token="' + TOKEN_PH + '", region=eu1', id='comma-inside-quote'),
        pytest.param(
            '`password=' + SECRET + ',` region=eu1', '`password=' + PASSWORD + '` region=eu1', id='comma-before-backtick'
        ),
        pytest.param('show_password: false,', 'show_password: ' + PASSWORD, id='false-at-the-end'),
        pytest.param('password=os.environ[NAME],', 'password=' + PASSWORD, id='lookup-at-the-end'),
    ],
)
def test_other_commas_go_into_the_placeholder(text: str, expected: str) -> None:
    """A comma no list rule ends the value before stays in the value and is replaced with it."""
    assert redact(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        pytest.param(
            'password=' + SECRET + ' , region=eu1',
            'password=' + PASSWORD + ' , region=eu1',
            id='blank-before-comma',
        ),
        pytest.param(
            'cache.example.net:6380,password=' + SECRET + ',ssl=True,abortConnect=False',
            'cache.example.net:6380,password=' + PASSWORD + ',ssl=True,abortConnect=False',
            id='redis-client-form',
        ),
        pytest.param('the password is ' + SECRET + ', region=eu1', 'the password is ' + PASSWORD + ', region=eu1', id='prose'),
        pytest.param('password="' + SECRET + '", region=eu1', 'password="' + PASSWORD + '", region=eu1', id='closed-quote'),
        pytest.param(PASSWORD + ', region=eu1', PASSWORD + ', region=eu1', id='placeholder'),
    ],
)
def test_a_comma_its_reading_already_ends_the_value_before_stays_as_written(text: str, expected: str) -> None:
    """A comma that a blank, a closing quote or the reading itself already leaves outside the value stays as written.

    So does a comma between the settings of a Redis connection string, after a prose value or after a placeholder.
    """
    assert redact(text) == expected


def test_a_model_finding_on_a_listed_value_grows_over_its_comma() -> None:
    """A model finding on the value grows to its token component, which holds the comma, so the placeholder takes it."""
    redactor = Redactor(default_steps(FakeStage('model', values={SECRET: Kind.PASSWORD})))
    text = 'login=admin, password=' + SECRET + ', region=eu1'
    output = redactor.redact(text)
    assert output == 'login=admin, password=' + PASSWORD + ' region=eu1'
    assert redactor.redact(output) == output


def test_every_copy_of_a_listed_secret_is_replaced() -> None:
    text = 'password=' + SECRET + ', region=eu1 and ' + SECRET + ', again and ' + SECRET
    assert redact(text) == 'password=' + PASSWORD + ', region=eu1 and ' + PASSWORD + ', again and ' + PASSWORD


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        pytest.param(
            'password=' + SECRET + ', region=eu1 # the password is ' + SECRET,
            'password=' + PASSWORD + ', region=eu1 # the password is ' + PASSWORD,
            id='one-value-one-number',
        ),
        pytest.param(
            'token=' + TOKEN + ', region=eu1 and password=' + SECRET + ', x=1',
            'token=' + TOKEN_PH + ', region=eu1 and password=' + PASSWORD + ', x=1',
            id='numbered-per-kind',
        ),
    ],
)
def test_placeholders_are_numbered_by_value(text: str, expected: str) -> None:
    assert redact(text) == expected


def test_a_password_that_ends_in_a_comma_shows_that_comma_in_a_list() -> None:
    """The final comma of a password that itself ends in a comma before blanks and the next assignment stays visible."""
    assert redact('password=' + SHORT + ',  region=eu0') == 'password=' + PASSWORD + ',  region=eu0'
    assert redact('password=' + SHORT + ',, region=eu0') == 'password=' + PASSWORD + ', region=eu0'


def test_a_word_under_a_secret_name_outside_a_credential_position_is_left() -> None:
    """A word under a secret name outside a credential position reads before a list comma as it does before a blank."""
    assert redact('make(password=secret, user=x)') == 'make(password=secret, user=x)'


def test_a_value_short_of_the_key_values_length_is_left_before_a_list_comma() -> None:
    """A value one character short of the `min_length` of `KeyValues` is left before a list comma, as before a blank."""
    assert redact('token=' + FIVE + ', retries=3') == 'token=' + FIVE + ', retries=3'
    assert redact('token=' + FIVE + ' retries=3') == 'token=' + FIVE + ' retries=3'


def test_a_value_short_of_the_keywords_length_is_left_before_a_list_comma() -> None:
    """The same holds for the `min_length` of `Keywords` under a naming word that is no assignment name."""
    listed = russian.PASSWORD + '=' + SHORT + ', region=eu1'
    blank = russian.PASSWORD + '=' + SHORT + ' region=eu1'
    assert redact(listed) == listed
    assert redact(blank) == blank


def test_a_listed_word_value_under_its_own_name_is_replaced_where_it_stands() -> None:
    """In a credential position the word value `password` is reported and stays replaced, and no copy of the word is taken.

    The value stands under its own name, so the name before the `=` and the word elsewhere stay as
    written. The same holds for `password=password` before a blank.
    """
    text = 'db = connect(host=host, user=user, password=password, port=port)\nIf the password is wrong, check it.'
    expected = 'db = connect(host=host, user=user, password=' + PASSWORD + ', port=port)\nIf the password is wrong, check it.'
    assert redact(text) == expected
    assert redact('password=password region=eu1') == 'password=' + PASSWORD + ' region=eu1'


@pytest.mark.model
def test_the_default_pipeline_replaces_a_listed_password(model_dir: Path) -> None:
    """The default pipeline replaces a password written in a list of assignments.

    Whether the comma goes into the placeholder depends on whether the model reports the value: a model
    finding grows to the value's token component, which holds the comma. A specific kind of the model's
    finding outranks the rules' `password`, and with a model stage a second call is not asserted here.
    """
    text = 'login=admin, password=' + SECRET + ', region=eu1'
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)
    assert SECRET not in redaction.text
    offset = text.index(SECRET)
    [finding] = [finding for finding in redaction.findings if finding.start <= offset < finding.end]
    assert {'url-credentials', 'key-values', 'keywords'} & set(finding.stages)
    check_redaction(text, redaction)

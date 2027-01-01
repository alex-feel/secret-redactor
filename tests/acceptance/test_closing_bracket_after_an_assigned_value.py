"""Acceptance tests of the closer and the comma of a bracket around an assignment, as in `get(url, auth=creds)`.

A `)`, `]` or `}` glued to a value assigned with `=` or `:=` whose bracket opened before the value on
its line, and one `,` glued to such a value while that bracket is open, are set aside before the value
is judged, so a variable or a word under a secret name in a call or a bracket reads as it does bare.
`password=` and `pwd=` right after `(`, `[` or `{`, or after a comma inside such a bracket, are a
credential position, replaced whatever the value that is not inert, with the bracket outside the
placeholder. Every secret-like value is made up and built from parts at run time.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules
from tests.helpers import check_redaction

TOKEN = 'Xk3vQ9' + 'pL2mZr7Tb'
MIXED = 'Pa55' + '(w0rd)'
PASSWORD = '[redacted ' + 'password 1]'
SECRET = '[redacted ' + 'secret 1]'
TOKEN_PH = '[redacted ' + 'token 1]'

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


AS_WRITTEN = (
    'r = requests.get(url, auth=creds)',
    'WARN [auth=service] failed',
    'session.mount(prefix, HTTPAdapter(auth=handler))',
    'requests.get(url, auth=sunshine)',
    'mysql.connect(passwd=dragon)',
    'env(DB_PASSWORD=sunshine)',
    'key=settings.SECRET_KEY)',
    'run(token := creds)',
    'get(url, auth=basic, timeout=10)',
    'call(token=user_token, verify=False)',
    'fetch(url, auth=basic, retries)',
    'f(g(auth=creds), 3)',
    'fetch(url, secret=sunshine, 3)',
    'login(password = sunshine)',
    'f(a),password=sunshine',
    'login(password=)',
    'pwd=/home/user/app',
    'run(pwd=/home/user/app)',
    'run (--from-literal=password=sunshine)',
    'run [--from-literal=password=sunshine]',
    '(--password=sunshine)',
    'run(--password=sunshine)',
    'run(--password=)',
    'run (--from-literal=username=admin)',
    'tool (--password=root) run',
    'run(--password=db_password)',
    'x (a=password=sunshine)',
    'client(\n  auth=creds)',
    'show_password=sunshine)',
    'login(auth=creds);',
    'call(auth: creds)',
    'f(auth=handler))',
    'auth=creds,',
)
"""Lines the default rules leave with no finding."""

REPLACED = (
    ('client(token=' + TOKEN + ')', 'client(token=' + TOKEN_PH + ')'),
    ('run(auth=' + MIXED + ')', 'run(auth=' + SECRET + ')'),
    ('token=' + MIXED, 'token=' + TOKEN_PH),
    ('client(\n  auth=creds42)', 'client(\n  auth=' + SECRET),
    ('show_password=sunsh1ne)', 'show_password=' + PASSWORD),
    ('login(auth=creds42);', 'login(auth=' + SECRET),
    ('call(auth: creds42)', 'call(auth: ' + SECRET),
    ('f(auth=handl3r))', 'f(auth=' + SECRET + ')'),
    ('run(auth=' + MIXED + ', x)', 'run(auth=' + SECRET + ', x)'),
    ('auth=creds42,', 'auth=' + SECRET),
    ('Note={x;pwd=Summer24}', 'Note={x;pwd=' + PASSWORD + '}'),
    ('login(password=sunshine)', 'login(password=' + PASSWORD + ')'),
    ('INFO login ok [password=monkey]', 'INFO login ok [password=' + PASSWORD + ']'),
    ('cfg = {password=princess}', 'cfg = {password=' + PASSWORD + '}'),
    ('open(pwd=football)', 'open(pwd=' + PASSWORD + ')'),
    ('connect(host=db,password=sunshine)', 'connect(host=db,password=' + PASSWORD + ')'),
    ('mount(Adapter(password=sunshine))', 'mount(Adapter(password=' + PASSWORD + '))'),
    ('set_password(password=iloveyou, force=True)', 'set_password(password=' + PASSWORD + ', force=True)'),
    ('db.open(pwd=football, timeout=10)', 'db.open(pwd=' + PASSWORD + ', timeout=10)'),
    ('make(password=secret, user=x)', 'make(password=' + PASSWORD + ', user=x)'),
    ('login(password=db_password)', 'login(password=' + PASSWORD + ')'),
    ('login(password=get_pw())', 'login(password=' + PASSWORD + ')'),
    ('login(password="sunshine")', 'login(password="' + PASSWORD + '")'),
    ('login(password=abc)', 'login(password=' + PASSWORD + ')'),
    ('login(password=password)', 'login(password=' + PASSWORD + ')'),
    ('login(pwd=sunshine', 'login(pwd=' + PASSWORD),
    ('password=sunshine', 'password=' + PASSWORD),
    ('login --password=sunshine)', 'login --password=' + PASSWORD),
    ('GET https://api.example.com/v1?password=sunshine)', 'GET https://api.example.com/v1?password=' + PASSWORD),
    ('connect(host=db, password=sunshine)', 'connect(host=db, password=' + PASSWORD + ')'),
    (
        'x_auth = OAuth1(client_key, resource_token=tok3n)',
        'x_auth = ' + SECRET + ', resource_token=' + TOKEN_PH,
    ),
    (
        'x_auth = OAuth1(client_key, resource_token=token)',
        'x_auth = ' + SECRET + ', resource_token=token)',
    ),
    ('kubectl create secret (--from-literal=password=sunshine)', 'kubectl create secret ' + SECRET),
    ('--password=sunshine', '--password=' + PASSWORD),
    ('run --from-literal=password=sunshine', 'run --from-literal=password=' + PASSWORD),
)
"""Lines the default rules replace, with their redacted text."""


@pytest.mark.parametrize('text', AS_WRITTEN)
def test_a_line_whose_bracket_or_comma_belongs_to_the_call_stays_as_written(text: str) -> None:
    assert redact(text) == text


@pytest.mark.parametrize(('text', 'expected'), REPLACED)
def test_a_replaced_line_keeps_the_closer_and_comma_of_its_bracket_outside_the_placeholder(text: str, expected: str) -> None:
    assert redact(text) == expected


WORD_PASSWORDS = (
    'sunshine',
    'dragon',
    'monkey12',
    '123456',
    'qwerty',
    'iloveyou',
    'p@ssw0rd',
    'abc123',
    'letmein!',
    'Summer24',
)
"""Made-up passwords of words, digits and marks, as common-password lists hold them."""

BRACKET_FORMS = (
    'login(password={})',
    '[password={}]',
    'connect(host=db,password={})',
    'open(pwd={})',
    'auth(password={}, retry=1)',
)


@pytest.mark.parametrize('form', BRACKET_FORMS)
@pytest.mark.parametrize('value', WORD_PASSWORDS)
def test_a_password_inside_a_bracket_is_covered_wherever_its_bare_form_is(form: str, value: str) -> None:
    """`password=` and `pwd=` inside a bracket cover every password their bare form covers."""
    if value in redact('password=' + value):
        return
    assert value not in redact(form.format(value))


@pytest.mark.parametrize(
    ('line', 'bare'),
    [
        ('requests.get(url, auth=sunshine)', 'auth=sunshine'),
        ('mysql.connect(passwd=dragon)', 'passwd=dragon'),
        ('fetch(url, secret=sunshine, 3)', 'secret=sunshine'),
        ('login(password = sunshine)', 'password = sunshine'),
    ],
)
def test_a_word_under_another_name_glued_to_a_closer_reads_as_its_bare_form(line: str, bare: str) -> None:
    """Under a name other than a glued `password=` or `pwd=`, a word glued to the call's closer reads as it does bare."""
    assert redact(bare) == bare
    assert redact(line) == line


def test_a_replacement_that_takes_an_opener_away_gives_the_stable_output_in_one_call() -> None:
    """The first call returns what a second call on its output returns, though the first run took an opener away."""
    text = 'x_auth = OAuth1(client_key, resource_token=tok3n)'
    output = RULES.redact(text)

    assert RULES.redact(output) == output
    assert output == 'x_auth = ' + SECRET + ', resource_token=' + TOKEN_PH


@pytest.mark.parametrize(
    ('closer', 'opener'),
    [(')', '('), (']', '['), ('}', '{')],
)
def test_a_replacement_that_takes_a_closer_without_its_opener_away_gives_the_stable_output_in_one_call(
    closer: str, opener: str
) -> None:
    """The first call returns what a second call on its output returns, though the first run left a later bracket open."""
    value = 'Xk3vQ9' + closer + 'pL2mZr7Tb'
    text = 'secret=' + value + ' run' + opener + 'a,password=sunshine'
    output = RULES.redact(text)

    assert RULES.redact(output) == output
    assert output == 'secret=' + SECRET + ' run' + opener + 'a,password=' + PASSWORD

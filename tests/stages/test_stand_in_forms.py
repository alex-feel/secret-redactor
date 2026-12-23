"""Tests of the stand-in forms a masking tool, a Windows shell and make write where a secret goes.

One word in square brackets, as `[REDACTED]`, a Windows reference, as `%DB_PASSWORD%`, make's
doubled dollar in front of a shell reference or a command substitution, as `$$DB_PASSWORD` and
`$$(cat token.txt)`, a reference followed by a path under it, as `$(CONFIG_DIR)/keys/app.pem`, and a
command substitution that holds nested `$(NAME)` references, as `$(abspath $(BUILD_DIR)/x)`, are
inert values, so no rule stage reports them in any position it reads. A substitution with `$$` in
front, and one that holds nested references, is read as a command substitution by every reader.
"""

import random

import pytest

from benchmark import synth
from secret_redactor.stages import Allowlist
from secret_redactor.stages import AuthHeaders
from secret_redactor.stages import Entropy
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import PasswordShapes
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages._inert import find_stand_ins
from secret_redactor.stages._text import TextView

FORMS = (
    '[REDACTED]',
    '[пароль]',
    '%DB_PASSWORD%',
    '$$DB_PASSWORD',
    '$${DB_PASSWORD:-changeme}',
    '$$(cat /run/secrets/db_password)',
    '$(CONFIG_DIR)/keys/app.pem',
    '${CERT_DIR}/tls.key',
    '$HOME/.ssh/id_ed25519',
    '$(abspath $(BUILD_DIR)/release.key)',
    '$$(cat $(KEY_FILE))',
)
"""One value of each stand-in form, a substitution with a blank among them."""

HOLDING_A_BLANK = ('$$(cat /run/secrets/db_password)', '$(abspath $(BUILD_DIR)/release.key)', '$$(cat $(KEY_FILE))')
"""The forms that hold a blank. As a URL password the blank ends the URL, and the allowlist judges the
part of the URL before it, the opening token of the substitution included, as it judges any URL."""

ASSIGNMENT = 'DB_PASSWORD={v}'
SETTING = 'password: {v}'
PROSE = 'the password is {v} here'
URL = 'postgresql://app:{v}@db.example.com/app'
CONNECTION = 'Server=db.example.com;Uid=app;Pwd={v};'
CURL = 'curl -u admin:{v} https://example.com'
BEARER = 'Authorization: Bearer {v}'
BASIC = 'Authorization: Basic {v}'
GLUED = 'password={v}'
ALONE = '{v}'

POSITIONS = (ASSIGNMENT, SETTING, PROSE, URL, CONNECTION, CURL, BEARER, BASIC, GLUED, ALONE)
"""Every position a rule stage reads a value from, with `{v}` where the value goes."""

SEED = 20261222


def generated_name() -> str:
    """Make a name of 32 letters and digits that opens with a letter.

    Returns:
        The name.
    """
    rng = random.Random(SEED)
    return 'K' + synth.random_string(rng, synth.ALNUM, 31)


def detected(stage: KeyValues | Keywords | AuthHeaders | UrlCredentials | Entropy | PasswordShapes, text: str) -> list[str]:
    return [text[span.start : span.end] for span in stage.detect(text)]


# the readers of a command substitution


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('x $$(cat a b) y', [(2, 13, 12, True)]),
        ('$(abspath $(BUILD_DIR)/x)', [(0, 25, 24, True)]),
        ('$$(cat $(KEY_FILE))', [(0, 19, 18, True)]),
        ('$(a $(B) $(C))', [(0, 14, 13, True)]),
        ('mysql -p$$(cat pass.txt)', [(8, 24, 23, True)]),
        ('$$((1+2))', []),
    ],
)
def test_a_substitution_with_a_doubled_dollar_or_nested_references_is_one_stand_in(
    text: str, expected: list[tuple[int, int, int, bool]]
) -> None:
    assert list(find_stand_ins(text)) == expected


def test_a_substitution_with_a_doubled_dollar_opens_only_where_a_value_can() -> None:
    assert TextView('mysql -p$$(cat pass.txt)').stand_ins == ()
    assert TextView('x $$(cat a b) y').stand_ins == ((2, 13),)


def test_the_view_reads_a_substitution_with_a_doubled_dollar_to_its_closing_parenthesis() -> None:
    text = 'API_TOKEN := $$(vault read -field=token secret/app)'
    opening = text.index('$$(')
    view = TextView(text)

    assert view.stand_in_end(opening) == len(text)
    assert view.substitution_closer(opening + 1) == len(text) - 1
    assert view.substitution_closer(text.index('vault')) == len(text) - 1
    assert view.substitution_closer(opening) is None


# the stages, form by form and position by position


@pytest.mark.parametrize('form', FORMS)
@pytest.mark.parametrize('template', [ASSIGNMENT, SETTING, CONNECTION, GLUED])
def test_key_values_reports_no_stand_in_form(template: str, form: str) -> None:
    assert detected(KeyValues(), template.format(v=form)) == []


@pytest.mark.parametrize(
    ('template', 'form'),
    [
        (template, form)
        for template in (SETTING, CONNECTION, GLUED, PROSE)
        for form in FORMS
        if (template, form) != (PROSE, '$${DB_PASSWORD:-changeme}')
    ],
)
def test_keywords_reports_no_stand_in_form(template: str, form: str) -> None:
    assert detected(Keywords(), template.format(v=form)) == []


@pytest.mark.parametrize('dollar', ['$', '$$'])
def test_keywords_reads_a_naming_word_inside_a_reference_with_a_default_in_prose(dollar: str) -> None:
    text = PROSE.format(v=dollar + '{DB_PASSWORD:-changeme}')

    assert detected(Keywords(), text) == ['-changeme}']


@pytest.mark.parametrize('form', FORMS)
@pytest.mark.parametrize('template', [URL, CONNECTION, CURL, GLUED])
def test_url_credentials_reports_no_stand_in_form(template: str, form: str) -> None:
    assert detected(UrlCredentials(), template.format(v=form)) == []


@pytest.mark.parametrize('form', FORMS)
@pytest.mark.parametrize('template', [BEARER, BASIC])
def test_auth_headers_reports_no_stand_in_form(template: str, form: str) -> None:
    assert detected(AuthHeaders(), template.format(v=form)) == []


@pytest.mark.parametrize(
    'template',
    ['%{n}%', '$${n}', '$${{{n}}}', '$(CONFIG_DIR)/keys/{n}.pem', '$HOME/.ssh/{n}', '$(abspath $(BUILD_DIR)/{n})'],
)
@pytest.mark.parametrize('stage', [Entropy(), PasswordShapes()], ids=['entropy', 'password-shapes'])
def test_the_scoring_stages_report_no_stand_in_form_that_holds_a_random_name(
    stage: Entropy | PasswordShapes, template: str
) -> None:
    value = template.format(n=generated_name())

    assert detected(stage, f'see {value} now') == []


def test_keywords_still_reads_the_inside_of_a_substitution_with_a_doubled_dollar() -> None:
    assert detected(Keywords(), 'API_TOKEN := $$(vault read -field=token secret/app2)') == ['secret/app2']


@pytest.mark.parametrize('text', ['see [{n}] now', 'see /srv/keys/{n} now'])
def test_entropy_still_reports_a_random_name_in_brackets_and_under_a_plain_path(text: str) -> None:
    name = generated_name()

    assert detected(Entropy(), text.format(n=name)) == [name]


@pytest.mark.parametrize(
    ('template', 'form'),
    [(template, form) for template in POSITIONS for form in FORMS if not (template == URL and form in HOLDING_A_BLANK)],
)
def test_the_allowlist_marks_no_character_of_a_stand_in_form(template: str, form: str) -> None:
    text = template.format(v=form)
    start = template.index('{v}')
    marked = {offset for span in Allowlist().detect(text) for offset in range(span.start, span.end)}

    assert not marked.intersection(range(start, start + len(form)))

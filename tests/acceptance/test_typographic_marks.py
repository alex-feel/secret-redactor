"""A typographic mark reads as the plain mark it stands for.

Phones and office software write curly quotes, guillemets, the curly apostrophe and the ellipsis
character where a person typed plain quotes, an apostrophe or three dots. A line written with one
of these marks comes back as the same line with the plain mark does, the mark kept as written: a
plain word after a naming word stays, a value between typographic quotes is replaced with the
quotes outside its placeholder, and a run of dots written as one ellipsis character is the end of
a sentence. The widening of a model step's finding reads the text as written, so it grows over
typographic quotes. The single curly marks and the en dash are written as escapes. Every generated value
is drawn at run time from a seeded generator.
"""

import random

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import widen
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

RSQ = '\u2019'
LSQ = '\u2018'
EN_DASH = '\u2013'
ELLIPSIS = '…'
PAIRS = {'double curly quotes': ('“', '”', '"'), 'single curly quotes': (LSQ, RSQ, "'"), 'guillemets': ('«', '»', '"')}
"""Each typographic quote pair with the plain quote its plain twin is written with."""
PLAIN_OF = {'“': '"', '”': '"', LSQ: "'", RSQ: "'", '«': '"', '»': '"', ELLIPSIS: '...', '—': '--', EN_DASH: '--'}
PH = '[redacted password 1]'

POSITIONS = {
    'an assignment': 'API_KEY={v}',
    'an exported assignment': 'export DB_PASSWORD={v}',
    'an assignment with a colon': 'api_token: {v}',
    'a value after a naming word and a colon': 'the password: {v}',
    'a value after a naming word': 'the password {v}',
    'a value after a naming word and a connector': 'the new password is {v}',
    'a pair word and its user': 'login: admin / {v}',
    'a bearer header': 'Authorization: Bearer {v}',
    'a header inside curl -H': 'curl -H "X-Api-Key: {v}" https://api.example.com/v1',
    'a connection string with semicolons': 'Server=db.example.com;Database=app;User Id=app;Password={v};',
    'a connection string with spaces': 'host=db.example.com port=5432 dbname=app user=app password={v}',
    'a connection string with commas': 'redis.example.com:6380,password={v},ssl=True',
    'a URL userinfo password': 'https://admin:{v}@db.example.com/app',
    'a URL query value': 'https://api.example.com/v1?token={v}&page=2',
    'a URL fragment value': 'https://app.example.com/callback#access_token={v}&state=xyz',
    'a curl -u password': 'curl -u admin:{v} https://api.example.com/v1',
}
RU_POSITIONS = {
    'a Russian naming word': 'пароль {v}',
    'a Russian naming word and a colon': 'пароль: {v}',
    'a Russian naming word and a connector': 'новый пароль это {v}',
    'a Russian token word': 'токен {v}',
}
WORD = 'immediately'
RU_WORD = 'немедленно'
ELLIPSIS_POSITIONS = ['the password {v}', 'the new password is {v}', 'пароль {v}', 'новый пароль это {v}', 'токен {v}']
"""The positions where a plain word with the ellipsis character after it was replaced as a value."""
RUSSIAN_TEMPLATES = frozenset([*RU_POSITIONS.values(), *ELLIPSIS_POSITIONS[2:]])
WORD_POSITIONS = [*list(POSITIONS.values())[:7], *RU_POSITIONS.values()]
"""The positions that read a value by its shape, where no credential position reports it whatever it is."""

RULES = Redactor(default_rules())


def generated(seed: int, length: int = 18) -> str:
    """Return made-up random letters and digits that end in a digit."""
    return synth.random_string(random.Random(seed), synth.ALNUM, length) + 'Q7'


V = generated(20261228)
LONG = generated(20261229, 30)
"""32 made-up random letters and digits that `Entropy` reports."""


def word_for(template: str) -> str:
    return RU_WORD if template in RUSSIAN_TEMPLATES else WORD


def redact(text: str) -> str:
    """Redact a text with the default rules and check that a second call changes nothing.

    Returns:
        The redacted text.
    """
    redacted = RULES.redact(text)
    assert RULES.redact(redacted) == redacted
    return redacted


def plain_of(text: str) -> str:
    for mark, plain in PLAIN_OF.items():
        text = text.replace(mark, plain)
    return text


def twins() -> list[tuple[str, str]]:
    """Return pairs of a typographic line and its plain twin whose outputs agree but for the marks."""
    lines: list[tuple[str, str]] = []
    for template in ELLIPSIS_POSITIONS:
        word = word_for(template)
        lines.append((template.format(v=word + ELLIPSIS), template.format(v=word + '...')))
    for template in WORD_POSITIONS:
        word = word_for(template)
        lines.append((template.format(v=word[:5] + RSQ + word[5:]), template.format(v=word[:5] + "'" + word[5:])))
    lines.extend(
        (template.format(v=opener + value + closer), template.format(v=plain + value + plain))
        for opener, closer, plain in PAIRS.values()
        for template in [*POSITIONS.values(), *RU_POSITIONS.values()]
        for value in (word_for(template), V)
    )
    running = [
        f'Reset password immediately{ELLIPSIS}',
        f'Reset password immediately{ELLIPSIS} then log in',
        f'Сбросьте пароль немедленно{ELLIPSIS}',
        f'Ваш токен устарел{ELLIPSIS}',
        f'Password shouldn{RSQ}t expire',
        f'your token couldn{RSQ}t be verified',
        f'the password (shouldn{RSQ}t) here',
        f'the token **couldn{RSQ}t** be read',
        'the password is “immediately” here',
        'the password «immediately» here',
        f'the token {LSQ}{V}{RSQ} was revoked',
        f'пароль «{V}» не подходит',
        f'Authorization: “Bearer {V}”',
        f'“Authorization”: “Bearer {V}”',
        f'the “admin password” is “{V}”',
    ]
    return [*lines, *((line, plain_of(line)) for line in running)]


@pytest.mark.parametrize(('text', 'plain'), twins())
def test_a_typographic_line_reads_as_its_plain_twin_and_keeps_its_marks(text: str, plain: str) -> None:
    redacted = redact(text)

    assert plain_of(redacted) == redact(plain)
    for mark in PLAIN_OF:
        assert redacted.count(mark) == text.count(mark)


@pytest.mark.parametrize(
    'text',
    [
        f'Password shouldn{RSQ}t expire',
        f'Reset password immediately{ELLIPSIS}',
        'the password is “immediately”',
        f'the password immediately{ELLIPSIS}',
    ],
)
def test_a_word_written_with_a_mark_is_left_as_written_where_its_plain_twin_is(text: str) -> None:
    assert redact(text) == text


@pytest.mark.parametrize(('opener', 'closer'), [(opener, closer) for opener, closer, _ in PAIRS.values()], ids=list(PAIRS))
def test_a_model_finding_between_typographic_quotes_grows_over_both_quotes(opener: str, closer: str) -> None:
    model = FakeStage('model', values={V[2:12]: Kind.SECRET})

    assert Redactor([widen(model)]).redact(f'see {opener}{V}{closer} here') == 'see [redacted secret 1] here'


@pytest.mark.parametrize('template', [*ELLIPSIS_POSITIONS, 'login: admin / {v}'])
def test_a_generated_value_before_the_ellipsis_character_is_replaced_with_the_mark_after_its_placeholder(
    template: str,
) -> None:
    assert redact(template.format(v=V + ELLIPSIS)) == redact(template.format(v=V)) + ELLIPSIS


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'password: {V}{ELLIPSIS} Please rotate it.', f'password: {PH}{ELLIPSIS} Please rotate it.'),
        (f'password: {V}{ELLIPSIS}', f'password: {PH}'),
        (f'New password: <password>{ELLIPSIS} Thanks', f'New password: <password>{ELLIPSIS} Thanks'),
        (f'see {LONG}{ELLIPSIS} next', f'see [redacted secret 1]{ELLIPSIS} next'),
        (f'the token (~/.config/app/hosts.yml){ELLIPSIS} expired', f'the token (~/.config/app/hosts.yml){ELLIPSIS} expired'),
    ],
)
def test_the_ellipsis_character_is_the_period_of_a_sentence_tail(text: str, expected: str) -> None:
    assert redact(text) == expected


@pytest.mark.parametrize(('opener', 'closer'), [('“', '”'), (LSQ, RSQ)], ids=['double', 'single'])
def test_a_passphrase_between_curly_quotes_after_a_naming_word_is_replaced_whole(opener: str, closer: str) -> None:
    text = f'the password {opener}correct horse battery{closer} is weak'

    assert redact(text) == f'the password {opener}{PH}{closer} is weak'


@pytest.mark.parametrize(('opener', 'closer'), [(opener, closer) for opener, closer, _ in PAIRS.values()], ids=list(PAIRS))
def test_a_value_under_its_own_name_between_typographic_quotes_keeps_the_name_and_the_word_elsewhere(
    opener: str, closer: str
) -> None:
    assert redact(f'password={opener}password{closer}\nthe password field is required') == (
        f'password={opener}{PH}{closer}\nthe password field is required'
    )
    assert redact(f'--password={opener}password{closer} and the password again') == (
        f'--password={opener}{PH}{closer} and the password again'
    )


@pytest.mark.parametrize(('opener', 'closer'), [(opener, closer) for opener, closer, _ in PAIRS.values()], ids=list(PAIRS))
def test_a_later_copy_of_a_value_found_between_typographic_quotes_is_replaced(opener: str, closer: str) -> None:
    assert redact(f'password={opener}{V}{closer} and later {V} again') == f'password={opener}{PH}{closer} and later {PH} again'


@pytest.mark.parametrize(('opener', 'closer'), [(opener, closer) for opener, closer, _ in PAIRS.values()], ids=list(PAIRS))
def test_a_long_random_value_between_typographic_quotes_is_replaced_without_them(opener: str, closer: str) -> None:
    assert redact(f'see {opener}{LONG}{closer} here') == f'see {opener}[redacted secret 1]{closer} here'


@pytest.mark.parametrize('tail', ['', '.', '. next'])
def test_a_guillemet_pair_glued_around_an_assigned_value_stays_outside_its_placeholder(tail: str) -> None:
    assert redact(f'api_key: «{V}»{tail}') == f'api_key: «[redacted api key 1]»{tail}'


def test_a_closing_curly_apostrophe_before_a_glued_letter_closes_nothing() -> None:
    text = f'the token {LSQ}{V}{RSQ}s scope'

    assert redact(text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'«password: {V}».', f'«password: {PH}'),
        ('the password «correct horse battery»', f'the password {PH} horse battery»'),
        (f'the password {V[:5]}{RSQ}{V[5:]}', f'the password {PH}'),
        (f'the password {V[:5]}{ELLIPSIS}{V[5:]}', f'the password {PH}'),
        ('the password vault - see docs', 'the password vault - see docs'),
        ('the password vault — see docs', 'the password vault — see docs'),
        (f'the password vault {EN_DASH} see docs', f'the password vault {EN_DASH} see docs'),
        (f'password={V} then run “-p{V}”', f'password={PH} then run “-p{V}”'),
    ],
)
def test_the_readings_the_marks_do_not_change(text: str, expected: str) -> None:
    assert redact(text) == expected


@pytest.mark.parametrize('dash', ['—', EN_DASH])
def test_a_dash_glued_between_words_reads_as_two_hyphens(dash: str) -> None:
    text = f'the password vault{dash}see docs'

    redacted = redact(text)

    assert redacted != text
    assert plain_of(redacted) == redact('the password vault--see docs')


def test_the_ellipsis_character_as_a_whole_bearer_value_stays_replaced() -> None:
    redacted = redact(f'Authorization: Bearer {ELLIPSIS}')

    assert redacted.startswith('Authorization: Bearer [redacted ')
    assert ELLIPSIS not in redacted

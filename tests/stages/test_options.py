"""Tests of how the rule stages read a command-line option written `--name=value`, `-name=value` or `-Dname=value`.

The option is an assignment whose name is the word after the dashes, so every reader of a name before a
separator reads `--password=VALUE` as it reads `password=VALUE`. Every value comes from a seeded maker at
run time; the short fixed values are made-up strings, never real credentials.
"""

import random

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor import widen
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.stages import Entropy
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords
from secret_redactor.stages import PasswordShapes
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages import default_rules
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._assignments import glued_name
from secret_redactor.stages._assignments import option_inner_name
from secret_redactor.stages._components import token_components
from secret_redactor.stages._text import TextView
from secret_redactor.stages._token_splits import split_assignment

SEED = 20261212


def value(length: int, seed: int = SEED) -> str:
    """Make a value of letters and digits that holds a lowercase letter, an uppercase letter and a digit.

    Returns:
        The value.
    """
    rng = random.Random(seed)
    while True:
        made = synth.random_string(rng, synth.ALNUM, length)
        if any(c.islower() for c in made) and any(c.isupper() for c in made) and any(c.isdigit() for c in made):
            return made


def assigned(text: str) -> list[tuple[str, str]]:
    view = TextView(text)
    return [(text[slice(*item.name)], text[slice(*item.value)]) for item in assignments(view)]


def split(text: str, start: int = 0) -> tuple[str, str] | None:
    result = split_assignment(text, start, len(text))
    return None if result is None else (text[slice(*result[0])], text[slice(*result[1])])


def components(text: str) -> list[str]:
    return [text[start:end] for start, end in token_components(TextView(text))]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('--password=V1x', ('password', 'V1x')),
        ('-password=V1x', ('password', 'V1x')),
        ('-Dpassword=V1x', ('Dpassword', 'V1x')),
        ('-Ddb.password=V1x', ('Ddb.password', 'V1x')),
        ('-DB_PASSWORD=V1x', ('DB_PASSWORD', 'V1x')),
        ('--from-literal=password=V1x', ('from-literal', 'password=V1x')),
        ('--password=', ('password', '')),
        ('--a=b', ('a', 'b')),
        ('foo--bar=x', ('foo--bar', 'x')),
        ('password=V1x', ('password', 'V1x')),
        ('password:V1x', ('password', 'V1x')),
    ],
)
def test_split_assignment_reads_the_name_after_the_dashes_of_an_option(text: str, expected: tuple[str, str]) -> None:
    assert split(text) == expected


@pytest.mark.parametrize('before', [' ', '\t', '\n', '\u00a0', '"', "'", '`'])
def test_split_assignment_reads_an_option_after_whitespace_a_quote_or_a_backtick(before: str) -> None:
    assert split(f'x{before}--password=V1x', 2) == ('password', 'V1x')


@pytest.mark.parametrize(
    ('text', 'start'),
    [
        ('---password=V1x', 0),
        ('--password:V1x', 0),
        ('--password:=V1x', 0),
        ('--9name=V1x', 0),
        ('--=V1x', 0),
        ('-', 0),
        ('--password', 0),
        ('(--password=V1x)', 1),
        ('[--password=V1x]', 1),
        ('x=--y=z', 2),
        ('a;--password=V1x', 2),
        ('a](--password=V1x', 3),
    ],
)
def test_split_assignment_reads_no_option_in_any_other_form_or_place(text: str, start: int) -> None:
    assert split(text, start) is None


def test_split_assignment_reads_dashes_at_the_start_of_the_text() -> None:
    text = '--token=V1x'

    assert split_assignment(text, 0, len(text)) == ((2, 7), (8, 11))


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('mysqldump --user=app --password=V1xQ9z orders', [('user', 'app'), ('password', 'V1xQ9z')]),
        ('-Dpassword=V1xQ9z', [('Dpassword', 'V1xQ9z')]),
        ('-DB_PASSWORD=V1xQ9z', [('DB_PASSWORD', 'V1xQ9z')]),
        ('--from-literal=password=V1xQ9z', [('from-literal', 'password=V1xQ9z'), ('password', 'V1xQ9z')]),
        ('x --token=V1xQ9z', [('token', 'V1xQ9z')]),
        ('x\u00a0--token=V1xQ9z', [('token', 'V1xQ9z')]),
        ('"--token=V1xQ9z"', [('token', 'V1xQ9z')]),
        ("--password='V1x Q9z'", [('password', 'V1x Q9z')]),
        ('--password="V1x Q9z"', [('password', 'V1x Q9z')]),
        ('x=--y=z', [('x', '--y=z')]),
        ('foo--bar=V1xQ9z', [('foo--bar', 'V1xQ9z')]),
        ('ARGS=--password=V1xQ9z', [('ARGS', '--password=V1xQ9z')]),
    ],
)
def test_assignments_read_an_option_as_its_name(text: str, expected: list[tuple[str, str]]) -> None:
    assert assigned(text) == expected


@pytest.mark.parametrize(
    'text',
    [
        '--password: V1xQ9z',
        '--password := V1xQ9z',
        '--password = V1xQ9z',
        '---password=V1xQ9z',
        '(--password=V1xQ9z)',
        '[--password=V1xQ9z]',
        '--password',
        '--password=',
    ],
)
def test_assignments_read_no_option_in_any_other_form_or_place(text: str) -> None:
    assert assigned(text) == []


@pytest.mark.parametrize(
    ('text', 'separator', 'name'),
    [
        ('run --password=V1xQ9z', '=', 'password'),
        ('-Dpassword=V1xQ9z', '=', 'Dpassword'),
        ('run --password: V1xQ9z', ':', '--password'),
        ('run --password = V1xQ9z', ' =', '--password'),
        ('run (--password=V1xQ9z', '=', '--password'),
        ('db-token=V1xQ9z', '=', 'db-token'),
    ],
)
def test_the_glued_name_of_an_option_leaves_out_its_dashes(text: str, separator: str, name: str) -> None:
    start, end = glued_name(TextView(text), text.index(separator) + len(separator) - 1)

    assert text[start:end] == name


def test_keywords_and_key_values_end_an_option_password_where_any_other_assignment_ends() -> None:
    secret = value(12)
    text = f'mysql --password={secret}; echo done'

    assert [text[s.start : s.end] for s in KeyValues().detect(text)] == [f'{secret};']
    assert [text[s.start : s.end] for s in Keywords().detect(text)] == [f'{secret};']


def test_keywords_and_key_values_end_an_option_password_at_a_semicolon_that_starts_the_next_parameter() -> None:
    """The name `password` after dashes makes no parameter, but a `;` and a name after the value do, as for any name."""
    secret = value(12)
    text = f'mysql --password={secret};cD=ef9 app'

    assert [text[s.start : s.end] for s in KeyValues().detect(text)] == [secret]
    assert [text[s.start : s.end] for s in Keywords().detect(text)] == [secret]
    assert [text[s.start : s.end] for s in UrlCredentials().detect(text)] == [f'{secret};cD=ef9']
    assert Redactor(default_rules()).redact(text) == 'mysql --password=[redacted password 1] app'


@pytest.mark.parametrize('secret', ['u(P&Z9=g7J', 'F$&znb=LH3P-'])
def test_an_option_password_takes_the_shared_value_end_and_not_the_connection_string_one(secret: str) -> None:
    text = f'mysql --password={secret} app'

    assert [text[s.start : s.end] for s in KeyValues().detect(text)] == [secret]
    assert Redactor(default_rules()).redact(text) == 'mysql --password=[redacted password 1] app'


@pytest.mark.parametrize(
    ('option', 'kind'),
    [
        ('--password', Kind.PASSWORD),
        ('-password', Kind.PASSWORD),
        ('--pass', Kind.PASSWORD),
        ('--token', Kind.TOKEN),
        ('--auth-token', Kind.TOKEN),
        ('--api-key', Kind.API_KEY),
        ('--secret', Kind.SECRET),
        ('-Dpassword', Kind.PASSWORD),
        ('-Ddb.password', Kind.PASSWORD),
    ],
)
def test_key_values_reads_an_option_as_it_reads_the_name(option: str, kind: Kind) -> None:
    secret = value(6)
    text = f'tool {option}={secret} run'

    assert [(text[s.start : s.end], s.kind) for s in KeyValues().detect(text)] == [(secret, kind)]


def test_key_values_keeps_its_minimum_length_for_an_option() -> None:
    assert KeyValues().detect(f'tool --password={value(5)} run') == []


@pytest.mark.parametrize(
    'text',
    [
        'java -Dtoken=V1xQ9zK2 -jar app.jar',
        'tool --password=$DB_PASSWORD run',
        'tool --password=<password> run',
        'tool --token=${GITHUB_TOKEN} run',
        'docker run --password-file=/run/secrets/db app',
        'tool --password=/run/secrets/db run',
        'tool --password=--verbose run',
        'tool --password= run',
        'tool --password run',
        'tool --no-password run',
        'tool --password=changeme run',
        'tool --password=hunter-two run',
    ],
)
def test_key_values_reports_nothing_for_an_option_whose_value_or_name_is_no_secret(text: str) -> None:
    assert KeyValues().detect(text) == []


@pytest.mark.parametrize('option', ['--token', '--build-id', '-Dsession.key', '-k'])
def test_entropy_reports_the_value_of_an_option_without_the_option(option: str) -> None:
    secret = value(40)
    text = f'tool {option}={secret} run'

    assert [text[s.start : s.end] for s in Entropy().detect(text)] == [secret]


def test_entropy_reports_an_option_after_a_bracket_whole_without_the_bracket() -> None:
    secret = value(40)
    text = f'tool (--opt={secret}) run'

    assert [text[s.start : s.end] for s in Entropy().detect(text)] == [f'--opt={secret}']


def test_entropy_scores_an_added_diff_line_whole_and_a_removed_one_as_an_option() -> None:
    secret = value(40)
    added = f'+API_TOKEN={secret}'
    removed = f'-API_TOKEN={secret}'

    assert [added[s.start : s.end] for s in Entropy().detect(added)] == [added]
    assert [removed[s.start : s.end] for s in Entropy().detect(removed)] == [secret]


def test_password_shapes_tests_the_value_of_an_option_alone() -> None:
    text = 'tool --password=Xy7!pw12 run'

    assert [text[s.start : s.end] for s in PasswordShapes().detect(text)] == ['Xy7!pw12']


def test_password_shapes_tests_an_added_diff_line_whole_and_a_removed_one_as_an_option() -> None:
    added = '+DB_PASSWORD=Xy7!pw12'
    removed = '-DB_PASSWORD=Xy7!pw12'

    assert [added[s.start : s.end] for s in PasswordShapes().detect(added)] == [added]
    assert [removed[s.start : s.end] for s in PasswordShapes().detect(removed)] == ['Xy7!pw12']


def test_the_candidate_value_of_an_option_keeps_the_semicolon_that_ends_its_token() -> None:
    short = value(6) + '!'
    long = value(31)
    shapes_text = f'mysql --password={short}; echo done'
    entropy_text = f'mysql --password={long}; echo done'

    assert [shapes_text[s.start : s.end] for s in PasswordShapes().detect(shapes_text)] == [f'{short};']
    assert [entropy_text[s.start : s.end] for s in Entropy().detect(entropy_text)] == [f'{long};']


def test_password_shapes_does_not_count_the_equals_sign_of_an_option() -> None:
    assert PasswordShapes().detect('tool --level=Abcdefg1 run') == []


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('--password=V1xQ9z', ['password', 'V1xQ9z']),
        ('-Dpassword=V1xQ9z', ['Dpassword', 'V1xQ9z']),
        ('--from-literal=password=V1xQ9z', ['from-literal', 'password', 'V1xQ9z']),
        ('--from-literal=password=', ['from-literal', 'password']),
        ('--set=db.password=V1xQ9z', ['set', 'db.password', 'V1xQ9z']),
        ('--from-literal=password=V1xQ9z=x', ['from-literal', 'password', 'V1xQ9z=x']),
        ('--from-literal=username=V1xQ9z', ['from-literal', 'username=V1xQ9z']),
        ('--a=b=password=V1xQ9z', ['a', 'b=password=V1xQ9z']),
        ('(--password=V1xQ9z)', ['--password=V1xQ9z)']),
        ('x=--y=z', ['x', '--y=z']),
        ('---password=V1xQ9z', ['---password=V1xQ9z']),
        ('-DB_PASSWORD=V1xQ9z', ['DB_PASSWORD', 'V1xQ9z']),
        ('+DB_PASSWORD=V1xQ9z', ['+DB_PASSWORD=V1xQ9z']),
    ],
)
def test_widening_components_split_an_option_at_its_equals_sign(text: str, expected: list[str]) -> None:
    assert components(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('--from-literal=password=x', 'password'),
        ('-from-literal=pwd=x', 'pwd'),
        ('--set=db.password=x', 'db.password'),
        ('--from-literal=api-key=x', 'api-key'),
        ('--from-literal=PASSWORD=x', 'PASSWORD'),
        ('-Dapp.opts=password=x', 'password'),
    ],
)
def test_the_inner_name_of_an_option_value_is_read_when_it_names_a_secret(text: str, expected: str) -> None:
    inner = option_inner_name(text, text.index('='))

    assert inner is not None
    assert text[slice(*inner)] == expected


@pytest.mark.parametrize(
    ('text', 'separator'),
    [
        ('--from-literal=username=x', 14),
        ('--a=b=password=x', 3),
        ('--from-literal= password=x', 14),
        ('--from-literal="password=x"', 14),
        ('x--from-literal=password=x', 15),
        ('(--from-literal=password=x)', 15),
        ('---from-literal=password=x', 15),
        ('--from-literal=password=x', 4),
        ('--from-literal=password=x', 23),
    ],
)
def test_no_inner_name_is_read_in_any_other_form_or_place(text: str, separator: int) -> None:
    assert option_inner_name(text, separator) is None


def test_url_credentials_reads_an_inner_password_or_pwd_as_the_password_option() -> None:
    for text in ('tool --from-literal=password=ab1 run', 'tool --from-literal=pwd=ab1 run'):
        assert [(text[s.start : s.end], s.kind) for s in UrlCredentials().detect(text)] == [('ab1', Kind.PASSWORD)]


@pytest.mark.parametrize(
    'text',
    [
        'tool --from-literal=password=$DB_PASS run',
        'tool --from-literal=pwd=/srv/app run',
        f'tool --from-literal=DB_PASSWORD={value(6)} run',
        'tool --from-literal=username=ab1 run',
    ],
)
def test_url_credentials_reads_no_other_inner_name_and_no_inert_or_path_value(text: str) -> None:
    assert UrlCredentials().detect(text) == []


def test_keywords_reads_the_value_after_a_secret_inner_name_as_the_value_slot() -> None:
    text = f'kubectl create secret generic db --from-literal=password={value(6)}'

    assert Keywords().detect(text) == []


def test_keywords_takes_the_option_value_whole_under_an_inner_name_that_names_no_secret() -> None:
    text = 'kubectl create secret generic db --from-literal=username=Admin7x'

    assert [text[s.start : s.end] for s in Keywords().detect(text)] == ['username=Admin7x']


def test_entropy_scores_the_value_after_a_secret_inner_name_alone() -> None:
    secret = value(32)
    text = f'tool --from-literal=api-key={secret} run'

    assert [text[s.start : s.end] for s in Entropy().detect(text)] == [secret]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('tool --from-literal=password=Xy7!pw12 run', ['Xy7!pw12']),
        ('tool --from-literal=password=Xyab7pw12 run', []),
        ('tool --from-literal=username=Xy7!pw12 run', ['username=Xy7!pw12']),
    ],
)
def test_password_shapes_tests_the_value_after_a_secret_inner_name_and_counts_neither_equals_sign(
    text: str, expected: list[str]
) -> None:
    assert [text[s.start : s.end] for s in PasswordShapes().detect(text)] == expected


def test_only_the_built_in_naming_words_decide_an_inner_name_whatever_words_a_stage_was_built_with() -> None:
    """A user's own word starts no inner assignment, while a built-in one does under a stage built with other words."""
    keywords = Keywords(naming_words=NamingWords(kinds={'secret': ['flurb']}, identifiers={'secret': ['flurb']}))
    own = value(6)
    builtin = value(12)
    own_text = f'flurb store --from-literal=flurb={own}'
    builtin_text = f'flurb store --from-literal=password={builtin}'

    assert [own_text[s.start : s.end] for s in keywords.detect(own_text)] == [f'flurb={own}']
    assert [builtin_text[s.start : s.end] for s in keywords.detect(builtin_text)] == [builtin]


class _Part:
    """A step that reports the last characters of a value, as a model that misses its start would."""

    name = 'part'

    def __init__(self, part: str) -> None:
        self.part = part

    def detect(self, text: str, /) -> list[Span]:
        start = text.index(self.part)
        return [Span(start, start + len(self.part), Kind.PASSWORD)]


def test_widen_grows_a_finding_to_the_option_value_and_never_takes_the_option_name() -> None:
    secret = value(16)
    text = f'mysqldump --user=app --password={secret} orders'

    redacted = Redactor([widen(_Part(secret[4:]))]).redact(text)

    assert redacted == 'mysqldump --user=app --password=[redacted password 1] orders'


def test_widen_grows_a_finding_on_an_added_diff_line_to_the_whole_line_and_keeps_the_name_of_a_removed_one() -> None:
    old = value(16)
    new = value(16, SEED + 1)

    removed = Redactor([widen(_Part(old[4:]))]).redact(f'-DB_PASSWORD={old}')
    added = Redactor([widen(_Part(new[4:]))]).redact(f'+DB_PASSWORD={new}')

    assert removed == '-DB_PASSWORD=[redacted password 1]'
    assert added == '[redacted password 1]'

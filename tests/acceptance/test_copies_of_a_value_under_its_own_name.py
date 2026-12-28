"""Acceptance tests of a value written right after a name that equals it, through the public API.

Such a value stays replaced where it stands, and the name and the word elsewhere stay as written, but
for an occurrence right after a one-letter option. Every value is a plain word or is built from parts
at run time.
"""

import pytest

from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor._types import Span
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

WORD = 'pass' + 'word'
PASSWORD_1 = '[redacted ' + 'password 1]'
API_KEY_1 = '[redacted ' + 'api key 1]'
TOKEN_1 = '[redacted ' + 'token 1]'
TOKEN_2 = '[redacted ' + 'token 2]'


def redacted_twice(text: str) -> str:
    """Redact a text with the rules and check that a second call changes nothing.

    Returns:
        The redacted text.
    """
    redactor = Redactor(default_rules())
    once = redactor.redact(text)
    assert redactor.redact(once) == once
    return once


def test_a_value_under_its_own_name_is_replaced_where_it_stands_and_the_word_elsewhere_stays() -> None:
    text = f'{WORD}={WORD}\nThe {WORD} is read from the vault.'
    assert redacted_twice(text) == f'{WORD}={PASSWORD_1}\nThe {WORD} is read from the vault.'


UNDER_ITS_OWN_NAME = {
    'connection string': 'Password=Password;Server=db.example.com\nSet the Password first.',
    'option': f'--{WORD}={WORD}\nThe {WORD} is read.',
    'query parameter': f'https://example.com/login?user=app&{WORD}={WORD}\nThe {WORD} is read.',
    'list of settings': f'redis.example.com:6379,{WORD}={WORD},ssl=False\nThe {WORD} is read.',
    'literal of an option': f'--from-literal={WORD}={WORD}\nThe {WORD} is read.',
}


@pytest.mark.parametrize('text', UNDER_ITS_OWN_NAME.values(), ids=UNDER_ITS_OWN_NAME.keys())
def test_only_the_value_under_its_own_name_is_replaced(text: str) -> None:
    name, _, rest = text.partition('\n')
    word = 'Password' if name.startswith('Password') else WORD
    sign = name.index(word + '=') + len(word) + 1
    expected = name[:sign] + PASSWORD_1 + name[sign + len(word) :] + '\n' + rest
    assert redacted_twice(text) == expected


@pytest.mark.parametrize('line', [f'mysql -u root -p{WORD} app', f'run "-p{WORD}" here', f'run `-p{WORD}` here'])
def test_the_copy_right_after_a_one_letter_option_is_replaced(line: str) -> None:
    text = f'{WORD}={WORD}\n{line}'
    assert redacted_twice(text) == f'{WORD}={PASSWORD_1}\n' + line.replace(WORD, PASSWORD_1)


REUSED = [f'export PG{WORD.upper()}={WORD}', f'mysql -u root -p {WORD} app']


@pytest.mark.parametrize('line', REUSED)
def test_the_word_written_again_as_a_password_in_another_form_stays_as_written(line: str) -> None:
    """The stated cost: a reuse of the word in another form is no copy of the value under its own name."""
    text = f'{WORD}={WORD}\n{line}'
    assert redacted_twice(text) == f'{WORD}={PASSWORD_1}\n{line}'


def test_the_word_written_again_glued_to_a_clients_p_is_replaced_by_the_client_password_position() -> None:
    """The reuse glued to the `-p` of a MySQL client is no copy but a client password found where it stands."""
    text = f"{WORD}={WORD}\nmysql -u root -p'{WORD}' app"
    assert redacted_twice(text) == f"{WORD}={PASSWORD_1}\nmysql -u root -p'{PASSWORD_1}' app"


def test_the_word_after_a_header_value_that_holds_it_under_its_own_name_stays_as_written() -> None:
    text = f'Authorization: Bearer {WORD}={WORD}\nThe {WORD} option is described below.'
    assert redacted_twice(text) == f'Authorization: Bearer {PASSWORD_1}\nThe {WORD} option is described below.'


def test_a_header_value_equal_to_its_name_is_replaced_and_the_name_stays() -> None:
    name = 'X-Api-' + 'Key'
    text = f'{name}: {name}\nThe {name} header carries the value.'
    assert redacted_twice(text) == f'{name}: {API_KEY_1}\nThe {name} header carries the value.'


def test_a_url_user_name_that_names_no_secret_keeps_its_copies() -> None:
    """A control: the copies of such a user name are replaced as on every tree.

    The host is no example host, so the password repeating the user name stays a credential.
    """
    once = redacted_twice('postgres://root:root@db.corp.internal/app\nlog in as root')
    assert 'root' not in once
    once = redacted_twice('curl -u admin:admin https://example.com/')
    assert 'admin' not in once


def test_the_value_of_an_option_under_another_name_keeps_its_copies() -> None:
    """A control: `root` is not the name of the option, so its copies are replaced as on every tree."""
    once = redacted_twice(f'mysql -u root --{WORD}=root\nlog in as root')
    assert 'root' not in once


def test_a_name_that_names_no_secret_stays_beside_a_value_under_its_own_name() -> None:
    assert redacted_twice(f'user=user {WORD}={WORD}') == f'user=user {WORD}={PASSWORD_1}'


def test_a_url_user_name_that_names_a_secret_stays_as_written() -> None:
    token = 'tok' + 'en'
    text = f'git clone https://{token}:{token}@git.corp.internal/repo.git\nThe {token} is read.'
    expected = f'git clone https://{token}:{PASSWORD_1}@git.corp.internal/repo.git\nThe {token} is read.'
    assert redacted_twice(text) == expected


def test_a_value_named_elsewhere_and_held_at_a_credential_position_lets_a_second_pass_replace_after_its_occurrence() -> None:
    """The stated cost of a second pass.

    The value is a credential value of a header and is also found under its own name at a place that
    is no credential position. The copy step leaves its third occurrence as written, while `Keywords`
    still stops at that occurrence, so the first pass leaves the value after it, which a second pass
    replaces once the header value is a placeholder.
    """
    value = 'ab12-' + 'tok' + 'en-9x'
    text = f'Authorization: Bearer {value}\n{value}={value}\nthen {value} `repo/admin2` ok'
    redactor = Redactor(default_rules())
    first = redactor.redact(text)
    assert first == f'Authorization: Bearer {TOKEN_1}\n{value}={TOKEN_1}\nthen {value} `repo/admin2` ok'
    assert redactor.redact(first) == f'Authorization: Bearer {TOKEN_1}\n{value}={TOKEN_1}\nthen {value} `{TOKEN_2}` ok'


def test_with_a_stand_in_model_a_value_under_its_own_name_is_replaced_where_it_stands() -> None:
    model = FakeStage('model', spans=[Span(9, 17, 'password')])
    redactor = Redactor([veto(widen(model), by=Allowlist()), *default_rules()])
    text = f'{WORD}={WORD}\nThe {WORD} is read.'
    assert redactor.redact(text) == f'{WORD}={PASSWORD_1}\nThe {WORD} is read.'

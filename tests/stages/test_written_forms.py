"""Tests of the written forms and the claim pair the shared value-shape test rejects."""

import pytest

from secret_redactor.errors import ConfigurationError
from secret_redactor.stages import NamingWords
from secret_redactor.stages._inert import DEFAULT_INERT_VALUES
from secret_redactor.stages._text import TextView
from secret_redactor.stages._value_shapes import has_value_shape
from secret_redactor.stages._written_forms import DEFAULT_MAX_FORM_LENGTH
from secret_redactor.stages._written_forms import DEFAULT_MAX_LABEL_WORDS
from secret_redactor.stages._written_forms import DEFAULT_MIN_LABEL_WORDS
from secret_redactor.stages._written_forms import WrittenForms
from secret_redactor.stages._written_forms import builtin_written_forms
from secret_redactor.stages._written_forms import is_claim_pair
from secret_redactor.stages._written_forms import is_interface_label
from secret_redactor.stages._written_forms import is_key_template
from secret_redactor.stages._written_forms import is_store_location
from secret_redactor.stages._written_forms import is_type_cast

MEGABYTE = 1 << 20
BUILTIN_WORDS = builtin_written_forms().label_words


def template(value: str, *, max_length: int = DEFAULT_MAX_FORM_LENGTH) -> bool:
    return is_key_template(value, 0, len(value), max_length=max_length)


def label(
    value: str,
    *,
    words: frozenset[str] = BUILTIN_WORDS,
    min_words: int = DEFAULT_MIN_LABEL_WORDS,
    max_words: int = DEFAULT_MAX_LABEL_WORDS,
    max_length: int = DEFAULT_MAX_FORM_LENGTH,
) -> bool:
    return is_interface_label(
        value, 0, len(value), words=words, min_words=min_words, max_words=max_words, max_length=max_length
    )


def cast(value: str, *, max_length: int = DEFAULT_MAX_FORM_LENGTH) -> bool:
    return is_type_cast(value, 0, len(value), max_length=max_length)


def location(value: str, *, max_length: int = DEFAULT_MAX_FORM_LENGTH) -> bool:
    return is_store_location(value, 0, len(value), max_length=max_length)


# Key templates


@pytest.mark.parametrize(
    'value',
    [
        '<dimension>:<value>',
        '{scope}|{dimension}|{value}',
        'user:{id}:lock',
        '<tenant>/<user_id>/<session>',
        '{merchant}-{orderId}',
        '<env>-<service>-<name>',
        '<prefix>_<random>',
        '{tenant}:{orderId}:lock',
        'cache#{key}@v2,{a.b}=x',
        '{a}:{b}',
    ],
)
def test_a_key_template_is_a_written_form(value: str) -> None:
    assert template(value)


@pytest.mark.parametrize(
    'value',
    [
        '{password}',
        '<name>',
        'user:lock:main',
        'User:{id}:lock',
        '1user:{id}:lock',
        'user::{id}',
        'user+{id}',
        'user {id}',
        '{a}{b}',
        ':user:{id}',
        'user:{id}:',
        '{}:{id}',
        '{1a}:{id}',
        '{имя}:{id}',
        'ключ:{id}',
        '',
    ],
)
def test_other_values_are_no_key_template(value: str) -> None:
    assert not template(value)


def test_the_form_bound_settles_a_key_template() -> None:
    assert template('x' * 196 + ':{a}')
    assert not template('x' * 197 + ':{a}')
    assert not template('{tenant}:{orderId}:lock', max_length=20)
    assert template('{tenant}:{orderId}:lock', max_length=23)


# Interface labels


@pytest.mark.parametrize(
    'value',
    [
        'Enter new password',
        'Forgot your password?',
        'Reset password',
        'Show secret key',
        'Введите новый пароль',
        'Новый пароль',
        'please enter the new password for this account',
        'Reset password...',
        'Reset password!',
        'Reset password.',
        'Reset password…',
        "Don't share your password",
        'Don\u2019t share your password',
        'Enter x² password',
    ],
)
def test_an_interface_label_is_a_written_form(value: str) -> None:
    assert label(value)


@pytest.mark.parametrize(
    'value',
    [
        'password',
        'please enter the new password for this account now',
        'Reset  password',
        ' Reset password',
        'Reset password ',
        'Reset\tpassword',
        'Forgot password?!',
        'Wrong password. Try again.',
        'Enter new password:',
        'Enter password 2',
        'Enter your name',
        "'Reset password",
        "Reset password'",
        "Password's too short",
        'Enter new pas\u0441word',
        'Enter cafe\u0301 password',
        'Enter the api-key',
        'Reset pass_word',
        '',
    ],
)
def test_other_values_are_no_interface_label(value: str) -> None:
    assert not label(value)


def test_the_word_bounds_settle_an_interface_label() -> None:
    assert not label('Reset password', min_words=3)
    assert label('Enter new password', min_words=3)
    assert not label('Enter new password', max_words=2)
    assert label('Enter new password', max_words=3)
    assert label('password', min_words=1)
    assert label('password', min_words=1, max_words=1)


def test_the_label_words_are_those_handed_in() -> None:
    words = WrittenForms.of(NamingWords(kinds={'secret': ['kennwort']})).label_words

    assert label('Neues Kennwort eingeben', words=words)
    assert not label('Enter new password', words=words)
    assert not label('Neues Kennwort eingeben')


def test_the_form_bound_settles_an_interface_label() -> None:
    assert label('a' * 191 + ' password')
    assert not label('a' * 192 + ' password')
    assert not label('Enter new password', max_length=17)


# Generic casts


@pytest.mark.parametrize(
    'value',
    [
        '(List<?>)',
        '(List<String>)',
        '(java.util.Map<String,Long>)',
        '(Map<String,List<Integer>>)',
        '(Map<K,V[]>)',
        '(String[])',
    ],
)
def test_a_generic_cast_is_a_written_form(value: str) -> None:
    assert cast(value)


@pytest.mark.parametrize(
    'value',
    [
        '(String)',
        '(Sunflower)',
        '(byte[])',
        '(int[])',
        '(Collection<? extends Key>)',
        '(Map.Entry<String,?>)',
        '(List<String>[])',
        '(Vector3<Float>)',
        '(My_Type<K>)',
        '(List<>)',
        '(.java.Map<K>)',
        '(java..util.Map<K>)',
        '(java.utilMap<K>)',
        'List<String>',
        '(List<String>',
        '',
    ],
)
def test_other_values_are_no_generic_cast(value: str) -> None:
    assert not cast(value)


def test_the_form_bound_settles_a_generic_cast() -> None:
    assert cast('(' + 'L' * 195 + '<K>)')
    assert not cast('(' + 'L' * 196 + '<K>)')


# Store locations


@pytest.mark.parametrize(
    'value',
    [
        'secret/data/billing/ci-token',
        'kubernetes.io/tls',
        'kv/billing/prod/keycloak#billing-ci',
        'application/json',
        'application/x-www-form-urlencoded',
        'read/write',
        'pki_int/issue/web-server',
        'config/keys/server',
        'secret/data/app#field',
        'prod/db/main',
        'secret/da',
        'kv/app',
    ],
)
def test_a_store_location_is_a_written_form(value: str) -> None:
    assert location(value)


@pytest.mark.parametrize(
    'value',
    [
        'billing',
        '/secret/data',
        'secret/data/app/',
        'secret//data/app',
        'secret/-data/app',
        'secret/data-/app',
        '.github/token',
        'dir/.env',
        'secret/da--ta/app',
        'secret/da-.ta/app',
        'secret/data2/app',
        'kv/app2/prod/db',
        'secret/Data/app',
        'Secret/Billing/Prod',
        'secret/data/app#Field',
        'secret/données/app',
        'secret/' + chr(0x17F) + 'ecret/app',
        'secret/data/app#',
        'secret/data/app#-field',
        'secret/data/app#fi/eld',
        '#field/data',
        'secret/data/#field',
        'secret/data/app#fi#eld',
        'secret/da ta/app',
        'secret/data:app',
        'secret\\data\\app',
        'secret/data+app',
        'secret/data=app',
        '',
    ],
)
def test_other_values_are_no_store_location(value: str) -> None:
    assert not location(value)


def test_a_store_location_is_read_in_its_range_alone() -> None:
    text = 'see secret/data/app now'

    assert is_store_location(text, 4, 19, max_length=DEFAULT_MAX_FORM_LENGTH)
    assert not is_store_location(text, 0, len(text), max_length=DEFAULT_MAX_FORM_LENGTH)


def test_the_form_bound_settles_a_store_location() -> None:
    assert location('a' * 100 + '/' + 'b' * 99, max_length=200)
    assert not location('a' * 100 + '/' + 'b' * 100, max_length=200)
    assert not location('secret/data/app/token', max_length=20)
    assert location('secret/data/app/token', max_length=21)
    assert not location('secret/data/app/token', max_length=0)


@pytest.mark.parametrize('unit', ['a/', 'a-a/'])
def test_a_store_location_returns_at_once_on_a_megabyte_of_repetition(unit: str) -> None:
    text = unit * (MEGABYTE // len(unit))

    assert not is_store_location(text, 0, len(text), max_length=DEFAULT_MAX_FORM_LENGTH)


@pytest.mark.parametrize('unit', ['a=', '{a}:', 'ab ', '(A<'])
def test_every_form_returns_at_once_on_a_megabyte_of_repetition(unit: str) -> None:
    text = unit * (MEGABYTE // len(unit))
    forms = builtin_written_forms()

    assert not forms.is_form(text, 0, len(text))
    assert not is_key_template(text, 0, len(text), max_length=len(text))


# Claim pairs


def pair(value: str) -> bool:
    return is_claim_pair(value, 0, len(value))


@pytest.mark.parametrize(
    'value',
    [
        'plc=shared',
        'grant_type=client_credentials',
        'role=admin-readers',
        'role=admin.readers',
        'role=admin_readers',
        'role=admin',
        'username=admin',
        'tenant=northwind',
        'a1=shared',
        'user_2=shared',
        'role_=admin',
        'x=mangoTango',
        'user=Summer',
        'role=ADMIN',
        'role=администратор',
        'role=caf\u00e9',
        'role=²abcdef',
        'grant_type=password',
        'kind=token',
        'acr=mfa',
    ],
)
def test_a_claim_pair_is_a_lowercase_name_and_a_word(value: str) -> None:
    assert pair(value)


@pytest.mark.parametrize(
    'value',
    [
        '1a=shared',
        '_a=shared',
        'APP_ENV=production',
        'App=production',
        'my-role=admin',
        'роль=admin',
        'passport=shared',
        'keyword=shared',
        'monkey=banana',
        'author=shared',
        'credit=shared',
        'secretary=shared',
        'pwdx=shared',
        'tokens=shared',
        'loginname=shared',
        'login=letmein',
        'role=admin2',
        'role=admin--x',
        'role=admin-.x',
        'role=-admin',
        'role=admin-',
        'role=a=bcdef',
        'role=a b',
        'role=admin readers',
        'role=cafe\u0301',
        'user=alice@example.com',
        'username=Xy7!pw12',
        'scope=read/write',
        'role="admin"',
        'role=',
        '(plc=shared)',
        'plc=shared,',
        'role=admin/readers',
        'tenant=<name>',
        'plc',
        '',
    ],
)
def test_other_values_are_no_claim_pair(value: str) -> None:
    assert not pair(value)


def test_a_claim_pair_is_read_in_its_range_alone() -> None:
    text = 'the claim plc=shared is set'

    assert is_claim_pair(text, 10, 20)
    assert not is_claim_pair(text, 0, len(text))


def test_a_claim_pair_has_no_length_bound() -> None:
    value = 'role=' + 'a' * 215

    assert len(value) == 220
    assert pair(value)


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('a=' * (MEGABYTE // 2), False),
        ('a=' + 'ab-' * (MEGABYTE // 3), False),
        ('a=' + 'a-' * (MEGABYTE // 2), False),
        ('a=' + 'a-' * (MEGABYTE // 2) + 'a', True),
        ('a' * MEGABYTE, False),
    ],
)
def test_a_claim_pair_returns_on_a_megabyte_of_repetition(text: str, expected: bool) -> None:
    assert is_claim_pair(text, 0, len(text)) is expected


# The forms of a stage


def test_the_label_words_are_the_one_word_forms_case_folded() -> None:
    forms = WrittenForms.of(NamingWords(kinds={'password': ['Paßwort', 'api key']}))

    assert forms.label_words == frozenset({'passwort'})
    assert forms.is_form('Neues Paßwort', 0, len('Neues Paßwort'))
    assert forms.is_form('NEUES PASSWORT', 0, len('NEUES PASSWORT'))


def test_the_builtin_label_words_hold_the_one_word_builtin_forms() -> None:
    assert {'password', 'secret', 'token', 'пароль'} <= BUILTIN_WORDS
    assert all(' ' not in word for word in BUILTIN_WORDS)


@pytest.mark.parametrize(
    ('settings', 'message'),
    [
        ({'min_label_words': 0}, 'min_label_words must be at least 1'),
        ({'max_label_words': 1}, 'max_label_words must be at least min_label_words'),
        ({'min_label_words': 4, 'max_label_words': 3}, 'max_label_words must be at least min_label_words'),
        ({'max_form_length': -1}, 'max_form_length must be at least 0'),
    ],
)
def test_out_of_range_bounds_are_configuration_errors(settings: dict[str, int], message: str) -> None:
    with pytest.raises(ConfigurationError, match=message):
        WrittenForms.of(NamingWords.builtin(), **settings)


def test_the_floors_of_the_bounds_are_accepted() -> None:
    words = NamingWords.builtin()

    assert WrittenForms.of(words, min_label_words=1).is_form('password', 0, 8)
    assert WrittenForms.of(words, min_label_words=3, max_label_words=3).is_form('Enter new password', 0, 18)
    off = WrittenForms.of(words, max_form_length=0)
    for value in ('user:{id}:lock', 'Enter new password', '(List<String>)', 'secret/data/app#field'):
        assert not off.is_form(value, 0, len(value))


def test_a_store_location_is_a_form_of_the_stage() -> None:
    value = 'secret/data/app#field'

    assert builtin_written_forms().is_form(value, 0, len(value))
    assert not WrittenForms.of(NamingWords.builtin(), max_form_length=0).is_form(value, 0, len(value))


def test_the_builtin_forms_are_built_once() -> None:
    assert builtin_written_forms() is builtin_written_forms()
    assert builtin_written_forms() == WrittenForms.of(NamingWords.builtin())


# The shared value-shape test


@pytest.mark.parametrize('value', ['user:{id}:lock', 'Enter new password', '(List<String>)', 'secret/data/app#field'])
def test_the_value_shape_test_rejects_each_form(value: str) -> None:
    text = f'k={value}'
    start, end = 2, len(text)
    off = WrittenForms.of(NamingWords.builtin(), max_form_length=0)

    assert not has_value_shape(text, start, end, min_length=1, forms=builtin_written_forms(), inert=DEFAULT_INERT_VALUES)
    assert not TextView(text).is_value_shaped(start, end, min_length=1, forms=builtin_written_forms())
    assert has_value_shape(text, start, end, min_length=1, forms=off, inert=DEFAULT_INERT_VALUES)
    assert TextView(text).is_value_shaped(start, end, min_length=1, forms=off)


def test_the_value_shape_test_rejects_a_claim_pair_whatever_the_form_bound() -> None:
    text = 'k=plc=shared'
    start, end = 2, len(text)
    off = WrittenForms.of(NamingWords.builtin(), max_form_length=0)

    assert not builtin_written_forms().is_form(text, start, end)
    for forms in (builtin_written_forms(), off):
        assert not has_value_shape(text, start, end, min_length=1, forms=forms, inert=DEFAULT_INERT_VALUES)
        assert not TextView(text).is_value_shaped(start, end, min_length=1, forms=forms)


def test_the_value_shape_test_passes_a_pair_with_a_digit_in_its_value() -> None:
    text = 'k=role=admin2'
    start, end = 2, len(text)

    assert has_value_shape(text, start, end, min_length=1, forms=builtin_written_forms(), inert=DEFAULT_INERT_VALUES)
    assert TextView(text).is_value_shaped(start, end, min_length=1, forms=builtin_written_forms())

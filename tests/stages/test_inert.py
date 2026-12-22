"""Tests of the inert-value test that the built-in deterministic stages share."""

import tomllib
from importlib.resources import files

import pytest

from secret_redactor.stages._inert import is_filler
from secret_redactor.stages._inert import is_inert


def test_inert_values_ship_as_package_data() -> None:
    data = tomllib.loads((files('secret_redactor') / 'data' / 'inert_values.toml').read_text(encoding='utf-8'))

    patterns = [*data['patterns'], *data['filler_patterns'], *data['spaced_patterns'], *data['substitution_patterns']]

    assert set(data) == {'words', 'patterns', 'filler_patterns', 'spaced_patterns', 'substitution_patterns'}
    assert all(isinstance(word, str) for word in data['words'])
    assert all(isinstance(pattern, str) for pattern in patterns)


RECOGNIZED = (
    '',
    '***',
    '*',
    'x',
    'xxxx',
    'XXXX',
    '...',
    '<password>',
    '<your api key>',
    '<db-pass.1>',
    '${DB_PASSWORD}',
    '${DB_PASSWORD:-default}',
    '$VAR',
    '$db_password_2',
    '{{password}}',
    '{{ secrets.DB_PASSWORD }}',
    '${{ secrets.DB_PASSWORD }}',
    '${{secrets.DB_PASSWORD}}',
    '%s',
    '%(password)s',
    '{.data.password}',
    '{.data.postgresql-password}',
    '{.items[0].metadata.name}',
    '{.items[*].data.API_TOKEN}',
    '{.data.\\.dockerconfigjson}',
    '{.Pa55w0rdx9}',
    "os.environ['DB_PASSWORD']",
    'os.environ[KEY]',
    'changeme',
    'ChangeMe',
    'example',
    'null',
    'NULL',
    'none',
    'None',
    'true',
    'True',
    'false',
    'FALSE',
)
"""Inert values of every form but filler."""


@pytest.mark.parametrize('value', RECOGNIZED)
def test_inert_values_are_recognized(value: str) -> None:
    assert is_inert(value)


@pytest.mark.parametrize(
    'value',
    [
        'xx1',
        '**a',
        '....',
        '<Xy7#mQ2!>',
        '<a<b>',
        '${a}b',
        '$1abc',
        '{{a}}b',
        '$${{a}}',
        '${{a}}b',
        '%d',
        '%(a)d',
        '{password}',
        '{.a!}',
        '{.a b}',
        '{.a}b',
        '{.a}{.b}',
        '{.data.password',
        '{data.password}',
        '{.Pa55w0rd!x9}',
        'os.environ',
        'changeme1',
        'examples',
        'nullable',
        'truest',
        'Xy7#mQ2!vL9p',
    ],
)
def test_other_values_are_not_inert(value: str) -> None:
    assert not is_inert(value)


LONGEST_MAKE_NAME = 'A' * 64
"""The longest name a reference nested in a command substitution may have."""


@pytest.mark.parametrize(
    'value',
    [
        '[REDACTED]',
        '[MASKED]',
        '[FILTERED]',
        '[hidden]',
        '[password]',
        '[пароль]',
        '[x]',
        '[Ab.Cd-Ef_Gh]',
        '%DB_PASSWORD%',
        '%PGPASSWORD%',
        '%A%',
        '%_1%',
        '$$DB_PASSWORD',
        '$$A',
        '$$_',
        '$${x}',
        '$${DB_PASSWORD:-changeme}',
        '$${}',
        '$$(cat /run/secrets/db_password)',
        '$$(a b)',
        '$(CONFIG_DIR)/keys/app.pem',
        '${CERT_DIR}/tls.key',
        '$HOME/.ssh/id_ed25519',
        '$(A)/x',
        '$A/x/',
        '$HOME/' + 'папка' + '/id_ed25519',
        '$(abspath $(BUILD_DIR)/release.key)',
        '$(echo $(A))',
        '$(a $(B) $(C))',
        f'$(shell cat $({LONGEST_MAKE_NAME}))',
        '$$(cat $(KEY_FILE))',
    ],
)
def test_stand_in_forms_are_inert(value: str) -> None:
    assert is_inert(value)


@pytest.mark.parametrize(
    'value',
    [
        '[hunter2]',
        '[Passw0rd]',
        '[Kq7$vT9!pL]',
        '[a b]',
        '[REDACTED FOR PRIVACY]',
        '[a--b]',
        '[ab..cd]',
        '[_a]',
        '[a-]',
        '[ab.]',
        '[[REDACTED]]',
        '[]',
        '[redacted password 1]',
        '%1A%',
        '%A B%',
        '%DB-PASS%',
        '%%',
        '%DB_PASS:~0,8%',
        '!DB_PASS!',
        '100%secure',
        'Kq7%vT9pL%',
        '%APPDATA%\\app\\secret.key',
        '$$$DB_PASSWORD',
        'Pa$$word',
        'Kq7$$vT9pLm2',
        '$$((1+2))',
        '$$(echo $(cat f))',
        '$${{a}}',
        '$$HOME/.ssh/id_ed25519',
        '$${CERT_DIR}/tls.key',
        '$$(CONFIG_DIR)/keys/app.pem',
        '$A/',
        '${A}/x//y',
        '$HOME//x',
        '$HOME/x$y',
        '$(CONFIG_DIR)/keys/$(ENV).pem',
        '${CERT_DIR:-/etc/ssl}/tls.key',
        '$(VAR)Kq7vT9pLm2',
        '$(a-b)/x',
        '${1}/x',
        '$(echo $(cat f))',
        '$(echo $(A B))',
        '$(a $($(B)))',
        '$((1+2))',
        f'$(shell cat $({LONGEST_MAKE_NAME}A))',
    ],
)
def test_values_near_the_stand_in_forms_are_not_inert(value: str) -> None:
    assert not is_inert(value)


@pytest.mark.parametrize('value', ['[' + 'A' * 16 + ']', '%' + 'A' * 16 + '%', '$$' + 'A' * 16])
def test_a_run_of_one_letter_in_a_stand_in_form_is_inert_and_no_filler(value: str) -> None:
    assert is_inert(value)
    assert not is_filler(value)


def test_inert_test_reads_only_the_given_range() -> None:
    text = 'k=changeme;more'

    assert is_inert(text, 2, 10)
    assert not is_inert(text, 2, 11)
    assert not is_inert(text)


def uuid_of(*groups: str) -> str:
    return '-'.join(groups)


def uuid_repeating(character: str) -> str:
    return uuid_of(*(character * length for length in (8, 4, 4, 4, 12)))


OUTSIDE_ASCII = ('\u212a', '\u017f', '\u0131', '\u0130')
"""The Kelvin sign, the long s, the dotless i and the capital I with a dot.

Case-insensitive matching takes them for the ASCII letters `k`, `s` and `i`."""


@pytest.mark.parametrize(
    'value',
    [
        '0' * 16,
        'a' * 16,
        'A' * 24,
        'x' * 16,
        'test_' + '0' * 16,
        'abcdefghij_' + '0' * 16,
        'a_b_c_' + '0' * 16,
        'Te_' + '0' * 16,
        'test.' + '0' * 16,
        'test-' + '0' * 16,
        uuid_repeating('0'),
        uuid_repeating('1'),
        uuid_repeating('f'),
        uuid_repeating('F'),
        uuid_repeating('a'),
        'f' * 32,
        'F' * 32,
    ],
)
def test_filler_is_inert(value: str) -> None:
    assert is_filler(value)
    assert is_inert(value)


@pytest.mark.parametrize(
    'value',
    [
        '0' * 15,
        'A' * 15 + 'a',
        'aA' * 8,
        'abcdefghijk_' + '0' * 16,
        'a_b_c_d_' + '0' * 16,
        '1a_' + '0' * 16,
        'a@b_' + '0' * 16,
        '_' + '0' * 16,
        'test__' + '0' * 16,
        'Summer2024-' + '1' * 16,
        'q7Rm2Kx9pL4wZ8vN_' + '0' * 16,
        'AK' + 'IA' + 'X' * 16,
        *(character * 16 for character in OUTSIDE_ASCII),
        *(character + '_' + '0' * 16 for character in OUTSIDE_ASCII),
        uuid_of('0' * 8, '0' * 4, '0' * 4, '0' * 4, '0' * 11 + 'f'),
        uuid_of('f' * 8, 'f' * 4, 'f' * 4, 'f' * 4, 'f' * 11 + 'F'),
        uuid_of('f' * 8, 'F' * 4, 'F' * 4, 'F' * 4, 'F' * 12),
        uuid_repeating('g'),
        uuid_of('f' * 8, 'f' * 4, 'f' * 4, 'f' * 4, 'f' * 11),
    ],
)
def test_values_near_filler_are_neither_filler_nor_inert(value: str) -> None:
    assert not is_filler(value)
    assert not is_inert(value)


@pytest.mark.parametrize('value', [*RECOGNIZED, 'x' * 15, '*' * 16])
def test_the_other_inert_values_are_no_filler(value: str) -> None:
    assert is_inert(value)
    assert not is_filler(value)


def test_the_filler_test_reads_only_the_given_range() -> None:
    run = '0' * 16
    text = f'k={run};more'

    assert is_filler(text, 2, 18)
    assert is_inert(text, 2, 18)
    assert not is_filler(text, 2, 19)
    assert not is_filler(text)
    assert is_filler(run)

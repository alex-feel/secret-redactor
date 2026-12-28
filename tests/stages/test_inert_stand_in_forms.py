"""Tests of the stand-in forms the inert-value test takes for no secret: bracketed words, batch and doubled-dollar
variables, and paths that start at a variable or a command substitution.
"""

import pytest

from secret_redactor.stages._inert import DEFAULT_INERT_VALUES
from secret_redactor.stages._inert import is_filler

is_inert = DEFAULT_INERT_VALUES.is_inert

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
        '$$HOME/.ssh/id_ed25519',
        '$${CERT_DIR}/tls.key',
        '$$(CONFIG_DIR)/keys/app.pem',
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
        '100%secure',
        'Kq7%vT9pL%',
        '%APPDATA%\\app\\secret.key',
        '$$$DB_PASSWORD',
        'Pa$$word',
        'Kq7$$vT9pLm2',
        '$$((1+2))',
        '$$(echo $(cat f))',
        '$${{a}}',
        '$$$HOME/x',
        '$$HOME/',
        '$$HOME//x',
        '$${CERT_DIR:-/etc/ssl}/tls.key',
        '$$(CONFIG_DIR)/keys/$(ENV).pem',
        '$$1/x',
        '$$HOME/x$y',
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

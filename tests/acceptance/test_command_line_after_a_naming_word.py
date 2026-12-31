"""Acceptance tests of how the default rules read a shell command line after a naming word, through the public API.

Documentation and chat ask for a command right after a command name that is also a naming word, as
`pwd` and `passwd` are, and settings assign commands to secret-named names. A value that is a
command word followed by options, paths and a number right after an option is no secret, so it comes
back as written, while a lowercase HTTP method before paths alone and every credential position
keep their reading. Every hex key, uuid and password is built from parts at run time.
"""

from pathlib import Path

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.stages.allowlist_marks import marked

HEX = 'a3f9c0d1e2b45a6f7c8d9e0f1a2b3c4d' + '5e6f7a8b9c0d1e2fa3b4c5d6e7f8a9b0'
"""Sixty-four made-up lowercase hex digits, from which keys of each length are cut."""
HEX32 = HEX[:32]
HEX40 = HEX[:40]
HEX64 = HEX[:64]
UUID = 'd3b0c442' + '-98fc-1c14-' + '9afb-f4c8996fb924'
"""A made-up uuid that opens with a letter."""
PASSWORD = 'Summer' + '2024x!'
"""A made-up password that the rules replace after a naming word."""
LONG_PASSWORD = 'Hunterpass' + '9x'
"""A made-up password of letters and digits for a long option."""
PIN = 'hunter' + '2024x'
"""A made-up value for an option whose name names no secret, or names one by a pair word."""
NEXT_TOKEN = 'Xk9mPq2' + 'vL7wQ9'
"""A made-up random value for an option and for a later code span."""

REPORTED = [
    'Выполни в контейнере `pwd` и `du -sh /data /backup` и покажи вывод.',
    'Run `pwd` and `ls -la /var/log /opt` in the container and show the output.',
    'Сначала `pwd`, потом `df -h / /tmp /workspace`.',
    'Выполни в контейнере pwd и `du -sh /data /backup` и покажи вывод.',
]
"""A command in a code span after the command name `pwd`, in Russian and in English, and once with a bare `pwd`."""

Finding = tuple[str, str]


def run(text: str, redactor: Redactor | None = None) -> tuple[str, list[Finding]]:
    """Redact the text and assert that a second call changes nothing.

    Returns:
        The output and the findings, each finding as its text and its kind.
    """
    redactor = redactor or Redactor(default_rules())
    redaction = redactor.redact_with_findings(text)
    assert redactor.redact(redaction.text) == redaction.text
    return redaction.text, [(text[f.start : f.end], f.kind) for f in redaction.findings]


@pytest.mark.parametrize(
    'text',
    [
        *REPORTED,
        'Run `passwd` and then `tail -n 50 /var/log/auth.log`.',
        'The secret store: `du --max-depth=1 /srv/vault`.',
        'DB_PWD="du -sh /data /backup"',
        '{"db_password": "tail -n 50 /var/log/app.log"}',
        'token: "ls -la ./build"',
        'Check `pwd` and then `cat ~/.bashrc`.',
        'secret: `cd ../build`',
        'API_TOKEN="ls /home /root"',
        'secret: `get -v /api/v1/widgets`',
        'secret: `getent /etc/hosts`',
        'Run `pwd` and `fetch /api/v1/widgets` now.',
        f'Run `pwd` and `du -sh /data` then `{NEXT_TOKEN}`',
        'Run `pwd` and `ls -la .` now.',
        'Run `passwd` and `ls -la ~`.',
        'Check `pwd` and `du -sh . /tmp`.',
        'secret: `cp -r . /backup`',
        'DB_PWD="ls -la .."',
        'token: `rsync -av . /mnt/backup`',
        'Сначала `pwd`, потом `ls -la .`.',
        'Run `pwd` and `ls . /tmp` now.',
        'Run `pwd` and `tail -n 20 . /var/log` now.',
        'secret: `get -v . /api/v1/widgets`',
    ],
)
def test_a_command_line_after_a_naming_word_or_under_a_secret_name_comes_back_as_written(text: str) -> None:
    assert run(text) == (text, [])


@pytest.mark.parametrize(
    'text',
    [
        'secret: `GET /api/v1/widgets`',
        'password: --force',
        'token: `POST /api/v1/items`',
        'password: `/etc/app/secret.conf`',
        'Enter the "Database password" field.',
        'password: blue -moon /rising',
    ],
)
def test_a_value_left_as_written_before_stays_as_written(text: str) -> None:
    assert run(text) == (text, [])


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('secret: `get /api/v1/widgets`', [('get /api/v1/widgets', Kind.SECRET)]),
        ('token: "put /users/reset /users/confirm"', [('put /users/reset /users/confirm', Kind.TOKEN)]),
        ('API_TOKEN="delete /v1/sessions/current"', [('delete /v1/sessions/current', Kind.TOKEN)]),
        ('secret: `kill -9 1234`', [('kill -9 1234', Kind.SECRET)]),
        ('secret: `git status --short`', [('git status --short', Kind.SECRET)]),
        ('secret: `ls -la | grep conf`', [('ls -la | grep conf', Kind.SECRET)]),
        ('secret: `Cat ~/.bashrc`', [('Cat ~/.bashrc', Kind.SECRET)]),
        ('secret: `make build -j8`', [('make build -j8', Kind.SECRET)]),
        ('secret: `ls  -la /var/log`', [('ls  -la /var/log', Kind.SECRET)]),
        ('secret: `cat $HOME/.netrc`', [('cat $HOME/.netrc', Kind.SECRET)]),
        ('secret: `cat src/main.py`', [('cat src/main.py', Kind.SECRET)]),
        ('secret: `ls -1 /tmp`', [('ls -1 /tmp', Kind.SECRET)]),
        (f'password: `{PASSWORD}`', [(PASSWORD, Kind.PASSWORD)]),
        (f'pwd: {PASSWORD}', [(PASSWORD, Kind.PASSWORD)]),
        ('password: `mysql -u root -pHunter2xQ`', [('mysql -u root -pHunter2xQ', Kind.PASSWORD)]),
        ('password: `correct horse battery staple`', [('correct horse battery staple', Kind.PASSWORD)]),
        ('passphrase: `Forest -moon /Ridge`', [('Forest -moon /Ridge', Kind.PASSWORD)]),
        (f'token: "{HEX32}"', [(HEX32, Kind.TOKEN)]),
        ('password: `hello .`', [('hello .', Kind.PASSWORD)]),
        ('password: "summer ~"', [('summer ~', Kind.PASSWORD)]),
        ('Run `pwd` and `nautilus .` now.', [('nautilus .', Kind.PASSWORD)]),
        ('secret: `xdg-open ..`', [('xdg-open ..', Kind.SECRET)]),
        ('password: "winter . .."', [('winter . ..', Kind.PASSWORD)]),
        ('passphrase: `blue .. moon`', [('blue .. moon', Kind.PASSWORD)]),
        ('secret: `ls -la ...`', [('ls -la ...', Kind.SECRET)]),
        ('secret: `ls -la .env`', [('ls -la .env', Kind.SECRET)]),
        ('secret: `ls -la ~user`', [('ls -la ~user', Kind.SECRET)]),
        ('secret: `get . /api/v1/widgets`', [('get . /api/v1/widgets', Kind.SECRET)]),
        ('secret: `ls -la . 5`', [('ls -la . 5', Kind.SECRET)]),
    ],
)
def test_a_value_that_is_no_command_line_keeps_its_finding(text: str, expected: list[Finding]) -> None:
    assert run(text)[1] == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('password="du -sh /data /backup"', 'password="[redacted password 1]"'),
        ('PWD="du -sh /data /backup"', 'PWD="[redacted password 1]"'),
        ('secret: `find . -name x`', 'secret: `[redacted secret 1]`'),
    ],
    ids=['credential position', 'credential position in capitals', 'lone dot after find'],
)
def test_a_credential_position_or_a_command_with_a_part_that_is_no_path_stays_replaced(text: str, expected: str) -> None:
    assert run(text)[0] == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (
            f'password: `mysql --password={LONG_PASSWORD} --host=/db`',
            'password: `mysql --password=[redacted password 1] --host=/db`',
        ),
        (
            f'DB_PASSWORD="mysql --password={LONG_PASSWORD} --host=/db"',
            'DB_PASSWORD="mysql --password=[redacted password 1] --host=/db"',
        ),
        (f'token: "deploy --auth={PIN} /srv/app"', 'token: "deploy --auth=[redacted secret 1] /srv/app"'),
        (f'token: `aws --next-token={NEXT_TOKEN} /x`', 'token: `aws --next-token=[redacted token 1] /x`'),
    ],
    ids=['glued password option', 'glued password option under a secret name', 'pair word option', 'token option'],
)
def test_inside_a_freed_command_only_the_value_of_a_credential_option_is_replaced(text: str, expected: str) -> None:
    assert run(text)[0] == expected


@pytest.mark.parametrize(
    'text',
    [
        'password: `blue -moon /rising`',
        'passphrase: `snowfall ~/cabin`',
        f'password: `app --pin={PIN} /srv`',
        'password: `blue -moon .`',
        'passphrase: `snowfall ~ /cabin`',
    ],
    ids=[
        'passphrase with an option and a path',
        'passphrase before a path',
        'value of an option that names no secret',
        'passphrase with an option and a lone dot',
        'passphrase with a lone tilde and a path',
    ],
)
def test_a_secret_of_the_form_of_a_command_line_comes_back_as_written(text: str) -> None:
    """The documented first cost: the rules read such a secret as a command line and leave it to the model."""
    assert run(text) == (text, [])


def stand_in() -> Redactor:
    """Return a redactor whose only step is a stand-in model reporting every key and the uuid, vetoed by the allowlist."""
    values = {key: Kind.TOKEN for key in (HEX32, HEX40, HEX64, UUID)}
    return Redactor([veto(FakeStage('model', values=values), by=Allowlist())])


@pytest.mark.parametrize(
    'text',
    [
        f'Run `pwd` and `{HEX32} /api/v1/users` now.',
        f'пароль: "{UUID} /v1/items"',
        f'The token is "{HEX40} /api/v1/users".',
        f'The token is "{HEX64} /api/v1/users".',
    ],
    ids=['hex key in running text', 'uuid after a naming word that is no assignment name', 'hex key of 40', 'hex key of 64'],
)
def test_a_model_finding_on_a_key_before_a_path_outside_an_assignment_is_dropped(text: str) -> None:
    """The documented second cost: the allowlist marks the key as it marks one that nothing names."""
    assert run(text, stand_in()) == (text, [])


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'token: "{HEX32} /api/v1/users"', 'token: "[redacted token 1] /api/v1/users"'),
        (f'password: "{HEX32} /api/v1/users"', 'password: "[redacted token 1] /api/v1/users"'),
    ],
)
def test_a_model_finding_on_a_key_before_a_path_in_an_assignment_stands(text: str, expected: str) -> None:
    assert run(text, stand_in())[0] == expected


def test_a_uuid_path_inside_a_freed_command_is_marked_as_anywhere_else() -> None:
    text = f'`key` with `du -sh /srv/{UUID}`'

    assert run(text) == (text, [])
    assert marked(text) == [(f'/srv/{UUID}', 'joined uuid')]


@pytest.mark.model
@pytest.mark.parametrize('text', REPORTED)
def test_the_default_pipeline_leaves_a_command_after_pwd_as_written(text: str, model_dir: Path) -> None:
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)
        again = redactor.redact(redaction.text)

    assert redaction.findings == ()
    assert redaction.text == text
    assert again == text

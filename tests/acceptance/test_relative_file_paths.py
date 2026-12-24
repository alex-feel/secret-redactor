"""Acceptance tests of how the default rules read a relative file path under a secret name, driven through the public API."""

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules

GEN = '7/K_x3m8' + 'qrtvw.Q'
"""A generated password of path shape: its pieces mix cases and digits, and its extension is one capital."""
GEN_LOW = '7/K_x3m8' + 'qrtvw.q'
"""The same password with a lowercase extension."""


def redact_twice(text: str) -> str:
    redactor = Redactor(default_rules())
    once = redactor.redact(text)
    assert redactor.redact(once) == once, text
    return once


@pytest.mark.parametrize(
    'text',
    [
        'TOKEN_FILE=keys/sa.json',
        'TOKEN_FILE=config\\token.txt',
        'GOOGLE_APPLICATION_CREDENTIALS=keys/service-account.json',
        'DB_PASSWORD=conf/app.ini',
        'password = conf/app.ini',
        'api_key: config/keys/server.pem',
        'secret_file: "k8s/secrets/db-password.yaml"',
        'SSL_KEY=certs\\client.key',
        'token=x86_64/build/jwt.key',
        'token=alpha/delta/q7z-overrides/settings.json',
        'token: alpha/delta/q7z-overrides/settings.json',
        'token keys/sa.json',
        'the private key keys/deploy.pem',
        'the private key keys/deploy.pem.',
        'the token is in `secrets/token.txt`',
        'see the token `alpha/delta/q7z-overrides/settings.json` now',
        'token <div class="container"> see `docs/setup.md` </div>',
        'creds admin:conf/app.ini',
        'token: (keys/deploy.pem)',
        'copy the key (keys/deploy.pem) here',
        'token: [keys/sa.json].',
        'GITHUB_TOKEN_PATH=k8s/secrets/github_token.txt and GITHUB_TOKEN=k8s/secrets/github_token.txt',
    ],
)
def test_a_relative_file_path_written_as_words_under_a_secret_name_stays_as_written(text: str) -> None:
    assert redact_twice(text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('Prod DB Password - `' + GEN + '`', 'Prod DB Password - `[redacted password 1]`'),
        ('Prod DB Password - `' + GEN_LOW + '`', 'Prod DB Password - `[redacted password 1]`'),
        ('DB_PASSWORD=' + GEN, 'DB_PASSWORD=[redacted password 1]'),
        ('creds: admin / ' + GEN, 'creds: admin / [redacted password 1]'),
    ],
)
def test_a_generated_value_of_path_shape_stays_a_value(text: str, expected: str) -> None:
    """A value whose pieces mix cases and digits stays a value whatever its path shape."""
    assert redact_twice(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected', 'stages'),
    [
        ('password=conf/app.ini', 'password=[redacted password 1]', ('url-credentials',)),
        ('pwd=conf/app.ini', 'pwd=[redacted password 1]', ('url-credentials',)),
        ('tool --password=conf/app.ini run', 'tool --password=[redacted password 1] run', ('url-credentials',)),
        (
            'Server=db.example.com;Password=conf/app.ini;',
            'Server=db.example.com;Password=[redacted password 1];',
            ('url-credentials',),
        ),
        ('X-API-Key: conf/app.ini', 'X-API-Key: [redacted api key 1]', ('auth-headers',)),
    ],
)
def test_a_credential_position_keeps_a_relative_path_replaced_by_its_own_stage(
    text: str, expected: str, stages: tuple[str, ...]
) -> None:
    redaction = Redactor(default_rules()).redact_with_findings(text)

    assert redaction.text == expected
    assert [finding.stages for finding in redaction.findings] == [stages]
    assert redact_twice(text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('https://user:conf/app.ini@example.com/', 'https://user:[redacted password 1]@example.com/'),
        ('password: keys/sa.json, then', 'password: [redacted password 1] then'),
        ('token: keys/sa.json.', 'token: [redacted token 1]'),
        ('token: keys/sa.json. Next one', 'token: [redacted token 1]. Next one'),
        ('api_key=keys/sa.json;', 'api_key=[redacted api key 1]'),
        ('token: [keys/sa.json](keys/sa.json)', 'token: [redacted token 1]'),
        ('token: ((keys/deploy.pem))', 'token: [redacted token 1]'),
        ('token: {keys/deploy.pem}', 'token: [redacted token 1]'),
        ('token: (dir/.env)', 'token: [redacted token 1]'),
        ('token: **keys/sa.json**', 'token: [redacted token 1]'),
        ('api_token=lib/Secrets.R', 'api_token=[redacted token 1]'),
        ('token: dir/.env', 'token: [redacted token 1]'),
        ('token: iOS/GoogleService-Info.plist', 'token: [redacted token 1]'),
        ('secret: src/main/resources/Token.properties', 'secret: [redacted secret 1]'),
        ('secret: docs/3rdparty/keys.json', 'secret: [redacted secret 1]'),
    ],
)
def test_a_relative_path_the_test_does_not_read_as_words_or_with_a_mark_glued_to_it_stays_replaced(
    text: str, expected: str
) -> None:
    """A value read after a separator is judged with the mark its reading keeps, the period that ends its sentence included."""
    assert redact_twice(text) == expected


@pytest.mark.parametrize(
    'text',
    [
        'db password: hunter2/abc.de',
        'api_token: bluesky/ocean.cat',
        'secret = Pa55/w0rd.txt',
        'token: QwErTy/AsDf.gh',
        'password: hunter2/abc.de',
        '"password": "hunter2/abc.de"',
        'creds admin:hunter2/abc.de',
    ],
)
def test_a_password_written_as_words_of_path_shape_is_left_to_the_model(text: str) -> None:
    """A password written as words around a `/` and a dotted ending is left to the model.

    This holds after every secret name and pair word, the names `password` and `pwd` included, except where `password=`
    or `pwd=` is glued to it as a credential position.
    """
    assert redact_twice(text) == text


def test_a_password_of_path_shape_in_a_credential_position_stays_replaced() -> None:
    assert redact_twice('password=hunter2/abc.de') == 'password=[redacted password 1]'

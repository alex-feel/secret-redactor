"""Acceptance tests of a uuid inside a path or joined to plain words, and of a LaunchDarkly key, through the public API.

A path or a name that joins a uuid to plain words, as a log writes an upload, a session log or a temporary file, comes
back as written. A LaunchDarkly SDK key is replaced as an API key. A LaunchDarkly mobile key comes back as written in
prose and code, and is replaced, as any uuid is, under a secret name or after a naming word. A uuid under a secret name,
after a naming word or in a URL credential place stays replaced, and so does an authorization code of uuids joined by
dots. Every uuid is drawn at run time.
"""

import random
import string
import uuid
from pathlib import Path

import pytest

from secret_redactor import Redactor
from secret_redactor.stages import default_rules
from tests.stages.uuid_draws import draw
from tests.stages.uuid_draws import pair
from tests.stages.uuid_draws import scores

SDK = 'sdk' + '-'
MOB = 'mob' + '-'


def excerpt(first: str, second: str) -> str:
    return '\n'.join(
        [
            f'saved to uploads/{first}.png',
            f'rotated /var/log/app/session-{first}.log',
            f'cache C:\\Users\\runner\\AppData\\Local\\Temp\\{first}.tmp',
            f'media at ./recordings/{second}.mp4',
        ]
    )


LOG = excerpt(*draw('log excerpt', lambda u, v: all(scores(line) for line in excerpt(u, v).splitlines())))
"""A log excerpt of four lines whose every path the entropy rule reports when it reads it as any other candidate."""

U, _ = pair('launchdarkly keys')


def redact(redactor: Redactor, text: str) -> str:
    """Return the redacted text, after asserting that a second call gives it back unchanged."""
    redacted = redactor.redact(text)
    assert redactor.redact(redacted) == redacted
    return redacted


def test_a_log_excerpt_of_uuid_paths_comes_back_as_written() -> None:
    assert Redactor(default_rules()).redact_with_findings(LOG).findings == ()
    assert redact(Redactor(default_rules()), LOG) == LOG


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'LD_SDK_KEY={SDK}{U}', 'LD_SDK_KEY=[redacted api key 1]'),
        (f'use {SDK}{U} in the app', 'use [redacted api key 1] in the app'),
        (f'the sdk key is {SDK}{U}', 'the sdk key is [redacted api key 1]'),
    ],
    ids=['sdk key under a name', 'sdk key in prose', 'sdk key after a naming word'],
)
def test_a_launchdarkly_sdk_key_is_replaced_as_an_api_key(text: str, expected: str) -> None:
    assert redact(Redactor(default_rules()), text) == expected


@pytest.mark.parametrize(
    'template',
    ['We ship {k} in the iOS build', 'config("{k}")'],
    ids=['mobile key in prose', 'mobile key in code'],
)
def test_a_launchdarkly_mobile_key_in_prose_or_code_comes_back_as_written(template: str) -> None:
    text = template.format(k=MOB + U)
    assert redact(Redactor(default_rules()), text) == text


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'LD_MOBILE_KEY={MOB}{U}', 'LD_MOBILE_KEY=[redacted secret 1]'),
        (f'the mobile key is {MOB}{U}', 'the mobile key is [redacted secret 1]'),
    ],
    ids=['mobile key under a name', 'mobile key after a naming word'],
)
def test_a_launchdarkly_mobile_key_under_a_name_or_after_a_naming_word_is_replaced(text: str, expected: str) -> None:
    assert redact(Redactor(default_rules()), text) == expected


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'API_KEY={U}', 'API_KEY=[redacted api key 1]'),
        (f'API_KEY=live_{U}', 'API_KEY=[redacted api key 1]'),
        (f'my api key is {U}', 'my api key is [redacted api key 1]'),
        (f'my api key is live_{U}', 'my api key is [redacted api key 1]'),
        (f'https://deploy:{U}@example.com/x', 'https://deploy:[redacted password 1]@example.com/x'),
        (f'https://example.com/hook?token={U}', 'https://example.com/hook?token=[redacted token 1]'),
    ],
)
def test_a_uuid_under_a_secret_name_after_a_naming_word_or_in_a_credential_place_stays_replaced(
    text: str, expected: str
) -> None:
    assert redact(Redactor(default_rules()), text) == expected


def sign_in_log(state: str, session: str, code: str) -> str:
    """Return a debug log line of a web framework's security filter, as it prints a sign-in callback."""
    return (
        '2024-10-14T21:41:50.083-04:00 DEBUG 19256 --- [io-8787-exec-21] o.s.security.web.FilterChainProxy        : '
        f'Securing GET /login/oauth2/code/oidc?state={state}%3D&session_state={session}&code={code}'
    )


def test_an_authorization_code_of_uuids_joined_by_dots_in_a_sign_in_log_is_replaced() -> None:
    """An identity provider writes its authorization code as three uuids joined by dots; the code is replaced."""
    rng = random.Random('sign-in log')
    state = ''.join(rng.choice(string.ascii_letters + string.digits + '-_') for _ in range(43))
    session, first, second, third = (str(uuid.UUID(int=rng.getrandbits(128))) for _ in range(4))
    code = f'{first}.{second}.{third}'
    redacted = redact(Redactor(default_rules()), sign_in_log(state, session, code))
    assert code not in redacted
    assert redacted.endswith('&code=[redacted secret 2]')


def test_a_copy_of_a_named_uuid_inside_a_path_is_replaced_over_the_uuid_alone() -> None:
    text = f'API_KEY={U}\nlater uploads/{U}.png'
    assert redact(Redactor(default_rules()), text) == 'API_KEY=[redacted api key 1]\nlater uploads/[redacted api key 1].png'


@pytest.mark.model
def test_the_default_pipeline_leaves_a_log_excerpt_of_uuid_paths(model_dir: Path) -> None:
    with Redactor.default(model_dir) as redactor:
        assert redact(redactor, LOG) == LOG

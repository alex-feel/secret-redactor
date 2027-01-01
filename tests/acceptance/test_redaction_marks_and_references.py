"""Acceptance tests: another tool's mark with a listed kind, the bare word REDACTED and named references are left."""

import random
from collections.abc import Callable
from collections.abc import Collection
from typing import cast

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import StandIn
from secret_redactor import default_steps
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages import DEFAULT_MARK_KIND_WORDS
from secret_redactor.stages import Allowlist
from secret_redactor.stages import AuthHeaders
from secret_redactor.stages import Entropy
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import LonePasswords
from secret_redactor.stages import PasswordShapes
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

RNG = random.Random(20261225)
VALUE = synth.random_string(RNG, synth.ALNUM, 14)
LOWER = synth.random_string(RNG, 'abcdefghijklmnopqrstuvwxyz', 12)
UPPER = synth.random_string(RNG, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 12)

POSITIONS = {
    'assign': 'PASSWORD={}',
    'yaml': 'secret_key: {}',
    'json': '{{"password": "{}"}}',
    'option': 'deploy --password {} --verbose',
    'sentence': 'Use the password {} for the staging host.',
    'sentence-end': 'The password is {}.',
    'url': 'https://admin:{}@db.example.com/app',
    'bearer': 'Authorization: Bearer {}',
    'conn': 'Server=db.example.com;User Id=app;Password={};',
}
EVERYWHERE = frozenset(POSITIONS)

LEFT_EVERYWHERE = [
    '[REDACTED:password]',
    '[REDACTED:generic-api-key]',
    '[REDACTED:cloud-access-token-id]',
    '[REDACTED:access_token]',
    '[REDACTED:access.token]',
    '[REDACTED:api:key]',
    '[REDACTED:ner:EMAIL]',
    '[REDACTED:EMAIL]',
    '[REDACTED:Access-Token]',
    '<redacted:access-token>',
    '<REDACTED:PASSWORD>',
    '**REDACTED:password**',
    '***REDACTED***',
    '**REDACTED**',
    '**REDACTED****',
    'REDACTED',
    'redacted',
    '%env(DB_PASSWORD)%',
    '%env(default::API_KEY)%',
    '$__env{DB_PASSWORD}',
    '$__file{/etc/secrets/db_password}',
    '$__vault{database:database/creds/grafana:password}',
    '$env:DB_PASSWORD',
    '$Env:DbPassword',
    '$script:ApiKey',
    '$global:Token',
    '$using:Password',
    '$variable:Secret',
]
COSTS_LEFT_EVERYWHERE = [
    '[REDACTED:auth]',
    f'%env(default:{VALUE}:DB_PASSWORD)%',
    f'$env:k{VALUE}',
]
REPLACED_EVERYWHERE = [
    '[REDACTED:cloud-access-token-id-key]',
    '[REDACTED:access--token]',
    '[REDACTED:-token]',
    '[REDACTED:token1]',
    f'[REDACTED:ner:{LOWER}]',
    '*REDACTED:password*',
    '(REDACTED:password)',
    f'[REDACTED:{LOWER}]',
    f'[REDACTED:{UPPER}]',
    '[REDACTED:sha256:9f2c41ab]',
    f'[REDACTED:password]{VALUE}',
    f'{VALUE}[REDACTED:password]',
    f'REDACTED{VALUE}',
    f'{VALUE}REDACTED',
    '%env(DB_PASSWORD',
    f'%env(DB_PASSWORD)%{VALUE}',
    f'{VALUE}%env(DB_PASSWORD)%',
    '%env(DB-PASSWORD)%',
    '$__env{}',
    f'$__env{{DB_PASSWORD}}{VALUE}',
    '$__store{DB_PASSWORD}',
    '$alias:secret',
    '$function:Secret',
    '$c:Secret',
    '$env:1PASSWORD',
    f'$env:DB_PASSWORD;{VALUE}',
    '!1PASSWORD!',
    f"[parameters('adminPassword')]{VALUE}",
]
LEFT_IN = {
    '[REDACTED:]': frozenset({'option', 'sentence', 'sentence-end'}),
    '!DB_PASSWORD!': EVERYWHERE - {'option', 'sentence'},
    f'!k{VALUE}!': EVERYWHERE - {'option', 'sentence'},
    "[parameters('adminPassword')]": frozenset({'json', 'url'}),
    "[variables('dbPassword')]": frozenset({'json', 'url'}),
    '%env(key:database_password:json:file:SECRETS_FILE)%': frozenset({'url'}),
    '$__vault{kv:secret/grafana/smtp:password}': EVERYWHERE - {'sentence-end'},
}

CASES = [
    *((value, EVERYWHERE) for value in LEFT_EVERYWHERE + COSTS_LEFT_EVERYWHERE),
    *((value, frozenset[str]()) for value in REPLACED_EVERYWHERE),
    *LEFT_IN.items(),
]


def redacted(text: str) -> str:
    redactor = Redactor(default_rules())
    first = redactor.redact(text)
    assert redactor.redact(first) == first
    return first


@pytest.mark.parametrize(('value', 'left'), CASES)
def test_each_form_is_left_in_the_positions_the_rule_names(value: str, left: frozenset[str]) -> None:
    for position, form in POSITIONS.items():
        text = form.format(value)
        assert (redacted(text) == text) == (position in left), (position, text)


def test_a_naming_word_inside_a_reference_takes_the_rest_of_it_as_before() -> None:
    vault = 'PASSWORD=$__vault{kv:secret/grafana/smtp:password1}'
    symfony = 'PASSWORD=%env(key:database_password:json:file:SECRETS_FILE)%'

    assert redacted(vault) == 'PASSWORD=$__vault{kv:secret/grafana/smtp:[redacted secret 1]'
    assert redacted(symfony) == 'PASSWORD=%env(key:[redacted secret 1]'


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ("password: <%= ENV['DB_PASSWORD'] %>", None),
        ('password: <%= ENV["DB_PASSWORD"] %>', None),
        ("password: <%= ENV.fetch('DB_PASSWORD') %>", None),
        ("password: <%= ENV.fetch('DB_PASSWORD', nil) %>", None),
        ("password: <%=ENV['DB_PASSWORD']-%>", None),
        ("DB_PASSWORD=<%= ENV['DB_PASSWORD'] %>", None),
        (f"password: <%= ENV['DB_PASSWORD'] || '{VALUE}' %>", None),
        (
            f"password: <%= ENV.fetch('DB_PASSWORD', '{VALUE}') %>",
            f"password: <%= [redacted password 1]'DB_PASSWORD', '{VALUE}') %>",
        ),
        (f"password: <%= '{VALUE}' %>", "password: <%= '[redacted password 1]' %>"),
        ('{"password": "<%= ENV["DB_PASSWORD"] %>"}', '{"password": "[redacted password 1]"DB_PASSWORD"] %>"}'),
        ('deploy --password [REDACTED:password] --verbose', None),
        ('Use the password $env:DB_PASSWORD.', None),
        (f'password [REDACTED:password]: {VALUE}', 'password [REDACTED:password]: [redacted password 1]'),
        (f'password [REDACTED]: {VALUE}', 'password [REDACTED]: [redacted password 1]'),
        (f'password %DB_PASS%: {VALUE}', 'password %DB_PASS%: [redacted password 1]'),
        (f'--password $DB_PASS PGPASSWORD={VALUE}', '--password $DB_PASS PGPASSWORD=[redacted password 1]'),
        (f'password $env:USERNAME = {VALUE}', 'password $env:USERNAME = [redacted password 1]'),
        (f'password $env:X api_key={VALUE}', 'password $env:X api_key=[redacted api key 1]'),
        (f'password ***: {VALUE}', 'password ***: [redacted password 1]'),
        (f'password ****= {VALUE}', 'password ****= [redacted password 1]'),
        (f'password xxx: {VALUE}', 'password xxx: [redacted password 1]'),
        (f'password ********: {VALUE}', 'password ********: [redacted password 1]'),
        (
            f'Use the password ${{DB_PASSWORD:-{VALUE}}} here.',
            'Use the password ${DB_PASSWORD:[redacted password 1] here.',
        ),
    ],
)
def test_the_reader_after_a_naming_word_reads_past_a_stand_in(text: str, expected: str | None) -> None:
    assert redacted(text) == (text if expected is None else expected)


def test_an_empty_setting_replaces_every_mark_with_a_kind() -> None:
    redactor = Redactor(default_rules(mark_kind_words=()), mark_kind_words=())

    assert redactor.redact('PASSWORD=[REDACTED:password]') == 'PASSWORD=[redacted password 1]'
    assert redactor.redact('PASSWORD=**REDACTED**') == 'PASSWORD=**REDACTED**'


def test_a_deployment_adds_its_own_tool_words() -> None:
    words = DEFAULT_MARK_KIND_WORDS | {'mytool'}
    redactor = Redactor(default_rules(mark_kind_words=words), mark_kind_words=words)

    assert redactor.redact('PASSWORD=[REDACTED:mytool]') == 'PASSWORD=[REDACTED:mytool]'
    assert Redactor(default_rules()).redact('PASSWORD=[REDACTED:mytool]') == 'PASSWORD=[redacted password 1]'


def test_a_finding_inside_a_mark_glued_to_a_clients_p_grows_by_the_redactors_tool_words() -> None:
    """A mark the redactor's words make inert is no password glued to `-p`, so the finding grows over the flag too."""
    text = 'mysql -u app -p<redacted:mytool> shop'
    start = text.index('mytool')
    model = FakeStage('model', spans=[Span(start, start + len('mytool'), Kind.SECRET)])
    words = DEFAULT_MARK_KIND_WORDS | {'mytool'}

    assert Redactor([widen(model)]).redact(text) == 'mysql -u app -p[redacted secret 1] shop'
    assert Redactor([widen(model)], mark_kind_words=words).redact(text) == 'mysql -u app [redacted secret 1] shop'


def test_a_redactor_refuses_stages_whose_mark_kinds_differ_from_its_own() -> None:
    with pytest.raises(ConfigurationError, match='mark kinds'):
        Redactor(default_rules(mark_kind_words=()))
    with pytest.raises(ConfigurationError, match='mark kinds'):
        Redactor([veto(widen(StandIn(FakeStage('model'))), by=Allowlist(mark_kind_words=())), *default_rules()])


@pytest.mark.parametrize('given', ['token', 5, [''], ['api-key'], [1]], ids=['string', 'number', 'empty', 'dash', 'no-string'])
def test_a_malformed_setting_is_refused_at_every_entry_point(given: object) -> None:
    words = cast(Collection[str], given)
    builders: list[Callable[[], object]] = [
        lambda: Redactor(default_rules(), mark_kind_words=words),
        lambda: default_rules(mark_kind_words=words),
        lambda: default_steps(FakeStage('model'), mark_kind_words=words),
        *(
            (lambda stage_type=stage_type: stage_type(mark_kind_words=words))
            for stage_type in (
                TokenShapes,
                UrlCredentials,
                AuthHeaders,
                KeyValues,
                Keywords,
                Entropy,
                LonePasswords,
                PasswordShapes,
                Allowlist,
            )
        ),
    ]
    for build in builders:
        with pytest.raises(ConfigurationError, match='mark_kind_words'):
            build()


def test_the_default_builders_agree_with_the_redactor() -> None:
    assert Redactor(default_rules()).redact('x') == 'x'
    assert Redactor(default_steps(FakeStage('model'))).redact('x') == 'x'
    words = ['mytool']
    assert Redactor(default_steps(FakeStage('model'), mark_kind_words=words), mark_kind_words=words).redact('x') == 'x'

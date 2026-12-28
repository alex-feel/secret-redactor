"""Tests of the named secret references of shells, deployment templates and configuration formats that the inert-value
test takes for no secret.
"""

import pytest

from secret_redactor.stages._inert import DEFAULT_INERT_VALUES

is_inert = DEFAULT_INERT_VALUES.is_inert


@pytest.mark.parametrize(
    'value',
    [
        '$env:DB_PASSWORD',
        '$Env:DbPassword',
        '$script:ApiKey',
        '$global:Token',
        '$local:Token',
        '$private:Token',
        '$using:Password',
        '$workflow:Password',
        '$variable:Secret',
        '$env:_x1',
        '!DB_PASSWORD!',
        '!DB_PASS!',
        '!_x1!',
        "[parameters('adminPassword')]",
        "[variables('dbPassword')]",
        "[parameters('admin.Password-1')]",
        '%env(DB_PASSWORD)%',
        '%env(default::API_KEY)%',
        '%env(key:database_password:json:file:SECRETS_FILE)%',
        '$__env{DB_PASSWORD}',
        '$__file{/etc/secrets/db_password}',
        '$__vault{database:database/creds/grafana:password}',
        "<%= ENV['DB_PASSWORD'] %>",
        '<%= ENV["DB_PASSWORD"] %>',
        "<%= ENV.fetch('DB_PASSWORD') %>",
        "<%= ENV.fetch('DB_PASSWORD', nil) %>",
        "<%=ENV['DB_PASSWORD']-%>",
    ],
)
def test_named_secret_references_are_inert(value: str) -> None:
    assert is_inert(value)


@pytest.mark.parametrize(
    'value',
    [
        '$alias:secret',
        '$function:Secret',
        '$c:Secret',
        '$env:1PASSWORD',
        '$env:DB-PASSWORD',
        '$env:DB_PASSWORD;x',
        '$env:',
        '!1PASSWORD!',
        '!DB PASSWORD!',
        '!!',
        '!DB_PASSWORD',
        '[parameters("adminPassword")]',
        "[reference('adminPassword')]",
        "[parameters('1admin')]",
        "[parameters('adminPassword')]x",
        '%env(DB-PASSWORD)%',
        '%env(DB_PASSWORD',
        '%env(DB_PASSWORD:)%',
        '%env()%',
        '$__env{}',
        '$__env{DB PASSWORD}',
        '$__store{DB_PASSWORD}',
        '$__env{DB_PASSWORD}x',
        "<%= ENV.fetch('DB_PASSWORD', 'fallback') %>",
        "<%= ENV['DB_PASSWORD'] || 'fallback' %>",
        "<%= 'literal' %>",
        "<%= ENV['1DB'] %>",
        "<%= ENV['DB_PASSWORD'] %>x",
    ],
)
def test_values_near_the_named_secret_references_are_not_inert(value: str) -> None:
    assert not is_inert(value)

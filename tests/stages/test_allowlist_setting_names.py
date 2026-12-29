"""Tests of the allowlist marking the secret-naming setting name of an XML `key`/`value` attribute pair."""

import random
import string

import pytest

from benchmark import synth
from secret_redactor.stages import Keywords
from tests.stages.allowlist_marks import hex_value
from tests.stages.allowlist_marks import marked

SETTING_NAME = 'setting name'
NAME = 'ClearText' + 'Password'
RANDOM_VALUE = synth.random_string(random.Random(20261222), synth.ALNUM, 20)
LETTERS = synth.random_string(random.Random(8), string.ascii_lowercase, 8)
WITH_DIGIT = synth.random_string(random.Random(3), string.ascii_lowercase, 7) + '4'
LONG_NAME = 'token_' + synth.random_string(random.Random(40), synth.ALNUM, 40)
URL = 'https://login.example.com/oauth2/token'


def kinds_of(text: str, kind: str) -> list[str]:
    return [value for value, found in marked(text) if found == kind]


def keyword_findings(text: str) -> list[str]:
    return [text[span.start : span.end] for span in Keywords().detect(text)]


@pytest.mark.parametrize(
    ('text', 'name'),
    [
        (f'<add key="{NAME}" value="" />', NAME),
        (f'<add key="{NAME}" value="[redacted password 1]" />', NAME),
        (f'<add key="{NAME}" value="feed" />', NAME),
        (f'<add key="{NAME}" value="{RANDOM_VALUE}" />', NAME),
        (f"<add key='{NAME}' value='' />", NAME),
        (f'<add key="{NAME}"\n     value="" />', NAME),
        (f'<setting key="{NAME}" value="" />', NAME),
        (f'<!-- <add key="{NAME}" value="" /> -->', NAME),
        (f'<add key="{NAME.lower()}" value="" />', NAME.lower()),
        (f'<add key="{NAME.upper()}" value="" />', NAME.upper()),
        ('<add key="http_proxy.password" value="" />', 'http_proxy.password'),
        ('<add key="ApiKey" value="" />', 'ApiKey'),
        ('<add key="Token12" value="" />', 'Token12'),
        (f'<add key="token_{LETTERS}" value="true" />', f'token_{LETTERS}'),
    ],
)
def test_a_secret_naming_setting_name_is_one_region_whatever_its_value(text: str, name: str) -> None:
    assert kinds_of(text, SETTING_NAME) == [name]


def test_a_name_with_a_digit_too_short_for_the_keyword_rule_is_marked() -> None:
    text = '<add key="Token12" value="" />'

    assert keyword_findings(text) == []
    assert kinds_of(text, SETTING_NAME) == ['Token12']


def test_a_filler_value_and_a_count_beside_a_marked_name_keep_their_regions() -> None:
    filler = f'<add key="{NAME}" value="{"0" * 16}" />'
    count = f'<add key="{NAME}" value="3/5" />'

    assert kinds_of(filler, SETTING_NAME) == [NAME]
    assert kinds_of(filler, 'filler') == ['0' * 16]
    assert kinds_of(count, SETTING_NAME) == [NAME]
    assert kinds_of(count, 'count') == ['3/5']


def test_a_name_in_a_plain_named_value_is_marked_and_one_in_a_secret_named_value_is_not() -> None:
    plain_named = f'$xml = \'<add key="{NAME}" value="" />\''
    secret_named = f'DB_PASSWORD=\'<add key="{NAME}" value="" />\''

    assert kinds_of(plain_named, SETTING_NAME) == [NAME]
    assert kinds_of(secret_named, SETTING_NAME) == []


@pytest.mark.parametrize(
    'text',
    [
        '<add key="Username" value="" />',
        '<add key="ApplicationName" value="" />',
        '<add key="ApiKeyHeaderName" value="" />',
        f'<add key="{LONG_NAME}" value="true" />',
        f'<add api.key="{NAME}" value="" />',
        f'<add value="" key="{NAME}" />',
        f'<add name="{NAME}" value="" />',
        f'<add key="{NAME}"value="" />',
    ],
)
def test_no_setting_name_is_marked_where_the_name_names_no_secret_or_stands_outside_the_pair(text: str) -> None:
    assert kinds_of(text, SETTING_NAME) == []


def test_a_name_with_a_colon_that_the_keyword_rule_reports_is_not_marked() -> None:
    text = f'<add key="Movies:Service{NAME}" value="" />'

    assert keyword_findings(text) == [f'Movies:Service{NAME}']
    assert kinds_of(text, SETTING_NAME) == []


@pytest.mark.parametrize(
    ('text', 'name'),
    [
        ('<add key="Password1" value="" />', 'Password1'),
        (f'<add key="token_{WITH_DIGIT}" value="true" />', f'token_{WITH_DIGIT}'),
    ],
)
def test_a_name_after_the_first_field_of_a_pair_is_read_by_no_keyword_and_is_marked(text: str, name: str) -> None:
    assert keyword_findings(text) == []
    assert kinds_of(text, SETTING_NAME) == [name]


def test_a_name_after_the_first_field_of_a_pair_is_marked_in_a_token_a_placeholder_borders() -> None:
    text = f'x=[redacted secret 1]key="token_{WITH_DIGIT}" value="true"'

    assert keyword_findings(text) == []
    assert kinds_of(text, SETTING_NAME) == [f'token_{WITH_DIGIT}']
    assert kinds_of(text, 'placeholder') == ['[redacted secret 1]']


def test_a_url_under_a_secret_naming_setting_name_is_not_marked() -> None:
    secret_named = f'<add key="TokenEndpoint" value="{URL}" />'
    plain_named = f'<add key="ApplicationUrl" value="{URL}" />'

    assert kinds_of(secret_named, 'url part') == []
    assert kinds_of(secret_named, SETTING_NAME) == ['TokenEndpoint']
    assert kinds_of(plain_named, 'url part') != []


def test_a_site_verification_pair_is_a_verification_record() -> None:
    value = synth.random_string(random.Random(20), synth.ALNUM, 20)
    text = f'<add key="example-site-verification" value="{value}" />'

    assert kinds_of(text, 'verification record') == [value]


def test_the_other_regions_of_a_text_stay_as_they_are_beside_a_marked_name() -> None:
    lines = [URL, f'see {hex_value(5)} here', 'done 12 of 40']
    text = '\n'.join([f'<add key="{NAME}" value="" />', *lines])
    alone = sorted(found for line in lines for found in marked(line))

    assert {kind for _, kind in alone} == {'url part', 'hex id', 'count'}
    assert sorted(found for found in marked(text) if found[1] != SETTING_NAME) == alone
    assert kinds_of(text, SETTING_NAME) == [NAME]

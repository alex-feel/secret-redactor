"""Tests of how a setting name names a secret or a public verification record."""

import pytest

from secret_redactor import Kind
from secret_redactor.stages import NamingWords
from secret_redactor.stages._setting_names import name_components
from secret_redactor.stages._setting_names import record_minimum
from secret_redactor.stages._setting_names import secret_name_kind


@pytest.mark.parametrize(
    ('name', 'components'),
    [
        ('DB_PASSWORD', ['db', 'password']),
        ('db.password', ['db', 'password']),
        ('api-key', ['api', 'key']),
        ('dbPassword', ['db', 'password']),
        ('APIKey', ['api', 'key']),
        ('clientSecret2', ['client', 'secret', '2']),
    ],
)
def test_names_split_at_separators_and_camel_case(name: str, components: list[str]) -> None:
    assert name_components(name) == components


@pytest.mark.parametrize(
    'name',
    ['PGPASSWORD', 'MYSQLPASSWORD', 'dbpassword', 'rootpassword', 'APP_DBPASSWORD', 'myDbpassword', 'SSHPASS', 'sshpass'],
)
def test_a_component_that_ends_in_password_or_the_word_sshpass_names_a_password(name: str) -> None:
    assert secret_name_kind(NamingWords.builtin(), name) == Kind.PASSWORD


@pytest.mark.parametrize(
    'name',
    ['BYPASS', 'COMPASS', 'NOPASSWD', 'monkey', 'oauth', 'OLDPWD', 'passwordless', 'PASSWORDS'],
)
def test_no_other_naming_word_is_matched_at_the_end_of_a_component(name: str) -> None:
    assert secret_name_kind(NamingWords.builtin(), name) is None


def test_the_glued_reading_takes_the_kind_password_has_in_the_naming_words_given() -> None:
    assert secret_name_kind(NamingWords(identifiers={'secret': ['password']}), 'PGPASSWORD') == Kind.SECRET
    assert secret_name_kind(NamingWords(identifiers={'password': ['pwd']}), 'PGPASSWORD') is None


def test_the_kind_follows_the_naming_words_given() -> None:
    words = NamingWords(identifiers={'password': ['kennwort']})

    assert secret_name_kind(words, 'DB_KENNWORT') == Kind.PASSWORD
    assert secret_name_kind(NamingWords.builtin(), 'DB_KENNWORT') is None
    assert secret_name_kind(words, 'DB_PASSWORD') is None
    assert secret_name_kind(words, 'APP_KEY') == Kind.SECRET


# the names of public verification records


@pytest.mark.parametrize(
    'name',
    [
        'site-verification',
        'example-site-verification',
        'EXAMPLE_SITE_VERIFICATION',
        'exampleSiteVerification',
        'SiteVerification',
        'example.site.verification',
        'acme-domain-verification',
        'acme_domain_verify',
        'acmeDomainVerify',
    ],
)
def test_a_name_ending_in_a_builtin_record_ending_gives_its_minimum(name: str) -> None:
    assert record_minimum(NamingWords.builtin(), name) == 15


@pytest.mark.parametrize(
    'name',
    [
        'site-verification-id',
        'siteverification',
        'verification',
        'token-site-verification',
        'password-site-verification',
        'email-verification',
        'DB_PASSWORD',
        'session',
    ],
)
def test_a_name_that_ends_in_no_record_ending_or_names_a_secret_gives_none(name: str) -> None:
    assert record_minimum(NamingWords.builtin(), name) is None


def test_a_record_ending_of_one_word_matches_every_name_whose_last_component_it_is() -> None:
    words = NamingWords.builtin().merged(NamingWords(records={'verification': 30}))

    assert record_minimum(words, 'email-verification') == 30
    assert record_minimum(words, 'verification') == 30
    assert record_minimum(words, 'token-verification') is None


def test_the_longer_record_ending_decides_when_two_match() -> None:
    longer_first = NamingWords.builtin().merged(NamingWords(records={'verification': 30}))
    shorter_minimum = NamingWords.builtin().merged(NamingWords(records={'verification': 10}))

    assert record_minimum(longer_first, 'example-site-verification') == 15
    assert record_minimum(longer_first, 'email-verification') == 30
    assert record_minimum(shorter_minimum, 'example-site-verification') == 15


@pytest.mark.parametrize('ending', ['site-verification', 'site_verification', 'v2 proof', 'sité verification'])
def test_a_record_ending_no_component_can_equal_matches_no_name(ending: str) -> None:
    words = NamingWords(records={ending: 15})

    assert record_minimum(words, 'example-site-verification') is None
    assert record_minimum(words, 'example-v2-proof') is None


def test_naming_words_without_record_endings_make_no_name_a_record_name() -> None:
    words = NamingWords(identifiers={'password': ['password']})

    assert record_minimum(words, 'example-site-verification') is None
    assert record_minimum(NamingWords(), 'site-verification') is None

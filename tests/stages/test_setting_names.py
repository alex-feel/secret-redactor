"""Tests of how a setting name names a secret or a public verification record."""

import pytest

from secret_redactor import Kind
from secret_redactor.stages import NamingWords
from secret_redactor.stages._setting_names import ends_in_key_word
from secret_redactor.stages._setting_names import name_components
from secret_redactor.stages._setting_names import names_value_alone
from secret_redactor.stages._setting_names import parameter_names_secret
from secret_redactor.stages._setting_names import plain_ending
from secret_redactor.stages._setting_names import record_minimum
from secret_redactor.stages._setting_names import secret_name_kind
from tests.stages.plain_names import BUILTIN
from tests.stages.plain_names import WITHOUT_PLAIN_ENDINGS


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


@pytest.mark.parametrize(
    ('name', 'ending'),
    [
        ('nextPageToken', 'next page token'),
        ('next_page_token', 'next page token'),
        ('NEXT-PAGE-TOKEN', 'next page token'),
        ('NextToken', 'next token'),
        ('jwt_next_token', 'next token'),
        ('refresh_next_token', 'next token'),
        ('site-verification-next-token', 'next token'),
        ('PublicKeyToken', 'public key token'),
        ('publicKeyToken', 'public key token'),
        ('PUBLIC_KEY_TOKEN', 'public key token'),
        ('startPageToken', 'start page token'),
        ('previous_token', 'previous token'),
        ('pagination_token', 'pagination token'),
        ('StartingToken', 'starting token'),
        ('continuationToken', 'continuation token'),
    ],
)
def test_a_name_that_ends_in_a_plain_ending_names_no_secret(name: str, ending: str) -> None:
    assert plain_ending(BUILTIN, name) == ending
    assert secret_name_kind(BUILTIN, name) is None


@pytest.mark.parametrize(
    ('name', 'kind'),
    [
        ('nextPageTokenTtl', Kind.TOKEN),
        ('NEXT_PUBLIC_API_TOKEN', Kind.TOKEN),
        ('page_token', Kind.TOKEN),
        ('pageToken', Kind.TOKEN),
        ('next_token_secret', Kind.SECRET),
        ('nextTokenPassword', Kind.PASSWORD),
    ],
)
def test_a_name_that_ends_in_no_plain_ending_keeps_its_kind(name: str, kind: str) -> None:
    assert plain_ending(BUILTIN, name) is None
    assert secret_name_kind(BUILTIN, name) == kind


def test_a_name_of_one_component_matches_no_plain_ending() -> None:
    assert plain_ending(BUILTIN, 'nextpagetoken') is None


def test_the_longer_plain_ending_decides() -> None:
    words = BUILTIN.merged(NamingWords(plain=['page token', 'assembly public key token']))

    assert plain_ending(words, 'nextPageToken') == 'next page token'
    assert plain_ending(words, 'AssemblyPublicKeyToken') == 'assembly public key token'
    assert plain_ending(words, 'PublicKeyToken') == 'public key token'


def test_a_plain_ending_no_component_can_equal_matches_no_name() -> None:
    words = NamingWords(kinds={'token': ['token']}, plain=['next-token'])

    assert plain_ending(words, 'next-token') is None
    assert plain_ending(words, 'nextToken') is None


def test_a_name_ending_in_a_record_ending_and_a_plain_ending_is_the_name_of_a_record() -> None:
    words = NamingWords(kinds={'token': ['token']}, records={'site token': 12}, plain=['site token'])

    assert record_minimum(words, 'example_site_token') == 12


@pytest.mark.parametrize(
    ('name', 'kind'),
    [
        ('nextPageToken', Kind.TOKEN),
        ('PublicKeyToken', Kind.TOKEN),
        ('DB_PASSWORD', Kind.PASSWORD),
        ('pageSize', None),
        ('page_token', Kind.TOKEN),
    ],
)
def test_naming_words_without_plain_endings_read_every_name_as_before(name: str, kind: str | None) -> None:
    assert plain_ending(WITHOUT_PLAIN_ENDINGS, name) is None
    assert secret_name_kind(WITHOUT_PLAIN_ENDINGS, name) == kind


@pytest.mark.parametrize(('name', 'alone'), [('DB_PASSWORD', True), ('nextPageToken', True), ('pageSize', False)])
def test_a_name_names_its_value_alone_when_it_names_a_secret_or_ends_in_a_plain_ending(name: str, alone: bool) -> None:
    assert names_value_alone(BUILTIN, name) is alone


@pytest.mark.parametrize(('offset', 'names'), [(0, True), (len('Password=x;'), True), (len('Password=x;NextToken=y;'), False)])
def test_a_connection_string_parameter_names_a_secret_or_a_plain_value(offset: int, names: bool) -> None:
    assert parameter_names_secret(BUILTIN, 'Password=x;NextToken=y;Database=z', offset) is names


@pytest.mark.parametrize(
    ('name', 'ends'),
    [
        ('public_key', True),
        ('publicKey', True),
        ('AUTH_PUBLIC_KEY', True),
        ('row-key', True),
        ('object.key', True),
        ('sortKey', True),
        ('publicKeyId', False),
        ('primary_key', False),
        ('api_key', False),
        ('key', False),
        ('publickey', False),
        ('public', False),
        ('key_public', False),
    ],
)
def test_a_name_ends_in_a_key_word_when_its_last_two_components_are_a_key_word_and_key(name: str, ends: bool) -> None:
    assert ends_in_key_word(BUILTIN, name) is ends


def test_the_key_word_ending_reads_the_key_words_of_the_set_given() -> None:
    words = NamingWords(kinds={'secret': ['secret']}, identifiers={'secret': ['key', 'token']}, keys=['shard'])

    assert ends_in_key_word(words, 'shard_key')
    assert not ends_in_key_word(words, 'public_key')

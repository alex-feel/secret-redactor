"""Tests of the stage that finds the value written after a naming word."""

import random
import string
from typing import cast

import pytest
from hypothesis import given
from hypothesis import settings

from benchmark import synth
from secret_redactor import ConfigurationError
from secret_redactor import Kind
from secret_redactor import PlaceholderFormat
from secret_redactor import Redactor
from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords
from secret_redactor.stages import default_rules
from secret_redactor.stages._assignments import assignments
from secret_redactor.stages._naming_values import NamingValues
from secret_redactor.stages._text import TextView
from secret_redactor.stages._written_forms import builtin_written_forms
from tests.stages import russian
from tests.stages.chat_texts import assert_nothing_reported_beside_a_placeholder
from tests.stages.chat_texts import chat_texts
from tests.stages.code_values import TOK
from tests.stages.code_values import WORD

RNG = random.Random(31)
VALUE = synth.make_password(RNG, 14, alphabet=synth.ALNUM + '!#$%&*+-=@^_~')
"""A generated password with no sentence mark or bracket, so it is found whole in every form."""
TAILED = ''.join(['Kq7', 'vR2', 'mZ9', 'xW4', 'tL'])
"""A made-up password with no period, comma, semicolon or guillemet in it."""
OTHER = synth.make_password(RNG, 12, alphabet=synth.ALNUM + '!#$%&*+-=@^_~')
MIXED = 'Nq4$' + 'wSx9'
"""A made-up password of eight mixed characters."""


def found(text: str, stage: Keywords | None = None) -> list[tuple[str, str]]:
    return [(text[span.start : span.end], span.kind) for span in (stage or Keywords()).detect(text)]


# naming words


@pytest.mark.parametrize(
    ('word', 'kind'),
    [
        ('password', Kind.PASSWORD),
        ('Passwords', Kind.PASSWORD),
        ('PASSPHRASE', Kind.PASSWORD),
        ('token', Kind.TOKEN),
        ('access token', Kind.TOKEN),
        ('api key', Kind.API_KEY),
        ('API-Key', Kind.API_KEY),
        ('client secret', Kind.SECRET),
        ('key', Kind.SECRET),
        (russian.PASSWORD, Kind.PASSWORD),
        (russian.PASSWORD_INSTRUMENTAL, Kind.PASSWORD),
        (russian.PASSWORD_GENITIVE, Kind.PASSWORD),
        (russian.TOKEN_GENITIVE, Kind.TOKEN),
        (russian.ACCESS_KEY, Kind.API_KEY),
        (russian.KEY, Kind.SECRET),
        (russian.SECRET, Kind.SECRET),
    ],
)
def test_each_naming_word_gives_its_kind(word: str, kind: Kind) -> None:
    assert found(f'the {word}: {VALUE}') == [(VALUE, kind)]


@pytest.mark.parametrize(
    ('text', 'kind'),
    [
        (f'AP\u0130 KEY: {VALUE}', Kind.API_KEY),
        (f'ap\u0131 key: {VALUE}', Kind.API_KEY),
        (f'pa\u017f\u017fword: {VALUE}', Kind.PASSWORD),
    ],
)
def test_letters_that_case_folding_maps_across_alphabets_still_give_the_kind(text: str, kind: Kind) -> None:
    assert found(text) == [(VALUE, kind)]


@pytest.mark.parametrize(
    'text',
    [
        f'the test passes: {VALUE}',
        f'compass: {VALUE}',
        f'passwordless: {VALUE}',
        f'tokenizer: {VALUE}',
        f'monkey: {VALUE}',
        f'{russian.CONNECTIONS}: {VALUE}',
        f'DB_PASSWORD_HINT: {VALUE}',
    ],
)
def test_naming_words_match_only_as_whole_words(text: str) -> None:
    assert found(text) == []


# the three value forms


@pytest.mark.parametrize(
    'text',
    [
        f'password `{VALUE}`',
        f'password "{VALUE}"',
        f"password '{VALUE}'",
        f'password: {VALUE}',
        f'password:{VALUE}',
        f'password = {VALUE}',
        f'password := {VALUE}',
        f'password:={VALUE}',
        f'password - {VALUE}',
        f'password — {VALUE}',
        f'password: "{VALUE}"',
        f'Password for the staging database: `{VALUE}`',
        f'set the admin password to {VALUE}, then restart',
        f'the password is {VALUE}.',
        f'password {VALUE}',
        f'new password set to {VALUE} today',
        f'{russian.NEW} {russian.PASSWORD} {russian.TO} {russian.SERVER} `{VALUE}`',
        f'{russian.SET} {russian.PASSWORD} {VALUE}, ok',
        f'{russian.PASSWORD} {russian.ON} {VALUE}',
        f'{russian.PASSWORD} {russian.THIS_IS} {VALUE}',
        f'{russian.PASSWORD} — {VALUE}',
    ],
)
def test_quoted_separated_and_unquoted_values_are_found(text: str) -> None:
    assert found(text) == [(VALUE, Kind.PASSWORD)]


def test_an_unquoted_value_must_stand_apart_from_the_naming_word_and_its_connector() -> None:
    assert found(f'password,{VALUE}') == []
    assert found(f'the password is-{VALUE}') == []
    assert found(f'password :{VALUE}') == [(VALUE, Kind.PASSWORD)]
    assert found(f'password for self- {VALUE}') == []


def test_one_trailing_sentence_mark_of_an_unquoted_token_is_stripped() -> None:
    assert found(f'the password is {VALUE}!') == [(VALUE, Kind.PASSWORD)]
    assert found(f'the password is ({VALUE})') == [(f'({VALUE})', Kind.PASSWORD)]
    assert found(f'the password is {VALUE}), see') == [(f'{VALUE})', Kind.PASSWORD)]


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'password: {TAILED}. next', TAILED),
        (f'the password {TAILED}. next', TAILED),
        (f'the password = {TAILED}. next', f'{TAILED}.'),
        (f'{russian.PASSWORD}={TAILED}. next', f'{TAILED}.'),
    ],
)
def test_a_value_after_a_separator_ends_before_a_sentence_tail_unless_assigned_with_equals(text: str, value: str) -> None:
    assert [text[span.start : span.end] for span in Keywords().detect(text)] == [value]


def test_a_trailing_mark_stays_when_the_token_without_it_is_shorter_than_min_length() -> None:
    rng = random.Random(37)
    alphabet = synth.ALNUM + '!#&*+@^~'
    short = synth.make_password(rng, 7, alphabet=alphabet)
    exact = synth.make_password(rng, 8, alphabet=alphabet)
    assert found(f'the password is {short}. next') == [(f'{short}.', Kind.PASSWORD)]
    assert found(f'the password is {exact}. next') == [(exact, Kind.PASSWORD)]
    assert found(f'the password is {short[:6]}. next') == []
    assert found('the password Zr5mQ8x, is unset') == [('Zr5mQ8x,', Kind.PASSWORD)]
    assert found('the password ${NAMES}, is unset') == []


@pytest.mark.parametrize('pair', ['creds admin:{}', 'login admin / {}'])
def test_a_trailing_mark_stays_after_a_pair_password_that_is_shorter_than_min_length_without_it(pair: str) -> None:
    rng = random.Random(41)
    alphabet = synth.ALNUM + '!#&*+^~'
    short = synth.make_password(rng, 7, alphabet=alphabet)
    exact = synth.make_password(rng, 8, alphabet=alphabet)
    assert found(f'{pair.format(short)}, next') == [(f'{short},', Kind.PASSWORD)]
    assert found(f'{pair.format(exact)}, next') == [(exact, Kind.PASSWORD)]


@pytest.mark.parametrize('text', ['(the password is {}). next', '(creds admin:{}). next', '(login admin / {}). next'])
def test_a_closer_before_a_sentence_mark_goes_into_the_finding(text: str) -> None:
    assert found(text.format(VALUE)) == [(f'{VALUE})', Kind.PASSWORD)]


@pytest.mark.parametrize(
    'text',
    [
        'password reset is done',
        f'{russian.PASSWORD} {russian.ADMINISTRATOR} {russian.FOR} {russian.DATABASE}',
        'the password is administrator',
        'the password is /etc/app/secret',
        'the password is --from-file',
        'the password is ${DB_PASSWORD}',
        'the password is changeme',
        'the password is short1',
    ],
)
def test_a_token_after_the_naming_word_that_fails_the_value_shape_test_is_left(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    'text',
    [
        f'{russian.PASSWORD} {russian.CHANGED},',
        'the tokens changed, see the notes',
        'token [optional',
        'token (optional) for the client',
        '**Token value.**',
        '*token* _default_',
        f'{russian.TOKEN} {russian.FOR} Staging:',
        'the password is <redacted>,',
        'rotated the tokens (OPS-1234)',
        'rotated the tokens [OPS-1234]',
        'rotated the tokens OPS-1234.',
        'see [the password reset](https://example.com/reset-v2-page)',
        'see [the token docs](guide.md?mode=preview-v2)',
        'read [api key rotation](docs/keys.md#rotation-v2-stable)',
    ],
)
def test_a_word_a_tracker_key_or_a_link_target_after_the_naming_word_is_no_value(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'kind'),
    [
        (f'rotated the tokens (OPS-1234): `{VALUE}`', Kind.TOKEN),
        (f'token [optional]: `{VALUE}`', Kind.TOKEN),
        (f'**Token value.** `{VALUE}`', Kind.TOKEN),
        (f'{russian.TOKEN} {russian.FOR} Staging: {VALUE}', Kind.TOKEN),
        (f'password reset-flow, the new one: `{VALUE}`', Kind.PASSWORD),
    ],
)
def test_a_token_that_is_no_candidate_does_not_end_the_search(text: str, kind: Kind) -> None:
    assert found(text) == [(VALUE, kind)]


@pytest.mark.parametrize(
    'text',
    [
        'Server=db.example.com;Password=Xy7&pw;rd;',
        'Password=Xy7&pw;rd;',
        'host=db.example.com user=app password=Xy7&pw;rd;',
    ],
)
def test_a_connection_string_value_ends_before_the_final_semicolon(text: str) -> None:
    assert found(text) == [('Xy7&pw;rd', Kind.PASSWORD)]


@pytest.mark.parametrize(
    'text',
    ['Server=db.example.com;Password=changeme;', 'Password=changeme;', 'host=db.example.com password=changeme;'],
)
def test_an_inert_connection_string_value_before_the_final_semicolon_stays_inert(text: str) -> None:
    assert found(text) == []


# the name of an assignment after a naming phrase

NAME_RNG = random.Random(43)
SHORT = synth.random_string(NAME_RNG, string.ascii_letters, 6) + '7'
"""Seven letters and digits: shorter than `min_length`, and as long as it with the `;` behind it."""
NAMED = synth.random_string(NAME_RNG, synth.ALNUM, 11) + '7'
"""Twelve letters and digits, reported with or without the `;` behind them."""
ASSIGNMENT_SEPARATORS = ['=', ': ', ':=', ' := ', ' = ']


@pytest.mark.parametrize('separator', ASSIGNMENT_SEPARATORS)
@pytest.mark.parametrize(
    ('phrase', 'kind'),
    [
        ('access token', Kind.TOKEN),
        ('api key', Kind.API_KEY),
        ('Access Token', Kind.TOKEN),
        ('client secret', Kind.SECRET),
        (russian.ACCESS_KEY, Kind.API_KEY),
    ],
)
def test_after_a_semicolon_a_naming_phrase_reads_as_after_a_space(phrase: str, kind: Kind, separator: str) -> None:
    after_a_space = found(f'abc {phrase}{separator}{SHORT};')

    assert found(f'abc;{phrase}{separator}{SHORT};') == after_a_space == [(f'{SHORT};', kind)]


@pytest.mark.parametrize('separator', ASSIGNMENT_SEPARATORS)
@pytest.mark.parametrize(('word', 'kind'), [('token', Kind.TOKEN), (russian.PASSWORD, Kind.PASSWORD)])
def test_a_name_of_one_word_after_a_semicolon_keeps_its_connection_string_reading(
    word: str, kind: Kind, separator: str
) -> None:
    assert found(f'Server=db.example.com;{word}{separator}{NAMED};') == [(NAMED, kind)]
    assert found(f'abc;{word}{separator}{SHORT};') == []
    assert found(f'abc {word}{separator}{SHORT};') == [(f'{SHORT};', kind)]


def test_a_separator_with_no_word_glued_to_it_names_no_connection_string_parameter() -> None:
    assert found(f'password for the x; = {NAMED};') == [(f'{NAMED};', Kind.PASSWORD)]


def test_a_placeholder_ends_the_name_glued_to_a_separator() -> None:
    form = PlaceholderFormat('<{kind} {n}-')
    text = f'x <token 1-password={NAMED};'
    values = NamingValues(NamingWords.builtin(), max_gap=40, min_length=8, forms=builtin_written_forms()).find(
        TextView(text, form)
    )

    assert [text[value.start : value.end] for value in values] == [NAMED]


@pytest.mark.parametrize(
    'template',
    [
        'Server=db.example.com;User Password={v};',
        ';password={v};',
        'host=db.example.com user password={v};',
        'host=db.example.com password={v};',
        'Server=db.example.com;Pwd={v};',
    ],
)
def test_the_connection_string_password_names_keep_their_reading(template: str) -> None:
    assert found(template.format(v=NAMED)) == [(NAMED, Kind.PASSWORD)]


@pytest.mark.parametrize('lead', [';', ' '])
@pytest.mark.parametrize('separator', ['=', ': ', ':=', ' := '])
@pytest.mark.parametrize(
    ('phrase', 'name'),
    [
        ('access token', 'token'),
        ('token', 'token'),
        ('api key', 'key'),
        ('password', 'password'),
        ('db-token', 'db-token'),
        ('db.password', 'db.password'),
        ('password for db;pin', 'pin'),
    ],
)
def test_keywords_reads_the_value_of_an_assignment_as_the_assignment_reading_does(
    lead: str, separator: str, phrase: str, name: str
) -> None:
    text = f'Server=db.example.com{lead}{phrase}{separator}{NAMED};'
    view = TextView(text)

    values = [text[slice(*item.value)] for item in assignments(view) if text[slice(*item.name)] == name]

    assert [value for value, _ in found(text)] == values
    assert values[0] in {NAMED, f'{NAMED};'}


def test_a_value_glued_to_link_syntax_is_judged_before_it() -> None:
    assert found(f'the password is {VALUE}](https://example.com/x)') == [(VALUE, Kind.PASSWORD)]
    assert found(f'[password {VALUE}](notes.md)') == [(VALUE, Kind.PASSWORD)]


def test_a_value_inside_punctuation_is_still_found() -> None:
    assert found(f'the password is ({VALUE})') == [(f'({VALUE})', Kind.PASSWORD)]
    assert found(f'the password is **{VALUE}**') == [(f'**{VALUE}**', Kind.PASSWORD)]


def test_a_long_plain_word_straight_after_the_naming_word_is_no_value() -> None:
    assert found('password authentication failed for user') == []
    assert found(f'password authentication: `{VALUE}`') == [(VALUE, Kind.PASSWORD)]


def test_short_quoted_and_separated_texts_are_no_candidates() -> None:
    assert found(f'password for "app" and "db" is `{VALUE}`') == [(VALUE, Kind.PASSWORD)]
    assert found(f'password "pa!" for the admin user "{VALUE}"') == [(VALUE, Kind.PASSWORD)]
    assert found(f'password expires at 10:30, the new one: `{VALUE}`') == [(VALUE, Kind.PASSWORD)]


def test_only_the_earliest_candidate_is_the_value_slot() -> None:
    assert found(f'password for `some_service_name` is `{VALUE}`') == []
    assert found(f'password `{VALUE}` or `{OTHER}`') == [(VALUE, Kind.PASSWORD)]


def test_an_apostrophe_inside_a_word_opens_no_quoted_value() -> None:
    assert found(f"the password isn't set, it's `{VALUE}`") == [(VALUE, Kind.PASSWORD)]


def test_separators_inside_a_url_are_skipped() -> None:
    assert found(f'token for https://example.com:8443/x: `{VALUE}`') == [(VALUE, Kind.TOKEN)]


@pytest.mark.parametrize(
    'text',
    [
        'the password file is C:\\Users\\me\\secrets\\db_password.txt',
        'token stored in C:\\Users\\me\\AppData\\tool\\token.json',
        f'{russian.PASSWORD} {russian.ON} C:\\srv\\app\\secrets\\db.txt',
        'the api key sits in "D:/keys/service_key.json"',
    ],
)
def test_the_drive_colon_of_a_windows_path_is_no_separator(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    'text',
    [
        'the password file is C:\\Users\\me\\secrets\\db_password.txt, see the wiki',
        'the token is in C:\\Users\\me\\AppData\\tool\\token.json, then restart',
        'the password file (C:\\secrets\\db.txt) moved',
        'the password file (C:\\secrets\\db.txt).',
        'the api key sits in [D:/keys/service_key.json].',
        'creds C:\\Users\\me\\.aws\\credentials, see',
        'creds (C:\\Users\\me\\.aws\\credentials)',
    ],
)
def test_the_drive_colon_of_a_windows_path_in_punctuation_is_no_separator(text: str) -> None:
    assert found(text) == []
    assert Redactor(default_rules()).redact(text) == text


@pytest.mark.parametrize(
    'text',
    [
        'at App.Auth.Login(String password) in C:\\src\\App\\Auth.cs:line 57',
        f'at App.Auth.Login(String password) {russian.IN} C:\\src\\App\\Auth.cs:{russian.LINE} 57',
        'the token check fails at C:\\src\\app\\auth.js:57',
        'the token check fails at C:\\src\\app\\auth.js:57:12',
        'the token check fails at verify (C:\\src\\app\\auth.js:57:12)',
        'invalid api key in D:\\proj\\config\\loader.py:120, see the log',
        'the key lookup crashes at D:/proj/cache.py:88:5.',
        'creds C:\\Users\\me\\.aws\\credentials:12',
    ],
)
def test_the_drive_colon_of_a_windows_path_that_a_line_reference_ends_is_no_separator(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('the token check fails at C:\\x:y9Z:k2Q', '\\x:y9Z:k2Q'),
        ('the token check fails at C:\\x\\y.cs:57:12:3', '\\x\\y.cs:57:12:3'),
        ('login: C:\\x:y9Z:k2Q', '\\x:y9Z:k2Q'),
    ],
)
def test_a_colon_after_the_drive_colon_that_is_no_line_reference_keeps_the_drive_colon_a_separator(
    text: str, value: str
) -> None:
    assert [found_value for found_value, _ in found(text)] == [value]


def test_a_naming_word_after_a_drive_path_and_a_line_number_in_grep_output_reads_its_own_value() -> None:
    assert found(f'C:\\app\\app.conf:12:password={VALUE}') == [(VALUE, Kind.PASSWORD)]
    assert found(f'C:\\app\\app.conf:12:password: {VALUE}') == [(VALUE, Kind.PASSWORD)]


def test_a_colon_glued_to_a_longer_name_is_still_a_separator() -> None:
    assert found('password for xC:\\keys\\db.txt') == [('\\keys\\db.txt', Kind.PASSWORD)]


def test_the_value_must_start_within_max_gap_on_the_same_line() -> None:
    near = f'password {"x" * 20}: `{VALUE}`'
    far = f'password {"x" * 40}: `{VALUE}`'

    assert found(near) == [(VALUE, Kind.PASSWORD)]
    assert found(far) == []
    assert found(far, Keywords(max_gap=60)) == [(VALUE, Kind.PASSWORD)]
    assert found(f'password\n`{VALUE}`') == []


def test_the_search_stops_at_the_first_placeholder() -> None:
    assert found(f'password [redacted password 1] or `{VALUE}`') == []
    assert found(f'password is [redacted password 1] {VALUE}') == []


def test_naming_words_inside_or_beside_placeholders_anchor_nothing() -> None:
    assert found(f'[redacted password 1]: {VALUE}') == []
    assert found(f'[redacted token 1]password: {VALUE}') == []
    assert found(f'passwords[redacted token 1]: {VALUE}') == []
    assert found(f'[redacted token 1]db-password: {VALUE}') == []
    assert found(f'[redacted token 1]creds admin:{VALUE}') == []
    assert found(f'[redacted token 1]x-creds admin:{VALUE}') == []


def test_a_value_bordering_a_placeholder_is_not_reported() -> None:
    assert found('password: abcdefgh123[redacted token 1]') == []


@pytest.mark.parametrize(
    'template',
    ['password: Ab9#kL4mQ2;Server=db{}', 'API_KEY: Xy7#mQ2kL4=cache.example.net:6380,password=Ab9#kL4,ssl=True{}'],
)
def test_a_value_in_a_token_a_placeholder_borders_is_not_reported(template: str) -> None:
    assert found(template.format('[redacted token 1]')) == []
    assert found(template.format(' [redacted token 1]'))


# pair words


@pytest.mark.parametrize(
    'text',
    [
        f'creds: admin / {VALUE}',
        f'creds admin:{VALUE}',
        f'login deploy / {VALUE}, thanks',
        f'credentials - admin:{VALUE}',
        f'{russian.CREDS}: admin / {VALUE}',
        f'{russian.LOGIN} admin:{VALUE}',
        f'login: admin:{VALUE}',
        f'login=admin:{VALUE}',
        f'login = admin:{VALUE}',
        f'login:=admin:{VALUE}',
        f'login — admin:{VALUE}',
        f'login—admin:{VALUE}',
        f'login - admin / {VALUE}',
        f'LOGIN: admin:{VALUE}',
    ],
)
def test_pair_words_give_the_password_after_the_user(text: str) -> None:
    assert found(text) == [(VALUE, Kind.PASSWORD)]


@pytest.mark.parametrize(
    'text',
    [
        'image: example/login-service:0.0.1-SNAPSHOT',
        'image: registry.example.com/platform/login-service:1.4.2-alpine',
        'docker pull registry.example.com/team/creds-broker:3.2.0-rc1',
        'IMAGE=registry.example.com/team/credentials-api:2024.05.01',
        'IMAGE_LOGIN_SERVICE=registry.example.com/team/login-service:v0.2.0-rc.3-linux-amd64',
        'image: registry.example.com/platform/LOGIN-SERVICE:1.4.2-ALPINE',
        'image: example/Login-Service:2.11.0-alpine',
        '    image: example/login-service:0.0.1-SNAPSHOT  # pinned for the release, see the changelog',
        'credentials-api:2024.05.01 restarted',
    ],
)
def test_a_pair_word_glued_by_a_dash_to_the_next_word_is_part_of_a_name_and_reads_no_pair(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    'text',
    [f'login-admin:{VALUE}', f'LOGIN-ADMIN:{VALUE}', f'creds-deploy / {VALUE}', f'the login-admin:{VALUE} pair'],
)
def test_a_pair_written_with_the_dash_glued_to_the_pair_word_is_not_read(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize('text', [f'creds- admin:{VALUE}', f'creds -admin:{VALUE}', f'creds - admin:{VALUE}'])
def test_a_dash_that_a_blank_precedes_or_follows_still_separates_the_pair(text: str) -> None:
    assert found(text) == [(VALUE, Kind.PASSWORD)]


def test_a_pair_after_an_image_reference_on_the_same_line_is_still_read() -> None:
    text = f'image: example/login-service:0.0.1-SNAPSHOT, then login: admin / {VALUE}'

    assert found(text) == [(VALUE, Kind.PASSWORD)]


@pytest.mark.parametrize(
    'text',
    [
        'creds https://example.com/files',
        'creds https://example.com/files?id=7&page=2',
        'credentials in /etc/app/secrets',
        'login admin then logout',
        'login: admin',
        'creds admin:short',
        'credentials: C:\\Users\\me\\.aws\\credentials',
        'creds D:/keys/service-account.json',
        'login c:\\users\\deploy\\profile',
    ],
)
def test_pair_words_without_a_password_give_nothing(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize('separator', [':', ' / '])
@pytest.mark.parametrize(
    ('placeholder', 'stage'),
    [
        ('[redacted token 1]', Keywords()),
        ('RedactedtokenNo1x', Keywords(placeholder=PlaceholderFormat('Redacted{kind}No{n}x'))),
    ],
)
def test_a_pair_value_in_a_token_whose_semicolon_starts_a_name_that_runs_into_a_placeholder_is_not_reported(
    separator: str, placeholder: str, stage: Keywords
) -> None:
    assert found(f'creds admin{separator}{VALUE};h {placeholder}=', stage) == []
    assert found(f'creds admin{separator}{VALUE};h Source {placeholder}', stage) == []
    assert found(f'creds admin{separator}{VALUE};User ID={placeholder}', stage) == [(VALUE, Kind.PASSWORD)]


def test_a_login_line_followed_by_a_password_line_gives_the_password() -> None:
    assert found(f'login: admin\npassword: {VALUE}') == [(VALUE, Kind.PASSWORD)]


# settings


def test_min_length_is_a_setting() -> None:
    assert found('password: abc1234') == []
    assert found('password: abc1234', Keywords(min_length=7)) == [('abc1234', Kind.PASSWORD)]


def test_out_of_range_settings_are_configuration_errors() -> None:
    with pytest.raises(ConfigurationError, match='max_gap'):
        Keywords(max_gap=-1)
    with pytest.raises(ConfigurationError, match='min_length'):
        Keywords(min_length=0)
    assert found(f'password:`{VALUE}`', Keywords(max_gap=0)) == [(VALUE, Kind.PASSWORD)]
    assert found(f'password :`{VALUE}`', Keywords(max_gap=0)) == []
    with pytest.raises(ConfigurationError, match='max_form_length must be at least 0'):
        Keywords(max_form_length=-1)
    with pytest.raises(ConfigurationError, match='min_label_words must be at least 1'):
        Keywords(min_label_words=0)
    with pytest.raises(ConfigurationError, match='max_label_words must be at least min_label_words'):
        Keywords(max_label_words=1)


FIELD_VALUE = 'K' + synth.random_string(random.Random(20261226), synth.ALNUM, 16) + '7'
"""A made-up secret of 18 letters and digits for a run of fields joined by `&`."""


def test_the_letters_of_a_field_name_that_can_be_cut_are_a_setting() -> None:
    stage = Keywords(min_field_name_letters=3)

    assert Keywords().min_field_name_letters == 2
    assert stage.min_field_name_letters == 3
    assert found(f'username=bob&token={FIELD_VALUE}&scope=read') == [(FIELD_VALUE, Kind.TOKEN)]
    assert found(f'username=bob&token={FIELD_VALUE}&sc=read', stage) == [(f'{FIELD_VALUE}&sc=read', Kind.TOKEN)]


@pytest.mark.parametrize('value', [0, -1, True, 2.0, '2', None])
def test_a_field_name_letter_count_that_is_no_integer_of_one_or_more_is_refused(value: object) -> None:
    with pytest.raises(ConfigurationError, match='min_field_name_letters must be an integer of 1 or more'):
        Keywords(min_field_name_letters=cast('int', value))


def test_the_written_form_bounds_are_settings() -> None:
    template = 'key "{tenant}:{orderId}:lock"'
    label = 'password: "Enter new password"'

    assert found(template) == []
    assert found(template, Keywords(max_form_length=20)) == [('{tenant}:{orderId}:lock', Kind.SECRET)]
    assert found(template, Keywords(max_form_length=0)) == [('{tenant}:{orderId}:lock', Kind.SECRET)]
    assert found(label) == []
    assert found(label, Keywords(max_label_words=2)) == [('Enter new password', Kind.PASSWORD)]
    assert found(label, Keywords(min_label_words=3, max_label_words=3)) == []
    assert found(label, Keywords(min_label_words=4, max_label_words=4)) == [('Enter new password', Kind.PASSWORD)]
    assert found('password: "Reset password"', Keywords(min_label_words=1)) == []


def test_the_form_bound_settles_a_store_location() -> None:
    text = 'secret path: secret/data/app/token'

    assert found(text) == []
    assert found(text, Keywords(max_form_length=21)) == []
    assert found(text, Keywords(max_form_length=20)) == [('secret/data/app/token', Kind.SECRET)]


def test_the_form_bound_leaves_a_claim_pair_on() -> None:
    off = Keywords(max_form_length=0)

    assert found('token: secret/data/app', off) == [('secret/data/app', Kind.TOKEN)]
    assert found('token: role=admin-readers', off) == []


def test_naming_words_are_a_setting() -> None:
    words = NamingWords(kinds={'password': ['kennwort']}, pairs=['zugang'], connectors=['ist'])
    stage = Keywords(naming_words=words)

    assert found(f'das Kennwort ist {VALUE}', stage) == [(VALUE, Kind.PASSWORD)]
    assert found(f'zugang admin:{VALUE}', stage) == [(VALUE, Kind.PASSWORD)]
    assert found(f'password: {VALUE}', stage) == []


def test_empty_naming_words_find_nothing() -> None:
    assert found(f'password: {VALUE} creds admin:{VALUE}', Keywords(naming_words=NamingWords())) == []


def test_the_stage_recognizes_its_own_placeholder_form() -> None:
    stage = Keywords(placeholder=PlaceholderFormat('<<{kind}#{n}>>'))

    assert found(f'password <<password#1>> {VALUE}', stage) == []
    assert found(f'password [redacted password 1]: {VALUE}', stage) == [(VALUE, Kind.PASSWORD)]
    assert found(f'password [redacted password 1]: {VALUE}') == []
    assert found('password `[redacted password 1]`', stage) == [('[redacted password 1]', Kind.PASSWORD)]


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('cache.example.net:6380,password=Xy7!pw9x,ssl=True', 'Xy7!pw9x'),
        ('Data Source=db,1433;Initial Catalog=x;Password=Xy7;pw9x;User ID=app', 'Xy7;pw9x'),
    ],
)
def test_a_naming_word_that_names_a_connection_string_parameter_gives_its_value_alone(text: str, value: str) -> None:
    assert found(text) == [(value, Kind.PASSWORD)]


@pytest.mark.parametrize(
    'text',
    [
        'the owner of the token, `partition = 3 AND NOT enabled` (WS).',
        'token: `partition = 3 AND NOT enabled`',
        'Check the token. `partition = 3 AND NOT enabled` is the filter.',
        'see the token). `revoked_at IS NULL` holds.',
        'token `partition = 3 AND NOT enabled`',
        'api_key = os.environ.get("API_KEY")',
        'password = encrypt("' + WORD + '")',
        'token gen_random_uuid()',
        'creds admin:get_token()',
    ],
)
def test_a_query_clause_or_a_code_call_is_no_value(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('password: `Blue Moon 5255 Rising`', 'Blue Moon 5255 Rising'),
        ('token `status = "active"`', 'status = "active"'),
        ('password = check("' + WORD + '")', WORD),
        ('creds admin:' + WORD, WORD),
    ],
)
def test_a_value_that_is_neither_a_query_clause_nor_a_code_call_is_still_reported(text: str, value: str) -> None:
    assert [found_value for found_value, _ in found(text)] == [value]


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('the token get_token() returns "' + TOK + '"', TOK),
        ('token created_at::timestamptz', ':timestamptz'),
        ('the token now()::timestamptz is set', ':timestamptz'),
    ],
)
def test_a_code_call_right_after_a_naming_word_is_no_candidate_and_the_search_goes_on(text: str, value: str) -> None:
    assert [found_value for found_value, _ in found(text)] == [value]


@pytest.mark.parametrize(
    'text',
    [
        'the password self._token here',
        'the password is self._token, then',
        'api token - settings.API_TOKEN;',
        'the password "self._token" is used',
        'the token `settings.API_TOKEN,` is read',
        'creds admin:self._token',
        'token settings.SECRET_KEY, here',
    ],
)
def test_a_name_after_a_naming_word_is_no_value_in_any_form(text: str) -> None:
    assert found(text) == []


def test_a_plain_word_before_a_code_mark_after_a_naming_word_is_still_reported() -> None:
    assert [found_value for found_value, _ in found('password: sunflowers,')] == ['sunflowers,']


@pytest.mark.parametrize(
    'text',
    [
        'The token needs the `read:user` scope.',
        'token read:packages is enough',
        'token scopes: read:org, write:org',
        'creds bot:read:org',
        'the bot token needs `chat:write`',
    ],
)
def test_a_permission_scope_after_a_naming_word_is_not_reported(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'value'), [('token scopes: repo:status, read:org', 'repo:status,'), ('token: read:org.', 'read:org.')]
)
def test_a_scope_outside_the_bounds_or_with_the_sentence_period_is_still_reported(text: str, value: str) -> None:
    assert [found_value for found_value, _ in found(text)] == [value]


def test_a_scope_right_after_a_naming_word_is_no_candidate_and_the_search_goes_on() -> None:
    assert [found_value for found_value, _ in found('the token read:org is "' + MIXED + '"')] == [MIXED]


@settings(max_examples=200, deadline=None)
@given(chat_texts())
def test_nothing_is_reported_beside_a_placeholder(text: str) -> None:
    assert_nothing_reported_beside_a_placeholder(Keywords(), text)


# relative file paths

PATH_PASSWORD = '7/K_x3m8' + 'qrtvw.Q'
"""A generated password of path shape whose pieces mix cases and digits."""


@pytest.mark.parametrize(
    'text',
    [
        'the private key keys/deploy.pem',
        'api_key: config/keys/server.pem',
        'the token is in `secrets/token.txt`',
        'creds admin:conf/app.ini',
    ],
)
def test_a_relative_file_path_written_as_words_is_no_value(text: str) -> None:
    assert found(text) == []


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('Prod DB Password - `' + PATH_PASSWORD + '`', PATH_PASSWORD),
        ('creds: admin / ' + PATH_PASSWORD, PATH_PASSWORD),
        ('token: dir/.env', 'dir/.env'),
    ],
)
def test_a_relative_path_not_written_as_words_is_still_a_value(text: str, value: str) -> None:
    assert [found_value for found_value, _ in found(text)] == [value]


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        ('password = input("Password: ")', []),
        ('The password prompt reads `Enter passphrase for key: ` here.', []),
        ('const password = await rl.question("Enter password: ");', []),
        ('password = input("Password for %s: ")', ['Password for %s: ']),
        ('password = input("Password:")', ['Password:']),
    ],
)
def test_a_quoted_prompt_after_a_naming_word_is_no_value(text: str, expected: list[str]) -> None:
    assert [found_value for found_value, _ in found(text)] == expected

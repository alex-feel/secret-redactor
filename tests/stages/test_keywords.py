"""Tests of the stage that finds the value written after a naming word: the naming words, the value forms, the value
slot and the placeholders that bound the search.
"""

import random

import pytest
from hypothesis import given
from hypothesis import settings

from benchmark import synth
from secret_redactor import Kind
from secret_redactor.stages import Keywords
from tests.stages import russian
from tests.stages.chat_texts import assert_nothing_reported_beside_a_placeholder
from tests.stages.chat_texts import chat_texts

RNG = random.Random(31)
VALUE = synth.make_password(RNG, 14, alphabet=synth.ALNUM + '!#$%&*+-=@^_~')
"""A generated password with no sentence mark or bracket, so it is found whole in every form."""
TAILED = ''.join(['Kq7', 'vR2', 'mZ9', 'xW4', 'tL'])
"""A made-up password with no period, comma, semicolon or guillemet in it."""
OTHER = synth.make_password(RNG, 12, alphabet=synth.ALNUM + '!#$%&*+-=@^_~')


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


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        ('cache.example.net:6380,password=Xy7!pw9x,ssl=True', 'Xy7!pw9x'),
        ('Data Source=db,1433;Initial Catalog=x;Password=Xy7;pw9x;User ID=app', 'Xy7;pw9x'),
    ],
)
def test_a_naming_word_that_names_a_connection_string_parameter_gives_its_value_alone(text: str, value: str) -> None:
    assert found(text) == [(value, Kind.PASSWORD)]


@settings(max_examples=200, deadline=None)
@given(chat_texts())
def test_nothing_is_reported_beside_a_placeholder(text: str) -> None:
    assert_nothing_reported_beside_a_placeholder(Keywords(), text)

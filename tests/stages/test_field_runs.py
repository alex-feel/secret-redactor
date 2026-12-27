"""Tests of the cut of plain `&`-joined fields out of a finding (`FieldRuns`).

Every value is made up and built at run time.
"""

import base64
import random
import re
import time
from collections.abc import Callable

import pytest

from benchmark import synth
from secret_redactor import DEFAULT_PLACEHOLDER
from secret_redactor.stages import NamingWords
from secret_redactor.stages._field_name_letters import DEFAULT_MIN_FIELD_NAME_LETTERS
from secret_redactor.stages._field_runs import FieldRuns
from secret_redactor.stages._text import TextView

_RNG = random.Random(20261226)
V = 'K' + synth.random_string(_RNG, synth.ALNUM, 16) + '7'
"""A made-up secret of 18 letters and digits, with a capital and a digit, so it is never a plain value."""
W = 'Z' + synth.random_string(_RNG, synth.ALNUM, 16) + '4'
"""A second made-up value of the same form."""


def _padded(encode: Callable[[bytes], bytes], body: str) -> str:
    """Return an encoding of 32 random bytes that starts with a letter, its other characters before `=` matching `body`."""
    while True:
        value = encode(_RNG.randbytes(32)).decode()
        if re.fullmatch(rf'[A-Za-z]{body}{{42}}=', value):
            return value


PADDED = _padded(base64.b64encode, '[A-Za-z0-9]')
"""A made-up base64 value of letters and digits and one `=` of padding, which opens like a name and its `=`."""
PADDED_URL = _padded(base64.urlsafe_b64encode, '(?=.*[-_])[A-Za-z0-9_-]')
"""A made-up base64url value with `-` or `_` and one `=` of padding."""
BUILTIN = NamingWords.builtin()
MEGABYTE = 1 << 20
WHOLE = None
"""The expected parts of a finding that stays whole."""


def check(
    text: str,
    start: str | int,
    expected: list[str] | None,
    end: int | None = None,
    *,
    letters: int = DEFAULT_MIN_FIELD_NAME_LETTERS,
    words: NamingWords = BUILTIN,
) -> None:
    """Check the parts of one finding, from `start` (an offset or the first place a fragment stands) to `end`."""
    offset = text.index(start) if isinstance(start, str) else start
    stop = len(text) if end is None else end
    runs = FieldRuns(TextView(text, DEFAULT_PLACEHOLDER), words, min_field_name_letters=letters)

    parts = [text[part_start:part_end] for part_start, part_end in runs.parts(offset, stop, 'password')]

    assert parts == ([text[offset:stop]] if expected is WHOLE else expected)


# Field names and the setting.


@pytest.mark.parametrize(
    ('field', 'letters', 'expected'),
    [
        ('sc', 2, [V]),
        ('s', 2, WHOLE),
        ('sc', 3, WHOLE),
        ('a.b', 3, WHOLE),
        ('scope', 3, [V]),
        ('s', 1, [V]),
        ('scope', 99, WHOLE),
    ],
    ids=[
        'two letters at 2',
        'one letter at 2',
        'two letters at 3',
        'a.b at 3',
        'five letters at 3',
        'one letter at 1',
        'above every name',
    ],
)
def test_the_setting_bounds_the_letters_of_a_field_name_that_can_be_cut(
    field: str, letters: int, expected: list[str] | None
) -> None:
    check(f'secret={V}&{field}=read', V, expected, letters=letters)


def test_above_every_name_a_run_that_opens_with_a_name_stays_whole() -> None:
    check(f'user=bob&password={V}&scope=read', 0, WHOLE, letters=99)


@pytest.mark.parametrize('name', ['a1', '_x', 'grant__type', 'scope_'])
def test_a_field_name_outside_the_grammar_is_kept(name: str) -> None:
    check(f'secret={V}&{name}=read', V, WHOLE)


@pytest.mark.parametrize('name', ['Scope', 'a.b', 'grant_type', 'redirect-uri', 'client.id', 'appName'])
def test_a_field_name_of_letters_and_single_joins_is_cut(name: str) -> None:
    check(f'secret={V}&{name}=read', V, [V])


# Plain values.


@pytest.mark.parametrize(
    'value',
    [
        'read',
        'read-write',
        'read_write',
        'read.write',
        'read+write',
        'read%20write',
        'read-write.all+x%20y',
        'bob@example.com',
        'bob%40example.com',
        'Bob.Smith99@Example.com',
        'jürgen@exämple.de',
        'http://example.org/cb',
        'https://example.org/Cb9x',
        'https%3A%2F%2Fexample.org%2Fcb',
        'http%3a%2f%2fexample.org%2fAb12',
    ],
)
def test_each_kind_of_plain_value_is_cut(value: str) -> None:
    check(f'secret={V}&scope={value}', V, [V])


def test_an_empty_value_is_cut() -> None:
    check(f'secret={V}&state=', V, [V])


def test_an_empty_field_whose_equals_sign_ends_the_finding_gives_its_name_back() -> None:
    text = 'token=v1&appName="Kiosk QA"'

    check(text, 'v1', ['v1'], end=text.index('"'))


@pytest.mark.parametrize(
    'value',
    [
        '5',
        'Read',
        'read2',
        'read--write',
        'read%2Bwrite',
        'читать',
        'https://ops:pw@example.org/x',
        'https://example.org:8080/x',
        'https://example.org/x?a=b',
        'bob@localhost',
    ],
    ids=[
        'number',
        'capital',
        'digit',
        'doubled join',
        'encoded plus',
        'other letters',
        'url with userinfo',
        'url with a port',
        'url with a query',
        'one-label domain',
    ],
)
def test_a_near_miss_of_a_plain_value_is_kept(value: str) -> None:
    check(f'secret={V}&scope={value}', V, WHOLE)


@pytest.mark.parametrize('name', ['token', 'pwd', 'key', 'password', 'api_key'])
def test_a_field_whose_name_names_a_secret_is_kept(name: str) -> None:
    check(f'secret={V}&{name}=abcdefgh', V, WHOLE)


# Guards that keep a finding whole.


SIGNATURES = ['sig', 'signature', 'X-Amz-Signature', 'X-Goog-Signature', 'oauth_signature']


@pytest.mark.parametrize('name', SIGNATURES)
def test_a_signature_field_in_the_run_keeps_the_finding_whole(name: str) -> None:
    check(f'username=bob&password={V}&scope=read&{name}={W}', 'bob', WHOLE)


@pytest.mark.parametrize('name', SIGNATURES)
def test_a_signature_name_at_the_head_keeps_the_finding_whole(name: str) -> None:
    check(f'{name}={W}&scope=read', 0, WHOLE)


def test_a_name_that_only_ends_in_a_signature_name_is_no_signature() -> None:
    check(f'q-signature={W}&scope=read', 0, [f'q-signature={W}'])


def test_a_finding_inside_a_url_stays_whole() -> None:
    check(f'see https://example.org/cb?user=bob&password={V}&scope=read', 'bob', WHOLE)


def test_a_signed_run_under_a_secret_name_stays_whole() -> None:
    check(f'SAS_TOKEN=sv=2022-11-02&ss=b&srt=co&sig={W}', 'sv=', WHOLE)


def test_a_run_under_a_secret_name_without_a_signature_stays_whole() -> None:
    check(f'SECRET_TOKEN=user=bob&password={V}&scope=read', 'user', WHOLE)


QUOTES = '"\'`'


def _value_after(prefix: str) -> tuple[str, int]:
    """Return `prefix`, the secret and a plain tail, closed by the quote that ends the prefix, and the finding's end."""
    body = f'{prefix}{V}&scope=read'
    closing = prefix[-1] if prefix[-1] in QUOTES else ''
    return body + closing, len(body)


def _body_after(prefix: str) -> tuple[str, int]:
    """Return `prefix` and a form body, closed by the quote that ends the prefix, and the finding's end."""
    body = f'{prefix}user=bob&password={V}&scope=read'
    closing = prefix[-1] if prefix[-1] in QUOTES else ''
    return body + closing, len(body)


@pytest.mark.parametrize(
    'prefix',
    [
        '"secret": "',
        '"secret":"',
        'secret="',
        "secret='",
        'secret=`',
        'secret: ',
        'secret = ',
        'secret =',
        'secret= ',
        'SECRET=',
        'export SECRET=',
        'export secret=',
        'set SECRET=',
        'ENV SECRET=',
    ],
)
def test_a_quoted_value_or_the_value_of_a_setting_stays_whole(prefix: str) -> None:
    text, end = _value_after(prefix)

    check(text, V, WHOLE, end=end)


@pytest.mark.parametrize(
    'prefix',
    ['a=1&secret=', '/x?secret=', 'secret=', 'Db_Password=', 'user=bob&DB_PASSWORD=', 'the value is '],
    ids=[
        'after an ampersand',
        'after a question mark',
        'lowercase name',
        'mixed-case name',
        'capitals inside a run',
        'no name',
    ],
)
def test_the_value_of_a_form_field_is_cut(prefix: str) -> None:
    text, end = _value_after(prefix)

    check(text, V, [V], end=end)


def test_a_form_body_quoted_as_a_whole_is_cut() -> None:
    text = f'curl -d "user=bob&password={V}&scope=read"'

    check(text, 'bob', [V], end=len(text) - 1)


@pytest.mark.parametrize('prefix', ['"body": "', 'BODY=', 'body: '])
def test_a_form_body_under_a_name_that_names_nothing_is_cut(prefix: str) -> None:
    text, end = _body_after(prefix)

    check(text, 'user', [V], end=end)


def test_an_escaped_ampersand_starts_no_field() -> None:
    check(f'curl -d user=bob\\&password={V}\\&scope=read', 'bob', WHOLE)


def test_beside_an_escaped_ampersand_only_the_unescaped_field_is_one() -> None:
    check(f'curl -d user=bob\\&password={V}&scope=read', 'bob', [f'bob\\&password={V}'])


# The cut and its parts.


def test_a_run_that_opens_with_a_name_loses_its_plain_head_and_fields() -> None:
    check(f'user=bob&password={V}&scope=read', 0, [V])


def test_a_stand_in_is_cut_once_a_plain_field_is_cut() -> None:
    check(f'password=***&id={W}&scope=read', '***', [W])


def test_a_stand_in_stays_when_no_plain_field_is_cut() -> None:
    check(f'password=***&id={W}', '***', WHOLE)


def test_a_kept_field_after_a_dropped_part_starts_at_its_value() -> None:
    check(f'username=bob&password={V}&scope=read', 'bob', [V])


def test_a_kept_field_after_a_kept_part_starts_at_its_ampersand() -> None:
    check(f'password={V}&id={W}&scope=read', V, [f'{V}&id={W}'])


def test_the_first_field_of_a_finding_that_starts_at_its_ampersand_starts_there() -> None:
    check(f'x&id={W}&scope=read', '&id', [f'&id={W}'])


def test_two_secrets_keep_their_own_parts() -> None:
    check(f'username=bob&password={V}&scope=read&client_secret={W}', 'bob', [V, W])


def test_repeated_tail_parts_are_given_once_and_a_different_end_keeps_its_parts() -> None:
    text = f'&id={W}&scope=read&key={V}'
    runs = FieldRuns(TextView(text, DEFAULT_PLACEHOLDER), BUILTIN, min_field_name_letters=2)

    first = [text[start:end] for start, end in runs.parts(0, len(text), 'password')]
    second = [text[start:end] for start, end in runs.parts(text.index(W), len(text), 'password')]
    shorter = [text[start:end] for start, end in runs.parts(text.index(W), len(text) - 1, 'password')]

    assert first == [f'&id={W}', V]
    assert second == [W]
    assert shorter == [W, V[:-1]]


# A value that opens like a name and its `=`.


@pytest.mark.parametrize('value', [PADDED, PADDED_URL], ids=['base64', 'base64url'])
def test_a_value_that_ends_in_one_equals_sign_before_the_first_field_is_kept(value: str) -> None:
    check(f'state={value}&format=json', value, [value])


def test_a_value_that_ends_in_one_equals_sign_is_kept_before_several_plain_fields() -> None:
    check(f'code={PADDED}&format=json&lang=en', PADDED, [PADDED])


@pytest.mark.parametrize('prefix', ['STATE=', '"state": "'])
def test_a_setting_or_quoted_value_that_ends_in_one_equals_sign_stays_whole(prefix: str) -> None:
    text = f'{prefix}{PADDED}&format=json'

    check(text, PADDED, WHOLE)


def test_a_plain_name_with_an_empty_value_at_the_head_is_cut() -> None:
    check(f'BODY=user=&password={W}&scope=read', 'user', [W])


def test_a_finding_that_is_the_value_of_no_name_cuts_an_empty_field_at_its_head() -> None:
    check(f'x1=&format=json&token={W}', 0, [W])


def test_a_run_under_a_secret_name_that_opens_with_a_name_holding_a_digit_stays_whole() -> None:
    check(f'secret_token=v2=bob&password={V}&scope=read', 'v2', WHOLE)


# The widened name reading.


@pytest.mark.parametrize(
    'prefix',
    [
        '"пароль": "',
        'пароль: ',
        'пароль = ',
        'ПАРОЛЬ=',
        'export ПАРОЛЬ=',
        "'password' => '",
        ":password => '",
        'password => ',
        'password := "',
        'password := ',
        'password:=',
        "$config['password'] = '",
        'settings["api_key"] = "',
        'data[password]: ',
        'data[password] = ',
        "$password = '",
    ],
)
def test_a_value_under_a_widened_name_reading_stays_whole(prefix: str) -> None:
    text, end = _value_after(prefix)

    check(text, V, WHOLE, end=end)


@pytest.mark.parametrize('prefix', ['user[name]=bob&user[password]=', 'data[password]=', 'DATA[PASSWORD]='])
def test_a_bracketed_field_name_glued_to_the_equals_sign_is_a_form_field(prefix: str) -> None:
    text, end = _value_after(prefix)

    check(text, V, [V], end=end)


@pytest.mark.parametrize('prefix', ["'body' => '", 'body := "', "$config['body'] = '", '"тело": "'])
def test_a_form_body_after_a_widened_name_that_names_nothing_is_cut(prefix: str) -> None:
    text, end = _body_after(prefix)

    check(text, 'user', [V], end=end)


@pytest.mark.parametrize('prefix', ["$config['password'] = '", "'password' => '"])
def test_a_form_body_under_a_secret_named_key_stays_whole(prefix: str) -> None:
    text, end = _body_after(prefix)

    check(text, 'user', WHOLE, end=end)


def test_a_name_inside_the_look_back_is_read() -> None:
    check(f'SECRET_{"A" * 53}={V}&scope=read', V, WHOLE)


def test_a_name_past_the_look_back_is_read_as_none() -> None:
    check(f'SECRET_{"A" * 83}={V}&scope=read', V, [V])


# The name end and the bracketed keys.


@pytest.mark.parametrize(
    'prefix', ['pwd-: ', 'pass. = ', 'pass- = "', '"pass.": "', 'tokens[0] = "', "data['password'][0] = \"", 'tokens[] = "']
)
def test_a_name_ending_in_a_mark_or_with_a_number_or_empty_key_is_read(prefix: str) -> None:
    text, end = _value_after(prefix)

    check(text, V, WHOLE, end=end)


def test_a_number_key_glued_to_the_equals_sign_is_a_form_field() -> None:
    check(f'x[0]={V}&scope=read', V, [V])


def test_a_key_that_is_no_name_and_no_number_is_not_read() -> None:
    text, end = _value_after('password[i+1] = "')

    check(text, V, [V], end=end)


def test_many_keys_that_hold_one_quote_before_a_finding_are_read_in_linear_time() -> None:
    text = 'a' + '["]' * 26 + f'!{V}&scope=read'
    started = time.perf_counter()
    check(text, V, [V])
    assert time.perf_counter() - started < 5


# The naming words of every built-in language.


@pytest.mark.parametrize(
    'prefix',
    [
        '"пароль": "',
        '"Пароль": "',
        'ПАРОЛЬ=',
        'пароль: ',
        "'пароль' => '",
        "$config['пароль'] = '",
        '"пароль-бд": "',
        '"токен": "',
        '"ключ": "',
        '"passphrase": "',
        'tokens: ',
    ],
)
def test_a_form_body_under_a_name_that_is_or_holds_a_naming_word_stays_whole(prefix: str) -> None:
    text, end = _body_after(prefix)

    check(text, 'user', WHOLE, end=end)


@pytest.mark.parametrize('prefix', ['"тело": "', '"db_пароль": "', '"паролька": "', '"keyboard": "', '"key_id": "'])
def test_a_form_body_under_a_name_holding_a_naming_word_only_inside_a_word_is_cut(prefix: str) -> None:
    text, end = _body_after(prefix)

    check(text, 'user', [V], end=end)


def test_without_naming_word_forms_no_name_names_a_secret_by_them() -> None:
    text, end = _body_after('"пароль": "')

    check(text, 'user', [V], end=end, words=NamingWords())


# The operators that end in `=`.


OPERATORS = ['===', '!==', '??=', '||=', '&&=', '?=', '+=', '.=', '-=', '*=', '/=', '|=', '^=', '%=', '!=', '<=', '>=', '==']


@pytest.mark.parametrize('operator', OPERATORS)
def test_a_quoted_value_after_an_operator_that_ends_in_equals_stays_whole(operator: str) -> None:
    text, end = _value_after(f'password {operator} "')

    check(text, V, WHOLE, end=end)


@pytest.mark.parametrize(
    'prefix',
    [
        'if (password === "',
        'PASSWORD ?= ',
        'PASSWORD += ',
        'password == ',
        'PASSWORD?=',
        'PASSWORD+=',
        'password||=',
        '$password.=',
        'password-=',
    ],
)
def test_a_spaced_or_glued_value_after_an_operator_stays_whole(prefix: str) -> None:
    text, end = _value_after(prefix)

    check(text, V, WHOLE, end=end)


@pytest.mark.parametrize('prefix', ['BODY ?= ', 'body ||= "', 'if body == "', "$body .= '"])
def test_a_form_body_after_an_operator_under_a_name_that_names_nothing_is_cut(prefix: str) -> None:
    text, end = _body_after(prefix)

    check(text, 'user', [V], end=end)


def test_a_form_body_after_an_operator_under_a_secret_name_stays_whole() -> None:
    check(f'PASSWORD ?= user=bob&password={V}&scope=read', 'user', WHOLE)


def test_no_ampersand_of_a_form_joins_an_operator() -> None:
    check(f'user=bob&password={V}&scope=read', 'bob', [V])
    check(f'user=bob&&password={V}&scope=read', 'bob', [f'bob&&password={V}'])
    check(f'user[name]=bob&user[password]={V}&scope=read', V, [V])


def test_a_comparison_glued_without_blanks_or_quotes_is_cut() -> None:
    check(f'password=={V}&scope=read', len('password='), [f'={V}'])


# A megabyte of repetition.


FIELD = re.compile(r'(?<!\\)&[A-Za-z_][A-Za-z0-9_.-]*=', re.ASCII)


@pytest.mark.parametrize('unit', ['&ab=cd', '\\&ab=cd', '&', '&ab=', '&token=abc', '&token=abc&scope=read', '&sig=x&ab=cd'])
def test_the_cut_finishes_on_a_megabyte_of_repetition(unit: str) -> None:
    text = unit * (MEGABYTE // len(unit))
    values = [field.end() for field in FIELD.finditer(text)]
    runs = FieldRuns(TextView(text, DEFAULT_PLACEHOLDER), BUILTIN, min_field_name_letters=2)

    given = sum(len(runs.parts(value, len(text), 'secret')) for value in values)

    assert given <= max(len(values), 1)

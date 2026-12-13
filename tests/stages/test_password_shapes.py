"""Tests of the opt-in `PasswordShapes` stage.

Random passwords come from the seeded maker at run time. The short fixed values in the tests are
made-up strings that mix the four character classes, never real credentials.
"""

import random
import string

import pytest
from hypothesis import given
from hypothesis import strategies as st

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._stage import Stage
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages import NamingWords
from secret_redactor.stages import PasswordShapes
from tests.helpers import check_redaction

SEED = 20261208
GERMAN_WORDS = NamingWords(kinds={'password': ['kennwort']}, identifiers={'password': ['kennwort']})
EXCLUDED_PUNCTUATION = '.-_/:#@'
COUNTED_PUNCTUATION = ''.join(mark for mark in string.punctuation if mark not in EXCLUDED_PUNCTUATION)
TOKEN_DELIMITERS = '`"\''
SPLITTING = '[](){}<>=:.,;!?$'
"""Password characters that a candidate split, a trailing-mark strip or an inert `$NAME` reference
acts on; a password without them is always reported whole."""

WHOLE_ALPHABET = synth.ALNUM + ''.join(mark for mark in synth.PASSWORD_SYMBOLS if mark not in SPLITTING)

BASE = 'abcD3fgh'
"""Lowercase letters, an uppercase letter and a digit: every class except punctuation."""


def found(text: str, stage: PasswordShapes | None = None) -> list[str]:
    spans = (stage or PasswordShapes()).detect(text)
    assert all(span.kind == Kind.PASSWORD for span in spans)
    return sorted(text[span.start : span.end] for span in spans)


def whole_password(rng: random.Random, length: int = 12) -> str:
    """Draw a generated password until one holds none of the `SPLITTING` characters.

    The maker forces one symbol of its own choosing, which may be a splitting one, so draws that
    hold one are dropped rather than edited.

    Returns:
        The first draw without a splitting character.
    """
    while True:
        password = synth.make_password(rng, length, alphabet=WHOLE_ALPHABET)
        if not set(password) & set(SPLITTING):
            return password


def passwords(count: int, length: int = 12) -> list[str]:
    rng = random.Random(SEED)
    return [whole_password(rng, length) for _ in range(count)]


def test_stage_has_its_name_and_the_default_placeholder_form() -> None:
    stage = PasswordShapes()
    assert stage.name == 'password-shapes'
    assert stage.placeholder is DEFAULT_PLACEHOLDER
    assert isinstance(stage, Stage)


def test_a_generated_password_in_a_sentence_is_found_with_its_offsets() -> None:
    for password in passwords(50):
        text = f'the new one is {password} for the staging box'
        start = text.index(password)
        assert PasswordShapes().detect(text) == [Span(start, start + len(password), Kind.PASSWORD)]


@pytest.mark.parametrize(('before', 'after'), [('`', '`'), ('"', '"'), ("'", "'"), ('', ''), ('\n', '\n')])
def test_a_password_is_found_between_delimiters_and_at_the_edges(before: str, after: str) -> None:
    password = passwords(1)[0]
    assert found(f'{before}{password}{after}') == [password]


@pytest.mark.parametrize(
    ('missing', 'value'),
    [
        ('lowercase letter', 'ABCD3F!GH'),
        ('uppercase letter', 'abcd3f!gh'),
        ('digit', 'abcDef!gh'),
        ('punctuation', 'abcD3fghi'),
    ],
)
def test_a_candidate_missing_one_class_is_not_found(missing: str, value: str) -> None:
    assert found(f'value {value} here') == [], missing


@pytest.mark.parametrize('mark', [mark for mark in COUNTED_PUNCTUATION if mark not in TOKEN_DELIMITERS])
def test_every_counted_punctuation_mark_completes_the_classes(mark: str) -> None:
    value = f'1{BASE}{mark}x'
    assert found(f'value {value} here') == [value]


@pytest.mark.parametrize('mark', EXCLUDED_PUNCTUATION)
def test_the_excluded_punctuation_does_not_count(mark: str) -> None:
    assert found(f'value 1{BASE}{mark}x here') == []


def test_the_counted_set_covers_every_symbol_the_password_maker_forces() -> None:
    assert set(synth.COUNTED_SYMBOLS) <= set(COUNTED_PUNCTUATION)
    assert set(EXCLUDED_PUNCTUATION).isdisjoint(synth.COUNTED_SYMBOLS)


@pytest.mark.parametrize(
    ('text', 'reported'),
    [
        ('see \\\\Files\\Share2\\out now', '\\\\Files\\Share2\\out'),
        ('open D:\\Builds\\App2\\out now', '\\Builds\\App2\\out'),
        ('set width=100;Height=200 here', '100;Height=200'),
        ('built as Version=1.2.3+Build5 today', '1.2.3+Build5'),
    ],
)
def test_an_ordinary_string_that_mixes_the_four_classes_is_reported(text: str, reported: str) -> None:
    assert found(text) == [reported]


@pytest.mark.parametrize(('length', 'expected'), [(7, False), (8, True)])
def test_the_default_minimum_length_is_eight(length: int, expected: bool) -> None:
    value = ('aD3!' + 'x' * 8)[:length]
    assert found(f'value {value} here') == ([value] if expected else [])


def test_a_custom_minimum_length_applies() -> None:
    value = 'aD3!xyzw'
    stage = PasswordShapes(min_length=9)
    assert found(f'value {value} here', stage) == []
    assert found(f'value {value}q here', stage) == [f'{value}q']
    assert found('value aD3!x here', PasswordShapes(min_length=5)) == ['aD3!x']


@pytest.mark.parametrize('min_length', [0, -1])
def test_a_minimum_length_below_one_is_rejected(min_length: int) -> None:
    with pytest.raises(ConfigurationError, match='min_length'):
        PasswordShapes(min_length=min_length)
    assert PasswordShapes(min_length=1).min_length == 1


def test_a_candidate_with_a_non_ascii_character_is_not_found() -> None:
    assert found('value abcD3fg!\u00e9 here') == []
    assert found('value abcD3fg!\u0436 here') == []


def test_a_candidate_with_a_control_character_is_not_found() -> None:
    assert found('value abcD3f\x01g!x here') == []
    assert found('value abcD3f\x7fg!x here') == []


def test_an_inert_value_with_every_class_is_not_found() -> None:
    assert found('use ${Db_Secret_2} here') == []
    assert found('use {{Db_Secret_2!}} here') == []
    assert found('use {.data.Db_Secret_2} here') == []


@pytest.mark.parametrize('mark', ['.', ',', ';', ':', '!', '?', ')', ']', '}', '>'])
def test_one_trailing_sentence_mark_or_unbalanced_closer_is_left_out(mark: str) -> None:
    password = passwords(1)[0]
    assert found(f'it is {password}{mark} then more') == [password]
    assert found(f'it is {password}{mark}') == [password]


def test_a_trailing_mark_that_is_the_only_punctuation_leaves_nothing() -> None:
    assert found(f'it is {BASE}x! then more') == []


def test_the_unstripped_form_is_tested_when_the_stripped_one_is_too_short() -> None:
    assert found('it is aD3fghi! then') == ['aD3fghi!']


def test_a_mark_is_kept_when_more_text_follows_it_in_the_token() -> None:
    assert found(f'it is {BASE}!,x then') == [f'{BASE}!,x']


def test_a_balanced_closer_stays_in_the_password() -> None:
    assert found('it is a(D3fgh) then') == ['a(D3fgh)']


def test_a_leading_bracket_that_is_punctuation_is_left_out() -> None:
    assert found('it is (aD3fg!hij) then') == ['aD3fg!hij']
    assert found('it is [aD3fg!hij] then') == ['aD3fg!hij']
    assert found('it is [aD3fg!hij], then') == ['aD3fg!hij]']


@pytest.mark.parametrize(('opener', 'closer'), [('(', ')'), ('[', ']')])
@pytest.mark.parametrize('quote', TOKEN_DELIMITERS)
def test_a_bracketed_password_keeps_its_closer_where_the_sentence_punctuation_is_not_set_aside(
    opener: str, closer: str, quote: str
) -> None:
    password = passwords(1)[0]
    bracketed = f'{opener}{password}{closer}'
    assert found(f'use {bracketed} now') == [password]
    assert found(f'use {bracketed}') == [password]
    assert found(f'use {bracketed}. now') == [f'{password}{closer}']
    assert found(f'use {quote}{bracketed}{quote} now') == [f'{password}{closer}']
    assert found(f'use {quote}{bracketed}.{quote} now') == [f'{bracketed}.']


def test_a_punctuation_bracket_comes_back_when_the_form_would_be_too_short() -> None:
    assert found('it is (aD3fghi) then') == ['(aD3fghi)']


def test_a_leading_bracket_without_its_closer_belongs_to_the_password() -> None:
    assert found('it is (aD3!fghi then') == ['(aD3!fghi']
    assert found('it is [aD3fghij then') == ['[aD3fghij']


def test_a_markdown_link_is_split_into_its_label_and_target() -> None:
    assert found('see [Guide](./Setup-Guide2.md) here') == []
    assert found('see [aD3!fghi](./notes.md) here') == ['aD3!fghi']
    assert found('see [the aD3!fghi](./Setup-Guide2!.md) here') == ['aD3!fghi']


def test_a_token_holding_link_syntax_with_no_link_around_it_is_tested_whole() -> None:
    assert found('use aB3!x](yZ9 now') == ['aB3!x](yZ9']
    assert found('use aB3!x](https://example.com/Zq9 now') == []


def test_a_url_is_left_alone() -> None:
    password = passwords(1)[0]
    assert found(f'open https://user:{password}@db.example.com/Path2 now') == []
    assert found(f'open https://api.example.com/v1?q={password} now') == []


def test_an_assignment_yields_only_its_value() -> None:
    password = passwords(1)[0]
    assert found(f'set DB_PASSWORD={password} now') == [password]
    assert found(f'set Db_Password:{password} now') == [password]
    assert found(f'set Db_Password:={password} now') == [password]


def test_an_assignment_whose_value_fails_yields_nothing() -> None:
    assert found('set Max_Retries_2=10 now') == []
    assert found('set Max_Retries_2= now') == []
    assert found('set Ab:cD3!fgh now') == []


def test_a_password_glued_to_a_placeholder_is_not_found() -> None:
    placeholder = DEFAULT_PLACEHOLDER.render(Kind.TOKEN, 1)
    password = passwords(1)[0]
    assert found(f'value {placeholder}{password} here') == []
    assert found(f'value {password}{placeholder} here') == []
    assert found(f'value {placeholder} {password} here') == [password]


def test_nothing_is_found_in_a_token_a_placeholder_borders() -> None:
    placeholder = DEFAULT_PLACEHOLDER.render(Kind.TOKEN, 1)
    password = passwords(1)[0]
    assert found(f'value x{placeholder}y {password}y here') == [f'{password}y']
    assert found(f'value {password}](notes.md){placeholder} here') == []
    assert found(f'value {placeholder}=Host=db;Port=1;Options={password} here') == []


def test_nothing_is_found_before_a_semicolon_whose_name_could_run_into_a_placeholder() -> None:
    password = passwords(1)[0]
    assert found(f'Pwd={password};h [redacted token 1]= x') == []
    assert found(f'Pwd={password};h Word= x') == [password]


@pytest.mark.parametrize('name', ['h [redacted token 1]', '[redacted token 1]', 'h So[redacted token 1] Info'])
def test_the_token_that_would_hold_the_equals_sign_of_a_name_running_through_a_placeholder_gives_nothing(name: str) -> None:
    password = passwords(1)[0]
    text = f'Pass=abc;{name} Source={password}'
    assert found(text) == []
    assert found(text.replace(' Source=', ' source=')) == [password]


@pytest.mark.parametrize(
    'template',
    [
        'Host=db.example.com;Port=5432;Database=Orders2;Username=App_1;Password={value}',
        'Server=db.example.com;Database=orders;Uid=app;Pwd={value};',
        'cache.example.net:6380,password={value},ssl=True,abortConnect=False',
        'Data Source=db.example.com,1433;Initial Catalog=orders;User ID=app;Password={value};Encrypt=True',
    ],
)
def test_a_connection_string_gives_its_parameter_values_one_at_a_time(template: str) -> None:
    password = passwords(1)[0]
    assert found(template.format(value=password)) == [password]
    assert found(template.format(value='abcdefgh')) == []


def padded_values(count: int) -> list[str]:
    """Draw letters and digits of every case with one trailing `=`, the shape of padded base64 without `+` or `/`.

    Returns:
        The values, each opening with a letter so its start reads as an identifier-like name.
    """
    rng = random.Random(SEED)
    values: list[str] = []
    while len(values) < count:
        body = ''.join(rng.choice(synth.ALNUM) for _ in range(rng.randint(7, 43)))
        if body[0].isalpha() and not body.isalpha() and not body.isdigit() and body != body.lower() and body != body.upper():
            values.append(f'{body}=')
    return values


@pytest.mark.parametrize(
    'template',
    [
        'Server=db.example.com;Database=orders;Pwd={value};',
        'Endpoint=sb://ns.example.net/;SharedAccessKeyName=Root;SharedAccessKey={value}',
        'Host=db.example.com;Port=5432;Password={value};Database=orders',
    ],
)
def test_a_parameter_value_ending_in_one_equals_sign_is_tested_whole(template: str) -> None:
    for value in padded_values(50):
        assert found(template.format(value=value)) == [value]


def test_a_parameter_value_that_opens_with_a_name_and_a_colon_is_tested_whole() -> None:
    assert found('Server=db.example.com;Database=orders;Password=ab:Xy9!zzzz;') == ['ab:Xy9!zzzz']
    assert found('set ab:Xy9!zzzz now') == ['Xy9!zzzz']


def test_the_label_of_a_link_to_a_url_is_tested() -> None:
    assert found('see [Xy9!abcd](https://example.com/a) now') == ['Xy9!abcd']


def test_a_token_with_one_semicolon_is_split_by_the_naming_words_the_stage_is_given() -> None:
    words = NamingWords.builtin().merged(GERMAN_WORDS)
    stage = PasswordShapes(naming_words=words)
    password = passwords(1)[0]
    text = f'Server=db.example.com;Kennwort={password}'

    assert stage.naming_words is words
    assert found(text, stage) == [password]
    assert found(text) == [f'db.example.com;Kennwort={password}']


def test_a_url_in_a_connection_string_parameter_is_left_alone() -> None:
    password = passwords(1)[0]
    assert found(f'Endpoint=sb://Ns2!.example.net/;SharedAccessKeyName=Root;SharedAccessKey={password}') == [password]


def test_placeholders_of_a_custom_form_are_delimiters() -> None:
    form = PlaceholderFormat('<<{kind}#{n}>>')
    stage = PasswordShapes(placeholder=form)
    assert stage.placeholder is form
    placeholder = form.render(Kind.TOKEN, 1)
    assert found(f'value {placeholder}{BASE}!x here', stage) == []
    assert found(f'value {placeholder} {BASE}!x here', stage) == [f'{BASE}!x']


def test_no_span_overlaps_a_placeholder_in_a_text_full_of_them() -> None:
    rng = random.Random(SEED)
    pieces = [DEFAULT_PLACEHOLDER.render(rng.choice(list(Kind)), rng.randint(1, 9)) for _ in range(40)]
    pieces += [synth.make_password(rng, 12) for _ in range(40)]
    rng.shuffle(pieces)
    text = ''.join(piece + rng.choice(['', ' ', '\n', '!', 'x']) for piece in pieces)
    placeholders = [(start, end) for start, end, _, _ in DEFAULT_PLACEHOLDER.finditer(text)]
    spans = PasswordShapes().detect(text)
    assert spans
    for span in spans:
        assert all(span.end < start or span.start > end for start, end in placeholders)


@given(st.text(alphabet=st.sampled_from([*synth.PASSWORD_ALPHABET, ' ', '\n', '`', '"', 'x', '\u0436']), max_size=80))
def test_every_span_holds_the_four_classes_in_printable_ascii(text: str) -> None:
    for span in PasswordShapes().detect(text):
        value = text[span.start : span.end]
        assert span.end - span.start >= 8
        assert value.isascii()
        assert value.isprintable()
        assert not any(character.isspace() or character in '`"\'' for character in value)
        assert any(character.islower() for character in value)
        assert any(character.isupper() for character in value)
        assert any(character.isdigit() for character in value)
        assert any(character in COUNTED_PUNCTUATION for character in value)


@given(st.integers(min_value=8, max_value=40), st.integers(min_value=0, max_value=2**32))
def test_a_password_from_the_unsplit_alphabet_is_found_whole(length: int, seed: int) -> None:
    password = whole_password(random.Random(seed), length)
    assert found(f'login with {password} today.') == [password]


def test_the_stage_redacts_through_the_redactor_and_a_second_pass_changes_nothing() -> None:
    first, second = passwords(2)
    text = f'old {first}, new {second} and old again {first}.'
    redactor = Redactor([PasswordShapes()])
    redaction = redactor.redact_with_findings(text)
    check_redaction(text, redaction)
    assert redaction.text == 'old [redacted password 1], new [redacted password 2] and old again [redacted password 1].'
    assert redactor.redact(redaction.text) == redaction.text

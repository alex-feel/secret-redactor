"""Tests of the stage that finds long high-entropy values, and of the harmless shapes it leaves alone."""

import random
import uuid
from typing import cast

import pytest
from hypothesis import given
from hypothesis import settings

from benchmark import synth
from secret_redactor import ConfigurationError
from secret_redactor import Kind
from secret_redactor import PlaceholderFormat
from secret_redactor import Redactor
from secret_redactor.stages import Entropy
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords
from secret_redactor.stages._harmless import is_harmless
from secret_redactor.stages._value_shapes import shannon_entropy
from tests.stages import russian
from tests.stages.chat_texts import assert_nothing_reported_beside_a_placeholder
from tests.stages.chat_texts import chat_texts

RNG = random.Random(41)
SECRET = ''.join(RNG.sample(synth.ALNUM, 24)) + synth.random_string(RNG, synth.ALNUM + '=/:+', 16)
"""A 40-character random value with inner punctuation; its entropy is well above 4 bits per character."""
SHORT = ''.join(RNG.sample(synth.ALNUM, 24))
"""Twenty-four distinct characters: entropy above 4 bits per character, length below the default minimum."""
GERMAN_WORDS = NamingWords(kinds={'password': ['kennwort']}, identifiers={'password': ['kennwort']})
"""Naming words of a language the built-in words do not cover."""


def found(text: str, stage: Entropy | None = None) -> list[str]:
    spans = (stage or Entropy()).detect(text)
    assert all(span.kind == Kind.SECRET for span in spans)
    return [text[span.start : span.end] for span in spans]


def test_a_long_random_value_is_found() -> None:
    assert found(f'use {SECRET} here') == [SECRET]


@pytest.mark.parametrize('mark', ['.', ',', ';', ':', '!', '?', ')', ']', '}', '>'])
def test_one_trailing_mark_before_whitespace_or_the_end_is_left_out(mark: str) -> None:
    assert found(f'use {SECRET}{mark} next') == [SECRET]
    assert found(f'use {SECRET}{mark}') == [SECRET]


def test_a_balanced_closer_and_inner_punctuation_stay_in() -> None:
    value = f'{SECRET[:20]}(x){SECRET[20:]}'

    assert found(f'{value} and {SECRET[:30]}){SECRET[30:]}') == [value, f'{SECRET[:30]}){SECRET[30:]}']


def test_a_mark_is_kept_when_stripping_it_would_leave_the_value_too_short() -> None:
    value = SECRET[:31] + '!'

    assert found(f'see {value} now') == [value]


def test_markdown_link_syntax_splits_a_token_and_a_relative_target_is_never_scored() -> None:
    assert found(f'[{SECRET}]({SECRET[::-1]})') == [SECRET]
    assert found(f'[the {SECRET}]({SECRET[::-1]} "Title")') == [SECRET]
    assert found(f'({SECRET})') == [SECRET]


LENIENT = Entropy(min_length=16, min_bits_per_char=3.0)
"""A stage that scores short, regular values too, so a value it leaves is left by definition, not by its score."""
TARGET = 'notes.md#version-2-stable-channel-build'


@pytest.mark.parametrize(
    'link',
    [
        f'[the release notes]({TARGET})',
        f'[the release notes]({TARGET}),',
        f'![the release diagram]({TARGET})',
        f'[the release notes]({TARGET} "Release 2")',
        f'(see [the release notes]({TARGET}))',
        f'[the notes]({TARGET}) and [the other notes](../{TARGET})',
        f'[release notes for **v2**]({TARGET}#more-3)',
    ],
)
def test_a_link_whose_label_has_several_words_leaves_its_target_alone(link: str) -> None:
    assert found(f'read {link} first', LENIENT) == []


def test_the_last_label_word_of_a_link_is_still_scored() -> None:
    assert found(f'read [the notes {SECRET}]({TARGET}) first') == [SECRET]


def test_a_label_opened_on_another_line_makes_no_link() -> None:
    assert found(f'[the release\nnotes]({SECRET})') == [SECRET]
    assert found(f'see a](b) [the release\nnotes]({SECRET})') == [SECRET]


@pytest.mark.parametrize(
    'identifier',
    [
        'Quarterly_Report_Final_v2.1.pdf',
        'feature/OPS-1234-add-login-flow-v2',
        'src/secret_redactor/stages/entropy_v2.py',
        'MAX_RETRY_COUNT_V2_FOR_THE_SERVICE',
        'registry.example.com/team/app:1.2.3',
        'release.manager2024@example.com',
        'BRANCH=feature/OPS-1234-add-login-flow-v2',
        'git.example.com/team/project/-/blob/main/src/app_v2/handlers.py',
        '/opt/app/releases/v12/shared/config/settings.yaml',
        'tests/stages/__init__.py::test_module_v2',
        'app::services::billing::InvoiceV2::render',
        'build_v2_release__candidate_final',
        r'D:\work\release-2024-05-01\artifacts\app-1.4.2-win-amd64.zip',
        r'C:\Users\me\source\repos\Project2024\src\Module1\bin\Debug\net8.0',
        r'\\fs01\projects2024\team-a\release-1.2.3\notes.txt',
        r'src\secret_redactor/stages\entropy_v2.py',
    ],
)
def test_identifier_like_values_are_left(identifier: str) -> None:
    assert found(f'see {identifier} now', LENIENT) == []


def test_generated_secrets_are_not_identifier_like() -> None:
    rng = random.Random(77)
    for _ in range(200):
        for value in (
            synth.make_password(rng, 32),
            synth.random_string(rng, synth.ALNUM, 31) + rng.choice(synth.DIGITS),
            synth.random_string(rng, synth.ALNUM, 12) + '-' + synth.random_string(rng, synth.ALNUM, 12) + '_9x',
        ):
            assert found(f'use {value} now', LENIENT) != [], value


def test_a_part_with_digits_before_letters_is_no_identifier_part() -> None:
    assert found('see build_v2_release_candidate_final now', LENIENT) == []
    assert found('see build_2v_release_candidate_final now', LENIENT) == ['build_2v_release_candidate_final']


def test_two_parts_are_not_identifier_like() -> None:
    assert found('see releasecandidate20_finalbuildnumber7 now', LENIENT) == ['releasecandidate20_finalbuildnumber7']
    assert found(r'see releasecandidate20\finalbuildnumber7 now', LENIENT) == [r'releasecandidate20\finalbuildnumber7']


def test_one_join_may_hold_several_backslashes() -> None:
    assert found(r'see build_v2\\release\\\candidate\final now', LENIENT) == []


SHAPED_31 = ('app/warmup/timeouts_cache_v2.go', 'INGEST_RETRY_BILLING_SCHEMA_306')
"""Identifier-like values one character shorter than the default `min_length`."""
SHAPED_30 = ('app/warmup/timeout_cache_v2.go', 'INGEST_RETRY_BILLING_SCHEMA_36')
"""Identifier-like values two characters shorter than the default `min_length`."""
SHAPED_OPENED = (
    'queue/billing/warmup/app_v18.ts',
    'queue/billing/warmup/app_v186.ts',
    'queue/billing/warmup/handlers/app_v18.ts',
    'INGEST_RETRY_BILLING_SCHEMA_306',
    'INGEST_RETRY_BILLING_SCHEMA_3061',
    'INGEST_RETRY_BILLING_SCHEMA_V2_LIMIT_306',
)
"""Identifier-like values of 31, 32 and 40 characters."""


@pytest.mark.parametrize('value', SHAPED_31)
@pytest.mark.parametrize('mark', [',', ';', ':', '!', '?', ')', '.'])
def test_an_identifier_like_value_is_left_with_a_mark_the_scored_form_keeps(value: str, mark: str) -> None:
    assert found(f'the bug is in {value}{mark} around the retry loop') == []
    assert found(f'the bug is in {value}{mark}') == []


@pytest.mark.parametrize('value', SHAPED_31 + SHAPED_30)
@pytest.mark.parametrize(('opener', 'closer'), [('(', ')'), ('[', ']')])
def test_an_identifier_like_value_is_left_inside_brackets_the_scored_form_keeps(value: str, opener: str, closer: str) -> None:
    assert found(f'the file {opener}{value}{closer} moved') == []
    assert found(f'the file {opener}{value}{closer}') == []
    assert found(f'the file {opener}see {value}{closer} moved') == []


@pytest.mark.parametrize('value', SHAPED_OPENED)
@pytest.mark.parametrize(('opener', 'closer'), [('(', ')'), ('[', ']')])
def test_an_identifier_like_value_is_left_after_a_bracket_whose_closer_comes_later(
    value: str, opener: str, closer: str
) -> None:
    assert found(f'the file {opener}{value} is the new one{closer} moved') == []


@pytest.mark.parametrize(
    'value', [str(uuid.UUID(int=0x1234567890ABCDEF1234567890ABCDEF)), 'secret_redactor-0.1.0-py3-none-any.whl']
)
@pytest.mark.parametrize(('opener', 'closer'), [('(', ')'), ('[', ']')])
def test_a_harmless_shape_is_left_after_a_bracket_whose_closer_comes_later(value: str, opener: str, closer: str) -> None:
    assert found(f'the file {opener}{value} is the new one{closer} moved') == []


def test_a_value_of_plain_runs_joined_by_hyphens_is_left_with_a_mark_as_it_is_without_one() -> None:
    for value in ('rjtw91-smB3-fpa98-wD375-oCYC038', 'rjtw91-smB3-fpa98-wD375-oCYCq038'):
        assert found(f'use {value} now') == [], value
        assert found(f'use {value}, now') == [], value


CLOSER_AND_MARK_FRAMES = (
    'see ({}). next',
    'see ({}), next',
    'see [{}]. next',
    'see [{}], next',
    '(see {}). Next',
    'it is here {}). Next',
    '(It is in {}.) Next',
    'see ({})! Next',
)
"""Sentences that put a closer and a sentence mark, in either order, after a value."""
SHAPED_AT_EVERY_LENGTH = (
    'app/warmup/timeouts_cache_v2.go',
    'app/warmup/timeouts_cache_v22.go',
    'services/warmup/timeouts_cache_v2.go',
    'services/billing/warmup/caches_v2.go',
    'INGEST_RETRY_BILLING_SCHEMA_306',
    'INGEST_RETRY_BILLING_SCHEMA_3061',
    'INGEST_RETRY_BILLING_SCHEMA_V2_30612',
    'INGEST_RETRY_BILLING_SCHEMA_V2_LIMIT_306',
)
"""A path and a constant name of 31, 32, 36 and 40 characters."""
RANDOM_40 = synth.random_string(random.Random(20261211), synth.ALNUM, 40)
"""An unbroken random value of 40 letters and digits."""


@pytest.mark.parametrize('value', SHAPED_AT_EVERY_LENGTH)
@pytest.mark.parametrize('frame', CLOSER_AND_MARK_FRAMES)
def test_an_identifier_like_value_is_left_before_a_closer_and_a_mark(value: str, frame: str) -> None:
    assert len(value) in {31, 32, 36, 40}

    assert found(frame.format(value)) == []


@pytest.mark.parametrize(
    ('frame', 'reported'),
    [
        ('see ({}). next', '{})'),
        ('see ({}), next', '{})'),
        ('see [{}]. next', '{}]'),
        ('see [{}], next', '{}]'),
        ('(see {}). Next', '{})'),
        ('it is here {}). Next', '{})'),
        ('(It is in {}.) Next', '{}.'),
        ('see ({})! Next', '{})'),
    ],
)
def test_a_random_value_before_a_closer_and_a_mark_keeps_one_of_them_in_its_finding(frame: str, reported: str) -> None:
    assert found(frame.format(RANDOM_40)) == [reported.format(RANDOM_40)]


@pytest.mark.parametrize('value', ['rjtwq91-smBkd3-fpa98-wD375-oCYC3', 'rjtwq91-smBkd3-fpa98-wDxz375-oCYCq038-k7'])
@pytest.mark.parametrize('frame', CLOSER_AND_MARK_FRAMES)
def test_a_value_of_plain_runs_joined_by_hyphens_is_left_before_a_closer_and_a_mark(value: str, frame: str) -> None:
    assert found(frame.format(value)) == []


@pytest.mark.parametrize('value', ['app/warmup/timeouts_cache_v2.go', 'services/billing/app/warmup/timeouts_cache_v2.go'])
def test_an_identifier_like_value_whose_tail_a_closing_quote_or_backtick_ends_is_left_as_glued_from_plain_parts(
    value: str,
) -> None:
    assert found(f'see `{value},` now') == []
    assert found(f'see "({value})." now') == []
    assert found(f'see ({value}). now') == []


@pytest.mark.parametrize('prefix', ['', '(set '])
def test_an_assignment_whose_value_is_identifier_like_before_a_closer_and_a_mark_is_left(prefix: str) -> None:
    assert found(f'{prefix}CONFIG_PATH=services/billing/app/warmup/timeouts_cache_v2.go). next') == []


UNDER_THE_THRESHOLD = 'aB3dE5gH7jK9mN1pa'
"""Seventeen letters and digits, one of them twice: under the default score alone, above it with a closer added."""


@pytest.mark.parametrize('frame', ['set {} now', *CLOSER_AND_MARK_FRAMES])
def test_an_assignment_whose_value_scores_under_the_threshold_is_left_before_a_closer_and_a_mark(frame: str) -> None:
    assert shannon_entropy(UNDER_THE_THRESHOLD) < Entropy().min_bits_per_char < shannon_entropy(UNDER_THE_THRESHOLD + ')')

    assert found(frame.format(f'SERVICE_BUILD_LABEL={UNDER_THE_THRESHOLD}')) == []


@pytest.mark.parametrize(
    ('frame', 'reported'),
    [('set {} now', '{}'), ('see ({}). next', '{})'), ('see [{}], next', '{}]'), ('(It is in {}.) Next', '{}.')],
)
def test_an_assignment_whose_value_passes_the_threshold_is_found_before_a_closer_and_a_mark(frame: str, reported: str) -> None:
    assignment = 'SERVICE_BUILD_LABEL=aB3dE5gH7jK9mN1pQ'

    assert found(frame.format(assignment)) == [reported.format(assignment)]


NEAR_MINIMUM_NAME = 'BUILD_CACHE_LAYOUT_MODE'
"""A setting name that names no secret, so a passing whole assignment is reported with its name."""


def near_minimum_value(length: int) -> str:
    return synth.random_string(random.Random(20261212 + length), synth.ALNUM, length)


@pytest.mark.parametrize(
    ('length', 'bare', 'closer_and_mark', 'mark_and_closer', 'mark'),
    [
        (30, '{name}={value}', '{value}).', '{value}.)', '{name}={value}'),
        (31, '{name}={value}', '{value})', '{value}.', '{value}.'),
        (32, '{value}', '{value})', '{value}.', '{value}'),
    ],
)
def test_a_value_just_short_of_the_minimum_length_is_scored_with_the_punctuation_that_lifts_it_to_the_minimum(
    length: int, bare: str, closer_and_mark: str, mark_and_closer: str, mark: str
) -> None:
    value = near_minimum_value(length)
    fields = {'name': NEAR_MINIMUM_NAME, 'value': value}
    assignment = f'{NEAR_MINIMUM_NAME}={value}'

    assert found(f'set {assignment} next') == [bare.format(**fields)]
    assert found(f'set {assignment}). next') == [closer_and_mark.format(**fields)]
    assert found(f'(set {assignment}.) next') == [mark_and_closer.format(**fields)]
    assert found(f'set {assignment}. next') == [mark.format(**fields)]


@pytest.mark.parametrize(('opener', 'closer'), [('(', ')'), ('[', ']')])
def test_a_leading_opener_without_its_closer_belongs_to_the_value(opener: str, closer: str) -> None:
    for value in (opener + SECRET[:31], opener + SECRET, f'{opener}{SECRET[:20]}({SECRET[20:30]}'):
        for mark in ('.', ',', ''):
            assert found(f'the value is {value}{mark} next') == [value], (value, mark)
    assert found(f'the value is [{SECRET[:31]}) next') == [f'[{SECRET[:31]}']
    assert found(f'the value is ({SECRET[:30]}] next') == [f'({SECRET[:30]}]']
    nested = f'({SECRET[:20]}({SECRET[20:30]}}})'
    assert found(f'the value is {nested} next') == [nested]
    assert found(f'the value is {opener}{SECRET}{closer} next') == [SECRET]


@pytest.mark.parametrize(('opener', 'closer'), [('(', ')'), ('[', ']')])
def test_a_leading_opener_with_its_closer_is_kept_when_dropping_it_would_leave_the_value_too_short(
    opener: str, closer: str
) -> None:
    value = f'{opener}{SECRET[:31]}{closer}'

    assert found(f'the value is {value} next') == [value]


@pytest.mark.parametrize('middle', [16, 1, 30])
def test_a_value_holding_link_syntax_is_scored_whole_when_no_piece_passes(middle: int) -> None:
    value = f'{SECRET[:middle]}]({SECRET[middle:30]}'

    assert found(f'the value is {value}, next') == [value]
    assert found(f'the value is [{value}, next') == [value]


@pytest.mark.parametrize(
    'link',
    [
        '[v2.14.0](docs/v2.14.0.md#notes-3)',
        '[RFC-7231](specs/rfc7231.html#s-6.5)',
        '[issue-4821](notes/incident-4821.md)',
        '[step-3](guide/install-3.md#port-8080),',
        '([PR#1234](../changes/1234-fix.md))',
        '[v1.2.3](CHANGELOG.md#v123-2026-01-15)[CVE-2026-1234](advisories/x.md)',
        '[[RFC-7231]](specs/rfc7231.html#s-6.5)',
        'handlers[event_types[0]](payload_v2,ctx)',
    ],
)
def test_relative_markdown_links_with_short_parts_are_left(link: str) -> None:
    assert found(f'see {link} for details') == []


def test_url_tokens_are_not_scored() -> None:
    assert found(f'https://example.com/download/{SECRET}/file.pdf') == []
    assert found(f'[the file](https://example.com/{SECRET})') == []


def test_an_assignment_value_is_reported_without_its_name() -> None:
    assert found(f'SETTING={SECRET}') == [SECRET]
    assert found(f'setting: {SECRET}') == [SECRET]


def test_a_value_with_a_separator_after_a_name_like_start_is_found_whole() -> None:
    value = f'Ab={SECRET[:29]}'

    assert found(f'the key {value}.') == [value]


def test_a_long_name_with_a_short_random_value_is_found_whole() -> None:
    assert found(f'SOME_SETTING_NAME={SHORT}') == [f'SOME_SETTING_NAME={SHORT}']


@pytest.mark.parametrize('name', ['DB_PASSWORD', 'apiToken', 'app.secret', 'SECRET_KEY', 'AWS_SECRET_ACCESS_KEY'])
def test_an_assignment_whose_name_names_a_secret_is_never_reported_whole(name: str) -> None:
    assert found(f'{name}={SHORT}') == [SHORT]
    assert found(f'{name}={SHORT}.') == [SHORT]
    assert found(f'{name}={SECRET}') == [SECRET]
    assert found(f'{name}=LONG_SETTING_VALUE_FOR_THE_SERVICE_10') == []


@pytest.mark.parametrize('middle', [4, 12])
def test_a_secret_named_value_holding_link_syntax_keeps_its_name_out(middle: int) -> None:
    value = f'{SHORT[:middle]}]({SHORT[middle:20]}'

    assert found(f'DB_PASSWORD={value}') == [value]
    assert found(f'Server=db.example.com;Database=orders;Uid=app;Pwd={value};') == []


def test_an_assignment_whose_name_names_no_secret_is_still_scored_whole() -> None:
    assert found(f'API_KEY_PROD={SHORT}') == [f'API_KEY_PROD={SHORT}']


def test_names_that_name_a_secret_follow_the_naming_words_setting() -> None:
    words = NamingWords.builtin().merged(GERMAN_WORDS)
    stage = Entropy(naming_words=words)

    assert stage.naming_words is words
    assert found(f'DB_KENNWORT={SHORT}', stage) == [SHORT]
    assert found(f'DB_KENNWORT={SHORT}') == [f'DB_KENNWORT={SHORT}']
    assert found(f'Server=db.example.com;Kennwort={SECRET}', stage) == [SECRET]


def test_a_pipeline_with_added_naming_words_masks_only_the_value() -> None:
    words = NamingWords.builtin().merged(GERMAN_WORDS)
    redactor = Redactor([KeyValues(naming_words=words), Keywords(naming_words=words), Entropy(naming_words=words)])

    assert redactor.redact(f'DB_KENNWORT={SHORT}') == 'DB_KENNWORT=[redacted password 1]'
    assert redactor.redact(f'Server=db.example.com;Kennwort={SHORT}') == (
        'Server=db.example.com;Kennwort=[redacted password 1]'
    )


@pytest.mark.parametrize(
    'template',
    [
        'Host=db.example.com;Port=5432;Database=orders;Username=app;Password={value}',
        'Server=db.example.com;Database=orders;Uid=app;Pwd={value};',
        'cache.example.net:6380,password={value},ssl=True,abortConnect=False',
        'Data Source=db.example.com,1433;Initial Catalog=orders;User ID=app;Password={value};Encrypt=True',
    ],
)
def test_a_connection_string_is_scored_one_parameter_value_at_a_time(template: str) -> None:
    assert found(template.format(value=SHORT)) == []
    assert found(template.format(value=SECRET)) == [SECRET]


def test_a_parameter_value_is_scored_without_the_semicolon_that_closes_the_connection_string() -> None:
    assert found(f'Server=db.example.com;Uid=app;Pwd={SECRET[:31]};') == []
    assert found(f'Server=db.example.com;Uid=app;Pwd={SECRET[:32]};') == [SECRET[:32]]


@pytest.mark.parametrize('prefix', ['host=db.example.com password=', 'Password=', 'pwd='])
def test_a_password_parameter_of_its_own_token_is_scored_without_the_semicolon_that_closes_it(prefix: str) -> None:
    assert found(f'{prefix}{SECRET[:31]}; next') == [SECRET[:31]]
    assert found(f'{prefix}{SECRET[:32]};') == [SECRET[:32]]


def test_any_other_assignment_keeps_its_closing_semicolon() -> None:
    assert found(f'export DB_PASSWORD={SECRET[:31]};') == [f'{SECRET[:31]};']


@pytest.mark.parametrize('name', ['h [redacted token 1]', '[redacted token 1]', 'h So[redacted token 1] Info'])
def test_the_token_that_would_hold_the_equals_sign_of_a_name_running_through_a_placeholder_is_not_scored(name: str) -> None:
    text = f'Pass=abc;{name} Source={SHORT}Xy7z9Q'

    assert found(text) == []
    assert found(text.replace(' Source=', ' source=')) == [f'source={SHORT}Xy7z9Q']


def test_an_assignment_is_judged_by_its_value_without_the_trailing_mark() -> None:
    value = f'{synth.LOWER_ALNUM[10:25]}.'
    whole = f'ZQ9RW4KT8YP3VM7X={value}'

    assert found(f'set {whole}. next') == [whole]


def test_a_name_with_a_regular_value_reads_as_an_assignment() -> None:
    assert found('LONG_SETTING_NAME_FOR_THE_SERVICE_LIMIT=10') == []
    assert found('EXTREMELY_LONG_SETTING_NAME_FOR_SERVICE=aaaaaaaa1') == []


@pytest.mark.parametrize(
    'name',
    [
        'NEXT_PUBLIC_GOOGLE_ANALYTICS_GA4_MEASUREMENT_ID',
        'AWS_S3_BUCKET_NAME_FOR_USER_UPLOADS',
        'SPRING_DATASOURCE_HIKARI_MAXIMUM_POOL_SIZE_V2',
    ],
)
@pytest.mark.parametrize('separator', ['=', ':', ':=', '=='])
def test_a_setting_name_with_an_empty_value_is_judged_without_its_separator(name: str, separator: str) -> None:
    assert found(f'{name}{separator}') == []
    assert found(f'{name}{separator}\nNEXT=1') == []


@pytest.mark.parametrize('padding', ['=', '=='])
def test_an_encoded_value_that_ends_in_padding_is_found_with_its_padding(padding: str) -> None:
    body = 'Q' + synth.random_string(random.Random(len(padding)), synth.ALNUM, 41)
    value = f'{body}{padding}'

    assert found(f'the key is {value} now') == [value]
    assert found(f'the key is {value}.') == [value]


@pytest.mark.parametrize(
    ('frame', 'reported'),
    [
        ('see ({}). next', '{})'),
        ('see ({}), next', '{})'),
        ('see [{}]. next', '{}]'),
        ('see [{}], next', '{}]'),
        ('(see {}). Next', '{})'),
        ('it is here {}). Next', '{})'),
        ('(It is in {}.) Next', '{}.'),
        ('see ({})! Next', '{})'),
    ],
)
@pytest.mark.parametrize('padding', ['=', '=='])
def test_an_encoded_value_that_ends_in_padding_is_found_with_its_padding_before_a_closer_and_a_mark(
    padding: str, frame: str, reported: str
) -> None:
    assert frame in CLOSER_AND_MARK_FRAMES
    value = 'Q' + synth.random_string(random.Random(len(padding)), synth.ALNUM, 41) + padding

    assert found(frame.format(value)) == [reported.format(value)]


@pytest.mark.parametrize('frame', CLOSER_AND_MARK_FRAMES)
def test_a_template_name_with_an_empty_value_before_a_closer_and_a_mark_is_left(frame: str) -> None:
    assert found('(set DATABASE_URL=). next') == []
    assert found(frame.format('DATABASE_URL=')) == []
    assert found(frame.format('SPRING_DATASOURCE_HIKARI_MAXIMUM_POOL_SIZE_V2==')) == []


@pytest.mark.parametrize(
    'identifier',
    [
        'this_is_a_very_long_snake_case_identifier_name',
        'this-is-a-very-long-kebab-case-identifier-name',
        'thisIsAVeryLongCamelCaseIdentifierNameForTests',
        'ThisIsAVeryLongPascalCaseIdentifierNameForTests',
    ],
)
def test_long_identifiers_without_digits_are_left(identifier: str) -> None:
    assert found(identifier) == []


def test_values_without_a_letter_or_without_a_digit_are_left() -> None:
    lenient = Entropy(min_bits_per_char=3.0)

    assert found(synth.random_string(RNG, synth.DIGITS + '-:/.', 40), lenient) == []
    assert found(synth.random_string(RNG, synth.LETTERS + '-_+', 40), lenient) == []
    assert found(synth.random_string(RNG, synth.LETTERS + synth.DIGITS, 40), lenient) != []


def test_the_threshold_is_reached_at_equality() -> None:
    value = ''.join(random.Random(2).sample(synth.ALNUM, 32))

    assert found(value, Entropy(min_bits_per_char=5.0)) == [value]


def test_hexadecimal_ids_digests_uuids_and_package_files_are_left() -> None:
    rng = random.Random(5)
    digest = synth.make_hex(rng, 64)
    texts = [
        synth.make_hex(rng, 40),
        synth.make_hex(rng, 64).upper(),
        f'sha256:{digest}',
        f'registry.example.com/team/app@sha256:{digest}',
        str(uuid.UUID(int=rng.getrandbits(128))),
        'quickcache_plus-12.4.0rc1-1-cp313-cp313-manylinux_2_17_x86_64.whl',
        'textflow_reader-3.14.159b2.tar.gz',
    ]
    lenient = Entropy(min_bits_per_char=3.0)
    for text in texts:
        assert found(text, lenient) == [], text
    assert found(f'{texts[0]}g', lenient) == [f'{texts[0]}g']


def test_an_assignment_whose_value_has_a_harmless_shape_is_not_scored_whole() -> None:
    rng = random.Random(8)
    digest = synth.make_hex(rng, 64)
    lenient = Entropy(min_bits_per_char=3.5)
    texts = [
        f'COMMIT={synth.make_hex(rng, 40)}',
        f'COMMIT={synth.make_hex(rng, 40)}.',
        f'DIGEST=sha256:{digest}',
        f'IMAGE=registry.example.com/team/app@sha256:{digest}',
        f'--hash=sha256:{digest}',
        'TEMPLATE=${A_VERY_LONG_ENVIRONMENT_VARIABLE_NAME_2024}',
    ]
    for text in texts:
        assert found(text, lenient) == [], text


def test_harmless_shapes_must_match_the_whole_value() -> None:
    digest = synth.make_hex(random.Random(9), 64)
    text = f'sha256:{digest}x'

    assert is_harmless(f'sha256:{digest}', 0, 71)
    assert not is_harmless(text, 0, len(text))


@pytest.mark.parametrize(
    'frame',
    [
        'org.example.queue.Sender.runOnce(Sender.java:243)',
        'ExportTask3.runBatch(ExportTask3.java:9)',
        'java.base/java.lang.Thread.run(Thread.java:840)',
        'reports@3.1/org.example.reports.Exporter.write(Exporter.java:118)',
        'org.example.plugins.loader/reports@3.1/org.example.reports.Exporter.write(Exporter.java:118)',
        'org.example.plugins.loader/reports/org.example.reports.Exporter.write(Exporter.java:118)',
        'app//org.example.web.Handler.handle(Handler.java:57)',
        'org.example.JobRunner$Worker.lambda$run$0(JobRunner.java:77)',
        'org.example.cache.Store.<init>(Store.java:31)',
        'org.example.cache.RegionStore.<clinit>(RegionStore.java:31)',
        'org.example.jobs.Scheduler.tick(Scheduler.kt:12)',
    ],
)
def test_a_stack_frame_with_a_source_line_is_left(frame: str) -> None:
    assert found(f'    at {frame}') == []
    assert found(frame) == []


def test_a_stack_frame_whose_names_hold_letters_of_another_alphabet_is_left() -> None:
    frame = f'org.example.{russian.QUEUE}.{russian.SENDER}2.{russian.RUN_ONCE}({russian.SENDER}2.java:243)'
    without_line = frame.replace(':243', '')
    assert found(without_line) == []
    assert found(f'    at {frame}') == []
    assert found(frame) == []


@pytest.mark.parametrize(
    'frame',
    ['org.example.queue.Sender.runOnce(Sender.java:243)', 'org.example.queue.Sender2.runOnce(Sender2.java:243)'],
)
@pytest.mark.parametrize('template', ['see ({}). next', '({})', 'the frame ({} is where it stops) moved'])
def test_a_stack_frame_in_brackets_or_before_a_sentence_mark_is_left(frame: str, template: str) -> None:
    assert found(template.format(frame)) == []


@pytest.mark.parametrize(
    'value',
    [
        '/org.example.queue.Sender.runOnce(Sender.java:243)',
        'org.example..queue.Sender.runOnce(Sender.java:243)',
        'org.example.queue.Sender.runOnce(Sender.java:243)x',
        'org.example.queue.Sender.runOnce(Sender.java:24x3)',
        'org.example.plugins.loader/reports@3.1/extra/org.example.Exporter.write(Exporter.java:118)',
    ],
)
def test_a_value_outside_the_frame_grammar_is_no_harmless_shape(value: str) -> None:
    assert not is_harmless(value, 0, len(value))


def test_inert_values_are_left() -> None:
    assert found('${A_VERY_LONG_ENVIRONMENT_VARIABLE_NAME_2024}') == []
    assert found('{.items[0].data.A_VERY_LONG_FIELD_NAME_2024}') == []


def test_values_in_a_token_a_placeholder_borders_are_left() -> None:
    assert found(f'{SECRET}](notes.md)[redacted token 1]') == []
    assert found(f'{SECRET}](notes.md) [redacted token 1]') == [SECRET]
    assert found(f'{SECRET}[redacted token 1]') == []
    assert found(f'NAME=[redacted token 1]{SECRET}') == []
    assert found(f'[redacted token 1]Password={SECRET}') == []
    assert found(f'x [redacted token 1]=Host=db;Port=1;Options={SECRET}') == []


def test_a_second_pass_finds_nothing_new_once_a_value_with_a_link_target_of_plain_parts_is_replaced_whole() -> None:
    redactor = Redactor([Entropy()])
    text = f'{SHORT}{SHORT}_DB_PASSWORD=amWXX<aWOJy2pN=](notes.md#version-2-stable-channel-build)'

    once = redactor.redact(text)

    assert once == f'{SHORT}{SHORT}_DB_PASSWORD=[redacted secret 1]'
    assert redactor.redact(once) == once


def test_thresholds_are_settings() -> None:
    assert found(f'use {SHORT}') == []
    assert found(f'use {SHORT}', Entropy(min_length=24)) == [SHORT]
    assert found(f'use {SECRET}', Entropy(min_bits_per_char=6.0)) == []
    with pytest.raises(ConfigurationError, match='min_length'):
        Entropy(min_length=0)
    with pytest.raises(ConfigurationError, match='min_bits_per_char'):
        Entropy(min_bits_per_char=-1.0)


FIELD_VALUE = 'K' + synth.random_string(random.Random(20261226), synth.ALNUM, 32) + '7'
"""A made-up random value of 34 letters and digits for a run of fields joined by `&`."""


def test_the_letters_of_a_field_name_that_can_be_cut_are_a_setting() -> None:
    stage = Entropy(min_field_name_letters=3)

    assert Entropy().min_field_name_letters == 2
    assert stage.min_field_name_letters == 3
    assert found(f'username=bob&token={FIELD_VALUE}&scope=read') == [FIELD_VALUE]
    assert found(f'username=bob&token={FIELD_VALUE}&sc=read', stage) == [f'{FIELD_VALUE}&sc=read']


@pytest.mark.parametrize('value', [0, -1, True, 2.0, '2', None])
def test_a_field_name_letter_count_that_is_no_integer_of_one_or_more_is_refused(value: object) -> None:
    with pytest.raises(ConfigurationError, match='min_field_name_letters must be an integer of 1 or more'):
        Entropy(min_field_name_letters=cast('int', value))


def test_the_stage_recognizes_its_own_placeholder_form() -> None:
    stage = Entropy(placeholder=PlaceholderFormat('<<{kind}#{n}>>'))

    assert found(f'{SECRET}<<token#1>>', stage) == []


@settings(max_examples=200, deadline=None)
@given(chat_texts())
def test_nothing_is_reported_beside_a_placeholder(text: str) -> None:
    assert_nothing_reported_beside_a_placeholder(Entropy(), text)

"""Tests of the `TokenShapes` stage."""

import random
import re

import pytest
from hypothesis import given
from hypothesis import settings
from hypothesis import strategies as st

from benchmark import synth
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._placeholders import PlaceholderFormat
from secret_redactor._stage import Stage
from secret_redactor._types import Kind
from secret_redactor._types import Span
from secret_redactor.errors import ConfigurationError
from secret_redactor.stages import TokenShape
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import builtin_token_shapes

SHAPES = builtin_token_shapes()
SHAPE_IDS = [shape.id for shape in SHAPES]
BOUNDARY_GUARDS = ('(?<![A-Za-z0-9_])', '(?<![A-Za-z0-9_-])')
ALPHABET_END = '(?![A-Za-z0-9_+/=-])'
ALPHABET_ENDED = [shape for shape in SHAPES if shape.pattern.endswith(ALPHABET_END)]
OUTSIDE_AZURE = [shape for shape in SHAPES if shape.id != 'azure-ad-client-secret']
CYRILLIC_WORD = '\u043f\u0430\u0440\u043e\u043b\u044c'
"""The Russian word for 'password', written with escapes so the source holds only ASCII."""


def token_for(shape: TokenShape, salt: str = '') -> str:
    return synth.make_token(shape, random.Random(f'{shape.id}-{salt}'))


def shape_named(shape_id: str) -> TokenShape:
    return next(shape for shape in SHAPES if shape.id == shape_id)


def spans_of(stage: TokenShapes, text: str) -> list[tuple[str, str]]:
    return sorted((text[span.start : span.end], span.kind) for span in stage.detect(text))


def guarded_before(shape: TokenShape) -> bool:
    return shape.pattern.removeprefix('(?i)').startswith(BOUNDARY_GUARDS)


def test_stage_has_its_name_and_the_default_placeholder_form() -> None:
    stage = TokenShapes()
    assert stage.name == 'token-shapes'
    assert stage.placeholder is DEFAULT_PLACEHOLDER
    assert isinstance(stage, Stage)


@pytest.mark.parametrize('shape', SHAPES, ids=SHAPE_IDS)
def test_every_built_in_shape_finds_a_made_token_in_a_sentence(shape: TokenShape) -> None:
    token = token_for(shape)
    text = f'the new value is {token} and it works'
    start = text.index(token)
    assert Span(start, start + len(token), shape.kind) in TokenShapes().detect(text)


@pytest.mark.parametrize('shape', SHAPES, ids=SHAPE_IDS)
@pytest.mark.parametrize(('before', 'after'), [('`', '`'), ('"', '"'), ("'", "'"), ('', ''), ('\n', '\n')])
def test_a_token_is_found_between_delimiters_and_at_the_edges(shape: TokenShape, before: str, after: str) -> None:
    token = token_for(shape, 'edges')
    text = f'{before}{token}{after}'
    assert (token, shape.kind) in spans_of(TokenShapes([shape]), text)


@pytest.mark.parametrize('shape', [shape for shape in SHAPES if shape.prefixes], ids=lambda shape: shape.id)
def test_a_token_whose_prefix_lost_its_last_character_is_not_found(shape: TokenShape) -> None:
    checked = 0
    for salt in range(12):
        token = token_for(shape, str(salt))
        prefix = next(prefix for prefix in shape.prefixes if token.lower().startswith(prefix.lower()))
        if token[len(prefix)].lower() == prefix[-1].lower():
            continue
        near_miss = prefix[:-1] + token[len(prefix) :]
        assert TokenShapes([shape]).detect(f'value {near_miss} here') == []
        checked += 1
    assert checked >= 6


@pytest.mark.parametrize(
    ('shape_id', 'near_miss'),
    [
        ('telegram-bot-token', '1234:A' + 'b' * 34),
        ('telegram-bot-token', '123456789:a' + 'b' * 34),
        ('azure-ad-client-secret', 'abc1Q-' + 'd' * 32),
        ('stripe-access-token', 'sk_demo_' + 'a1' * 12),
        ('aws-access-token', 'AKIA' + 'B' * 15),
        ('jwt', 'ey' + 'a' * 20 + '.' + 'b' * 20 + '.' + 'c' * 12),
    ],
)
def test_structural_near_misses_are_not_found(shape_id: str, near_miss: str) -> None:
    assert TokenShapes([shape_named(shape_id)]).detect(f'value {near_miss} here') == []


def test_telegram_token_is_found_right_after_bot_in_an_api_path() -> None:
    token = token_for(shape_named('telegram-bot-token'))
    text = f'curl https://api.example.com/bot{token}/getMe'
    assert spans_of(TokenShapes(), text) == [(token, Kind.TOKEN)]


def test_a_bot_id_longer_than_sixteen_digits_is_no_telegram_token() -> None:
    shape = shape_named('telegram-bot-token')
    body = token_for(shape).partition(':')[2]
    assert TokenShapes([shape]).detect(f'value {"1" * 17}:{body} here') == []
    assert spans_of(TokenShapes([shape]), f'value {"1" * 16}:{body} here') == [(f'{"1" * 16}:{body}', Kind.TOKEN)]


@pytest.mark.parametrize('shape', [shape for shape in SHAPES if shape.id != 'azure-ad-client-secret'], ids=lambda s: s.id)
def test_a_token_glued_after_cyrillic_text_is_found(shape: TokenShape) -> None:
    token = token_for(shape, 'cyrillic')
    assert (token, shape.kind) in spans_of(TokenShapes([shape]), f'{CYRILLIC_WORD}{token} ok')


def test_the_azure_shape_needs_a_delimiter_before_it_as_in_its_source() -> None:
    shape = shape_named('azure-ad-client-secret')
    token = token_for(shape)
    assert TokenShapes([shape]).detect(f'{CYRILLIC_WORD}{token} ok') == []
    assert spans_of(TokenShapes([shape]), f'secret={token} ok') == [(token, shape.kind)]


@pytest.mark.parametrize('shape', OUTSIDE_AZURE, ids=lambda shape: shape.id)
def test_a_token_glued_before_cyrillic_text_is_found(shape: TokenShape) -> None:
    token = token_for(shape)
    assert spans_of(TokenShapes([shape]), f'ok {token}{CYRILLIC_WORD}') == [(token, shape.kind)]


@pytest.mark.parametrize('shape', OUTSIDE_AZURE, ids=lambda shape: shape.id)
@pytest.mark.parametrize('after', [',', '.', ')', '&', ':', '<', '*', '!', '?', ']', '|'])
def test_a_token_is_found_whole_right_before_punctuation(shape: TokenShape, after: str) -> None:
    token = token_for(shape, 'punctuation')
    assert spans_of(TokenShapes([shape]), f'use {token}{after} then go on') == [(token, shape.kind)]


def test_a_token_is_found_as_a_query_value_before_the_next_parameter() -> None:
    shape = shape_named('gcp-api-key')
    token = token_for(shape)
    text = f'https://api.example.com/v1/items?key={token}&page=2'
    assert spans_of(TokenShapes([shape]), text) == [(token, Kind.API_KEY)]


def test_the_shapes_that_end_at_the_token_alphabet_are_the_reviewed_ones() -> None:
    assert sorted(shape.id for shape in ALPHABET_ENDED) == [
        'anthropic-admin-api-key',
        'anthropic-api-key',
        'axiom-token',
        'checkout-secret-key',
        'databricks-api-token',
        'digitalocean-access-token',
        'digitalocean-pat',
        'doppler-audit-token',
        'doppler-cli-token',
        'doppler-personal-token',
        'doppler-scim-token',
        'doppler-service-account-identity-token',
        'doppler-service-account-token',
        'doppler-service-token',
        'gcp-api-key',
        'heroku-api-key-v2',
        'hubspot-private-app-token',
        'huggingface-access-token',
        'huggingface-organization-api-token',
        'jwt',
        'langfuse-secret-key',
        'launchdarkly-api-token',
        'launchdarkly-sdk-key',
        'notion-api-token',
        'npm-access-token',
        'openai-api-key',
        'plaid-access-token',
        'plaid-processor-token',
        'robinhood-crypto-api-key',
        'sendgrid-api-token',
        'sentry-user-token',
        'square-access-token',
        'stripe-access-token',
        'vault-batch-token',
        'vault-service-token',
    ]


@pytest.mark.parametrize('shape_id', ['anthropic-api-key', 'gcp-api-key', 'jwt', 'square-access-token', 'stripe-access-token'])
@pytest.mark.parametrize('after', ['a', '7', '_', '-', '+', '/', '='])
def test_a_match_never_stops_in_front_of_a_character_of_the_token_alphabet(shape_id: str, after: str) -> None:
    shape = shape_named(shape_id)
    assert shape in ALPHABET_ENDED
    token = token_for(shape, 'continued')
    text = f'use {token}{after}'
    token_end = len('use ') + len(token)
    assert all(span.end != token_end for span in TokenShapes([shape]).detect(text))


def test_a_token_like_stretch_inside_a_base64_run_is_not_found() -> None:
    shape = shape_named('gcp-api-key')
    token = token_for(shape)
    assert TokenShapes([shape]).detect(f'data: QUJD/{token}+RUZH/R0hJ== end') == []


@pytest.mark.parametrize('after', [',', ')', '<', ' '])
def test_the_azure_shape_ends_at_a_delimiter_as_in_its_source(after: str) -> None:
    shape = shape_named('azure-ad-client-secret')
    token = token_for(shape)
    assert spans_of(TokenShapes([shape]), f'secret={token}{after}') == [(token, shape.kind)]


@pytest.mark.parametrize('shape', SHAPES, ids=SHAPE_IDS)
def test_inside_a_longer_run_only_shapes_without_a_source_boundary_match(shape: TokenShape) -> None:
    token = token_for(shape, 'run')
    found = spans_of(TokenShapes([shape]), f'value xq{token} here')
    if guarded_before(shape) or shape.id == 'azure-ad-client-secret':
        assert found == []
    else:
        assert found == [(token, shape.kind)]


@pytest.mark.parametrize(
    'shape_id', ['github-pat', 'github-oauth', 'twilio-api-key', 'shopify-access-token', 'age-secret-key']
)
def test_a_shape_without_a_source_boundary_masks_its_prefix_and_body_inside_a_longer_run(shape_id: str) -> None:
    shape = shape_named(shape_id)
    token = token_for(shape, 'glued')
    assert spans_of(TokenShapes([shape]), f'value xq{token}Ab3d here') == [(token, shape.kind)]


def test_two_tokens_give_two_spans() -> None:
    first = token_for(shape_named('github-pat'), 'one')
    second = token_for(shape_named('github-pat'), 'two')
    text = f'{first} then {second}'
    assert spans_of(TokenShapes(), text) == sorted([(first, Kind.TOKEN), (second, Kind.TOKEN)])


def test_text_without_tokens_gives_nothing() -> None:
    assert TokenShapes().detect('the build passed and the release notes are ready') == []
    assert TokenShapes().detect('') == []


def test_a_match_that_shares_a_character_with_a_placeholder_is_not_reported() -> None:
    stage = TokenShapes([TokenShape('bracketed', r'K\S+', Kind.TOKEN)])
    assert stage.detect('K123[redacted token 1]') == []
    assert spans_of(stage, 'K123 [redacted token 1]') == [('K123', Kind.TOKEN)]


@pytest.mark.parametrize('template', ['[redacted token 1]{token}', '{token}[redacted token 1]', 'x[redacted token 1]y{token}'])
def test_a_token_in_a_token_a_placeholder_borders_is_not_reported(template: str) -> None:
    token = token_for(shape_named('github-pat'))
    text = template.format(token=token)
    assert TokenShapes().detect(text) == []
    assert spans_of(TokenShapes(), text.replace('[redacted token 1]', ' [redacted token 1] ')) == [(token, Kind.TOKEN)]


def test_a_token_glued_in_front_of_a_placeholder_stays_unreported_on_every_pass() -> None:
    first = token_for(shape_named('aws-access-token'))
    second = token_for(shape_named('telegram-bot-token'))
    stage = TokenShapes()
    text = first + second

    [span] = stage.detect(text)
    assert span.end == len(text)
    assert text[span.start :].endswith(second)
    assert stage.detect(f'{text[: span.start]}[redacted token 1]') == []
    assert stage.detect(f'{first} [redacted token 1]') == [Span(0, len(first), Kind.TOKEN)]


def test_matches_returns_every_match_a_placeholder_does_not_overlap() -> None:
    first = token_for(shape_named('aws-access-token'))
    stage = TokenShapes()
    text = f'{first}[redacted token 1] K12[redacted token 2]'

    assert stage.detect(text) == []
    assert [text[span.start : span.end] for span in stage.matches(text)] == [first]
    assert stage.matches('no tokens here') == []
    assert stage.matches(f'a {first} b') == stage.detect(f'a {first} b')


def test_placeholders_of_a_custom_form_are_respected() -> None:
    form = PlaceholderFormat('<{kind}#{n}>')
    stage = TokenShapes([TokenShape('angled', r'<\w+', Kind.TOKEN)], placeholder=form)
    assert stage.placeholder is form
    assert stage.detect('<token#1>') == []
    assert spans_of(stage, '<abc>') == [('<abc', Kind.TOKEN)]


def test_custom_shapes_replace_the_built_in_table() -> None:
    shape = TokenShape('acme', r'(?<![A-Za-z0-9_])acme_([0-9a-f]{8})', 'acme key', group=1, prefixes=('acme_',))
    github = token_for(shape_named('github-pat'))
    text = f'acme_deadbeef and {github}'
    assert spans_of(TokenShapes([shape]), text) == [('deadbeef', 'acme key')]


def test_an_empty_group_match_is_not_reported() -> None:
    stage = TokenShapes([TokenShape('optional', r'a(b?)', Kind.TOKEN, group=1)])
    assert spans_of(stage, 'a ab') == [('b', Kind.TOKEN)]


@pytest.mark.parametrize(
    ('shape', 'message'),
    [
        (TokenShape('broken', r'(abc', Kind.TOKEN), 'does not compile'),
        (TokenShape('grouped', r'(a)b', Kind.TOKEN, group=2), 'group 2'),
        (TokenShape('negative', r'(a)b', Kind.TOKEN, group=-1), 'group -1'),
        (TokenShape('shouting', r'abc', 'API Key'), 'lowercase'),
        (TokenShape('numbered', r'abc', 'key 2'), 'lowercase'),
    ],
)
def test_an_invalid_custom_shape_fails_construction(shape: TokenShape, message: str) -> None:
    with pytest.raises(ConfigurationError, match=message):
        TokenShapes([shape])


def test_patterns_are_compiled_ascii_only() -> None:
    stage = TokenShapes([TokenShape('word', r'w_\w+', Kind.TOKEN)])
    assert spans_of(stage, f'w_abc{CYRILLIC_WORD}') == [('w_abc', Kind.TOKEN)]


def test_a_megabyte_of_text_is_scanned_whole() -> None:
    token = token_for(shape_named('github-pat'))
    filler = 'the build passed on the second runner and the cache was warm. ' * 16_200
    text = f'{filler}{token}'
    assert len(text) > 1_000_000
    assert spans_of(TokenShapes(), text) == [(token, Kind.TOKEN)]


@settings(max_examples=60, deadline=None)
@given(
    pieces=st.lists(
        st.sampled_from(['[redacted token 1]', '[redacted api key 2]', ' ', '`', 'token', '=']) | st.just('TOKEN'),
        min_size=1,
        max_size=12,
    ),
    seed=st.integers(min_value=0, max_value=1_000),
)
def test_no_reported_span_overlaps_a_placeholder(pieces: list[str], seed: int) -> None:
    rng = random.Random(seed)
    text = ''.join(synth.make_token(rng.choice(SHAPES), rng) if piece == 'TOKEN' else piece for piece in pieces)
    placeholders = [(start, end) for start, end, _, _ in DEFAULT_PLACEHOLDER.finditer(text)]
    for span in TokenShapes().detect(text):
        assert all(span.end < start or span.start > end for start, end in placeholders)
        assert re.search(r'\S', text[span.start : span.end])
    for span in TokenShapes().matches(text):
        assert all(span.end <= start or span.start >= end for start, end in placeholders)


def test_an_empty_shape_list_finds_nothing() -> None:
    token = token_for(shape_named('github-pat'))
    assert TokenShapes([]).detect(f'value {token}') == []


@pytest.mark.parametrize('body', ['0' * 24, 'A' * 24, '[REDACTED]'])
def test_a_stand_in_after_the_vault_service_prefix_is_left(body: str) -> None:
    assert spans_of(TokenShapes(), f'vault login {"hvs." + body}') == []


@pytest.mark.parametrize('body', ['this_is_not_a_token_v2_at_all', '1234567890' + 'abcdefghijklmn'])
def test_a_made_up_vault_service_body_with_a_digit_is_reported(body: str) -> None:
    token = 'hvs.' + body

    assert spans_of(TokenShapes(), f'vault login {token}') == [(token, Kind.TOKEN)]

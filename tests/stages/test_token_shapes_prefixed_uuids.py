"""Tests of the shapes of the built-in table that are a fixed prefix joined to a uuid.

Each shape is a literal prefix followed by a uuid, lowercase but for the Checkout.com secret key, which takes either case,
and a LaunchDarkly API access token, whose uuid is of version 4. No letter, digit, `_` or `-` stands before the prefix,
so a prefix that ends a name joined with `-` is no token, and a token ends at a blank, a period, a comma, a closing
bracket, a colon or a quote, never before a letter, a digit, `_`, `-`, `+`, `/` or `=`. A value its provider calls public
or ships to clients has no shape. Every token here is joined from a prefix written in two pieces and a uuid drawn at run
time.
"""

import gc
import random
import time
import uuid

import pytest

from secret_redactor import Kind
from secret_redactor.stages import TokenShapes

RNG = random.Random(20261228)
U = str(uuid.UUID(int=RNG.getrandbits(128), version=4))
"""A made-up lowercase uuid of version 4."""
OTHER_VERSION = U[:14] + '1' + U[15:]
"""The same uuid with a third group that opens with `1`."""

PREFIXES = {
    'launchdarkly-sdk-key': ['sdk' + '-'],
    'launchdarkly-api-token': ['api' + '-'],
    'hubspot-private-app-token': ['pat' + '-na1-', 'pat' + '-eu1-'],
    'langfuse-secret-key': ['sk' + '-lf-'],
    'axiom-token': ['xaat' + '-', 'xapt' + '-'],
    'plaid-access-token': ['access' + '-sandbox-', 'access' + '-development-', 'access' + '-production-'],
    'plaid-processor-token': ['processor' + '-sandbox-', 'processor' + '-production-'],
    'checkout-secret-key': ['sk' + '_test_', 'sk' + '_'],
    'robinhood-crypto-api-key': ['rh' + '-api-'],
}
"""The prefixes of each shape, by shape id."""
API_KEYS = {'launchdarkly-sdk-key', 'langfuse-secret-key', 'checkout-secret-key', 'robinhood-crypto-api-key'}
EXISTING = {'launchdarkly-sdk-key', 'hubspot-private-app-token'}
CASES = [(shape_id, prefix) for shape_id, prefixes in PREFIXES.items() for prefix in prefixes]
NEW_CASES = [(shape_id, prefix) for shape_id, prefix in CASES if shape_id not in EXISTING]
PUBLIC_PREFIXES = [
    'pk' + '-lf-',
    'pub' + '-c-',
    'sub' + '-c-',
    'mob' + '-',
    'public' + '-sandbox-',
    'link' + '-sandbox-',
    'pk' + '_',
    'pk' + '_test_',
]
"""Prefixes of values their provider calls public or ships to clients."""
OTHER_ENVIRONMENTS = [
    'access' + '-staging-',
    'access' + '-test-',
    'processor' + '-development-',
    'processor' + '-staging-',
]
"""Plaid environment words no shape lists."""


def case_id(case: tuple[str, str]) -> str:
    return case[1]


def kind_of(shape_id: str) -> str:
    return Kind.API_KEY if shape_id in API_KEYS else Kind.TOKEN


def spans(text: str) -> list[tuple[str, str]]:
    return sorted((text[span.start : span.end], span.kind) for span in TokenShapes().detect(text))


@pytest.mark.parametrize('case', CASES, ids=case_id)
def test_a_token_in_prose_is_found_whole_with_its_kind(case: tuple[str, str]) -> None:
    shape_id, prefix = case
    token = prefix + U
    assert spans(f'use {token} in the client') == [(token, kind_of(shape_id))]


@pytest.mark.parametrize('case', NEW_CASES, ids=case_id)
@pytest.mark.parametrize('line', ['{k}.', '{k},', '({k})', '"{k}"', "'{k}'", '{k}:', 'keys/{k} here', 'token={k} here'])
def test_a_token_ends_at_the_uuid_and_starts_after_a_slash_or_an_equals_sign(case: tuple[str, str], line: str) -> None:
    shape_id, prefix = case
    token = prefix + U
    assert spans(line.format(k=token)) == [(token, kind_of(shape_id))]


@pytest.mark.parametrize('prefix', PREFIXES['checkout-secret-key'])
def test_a_checkout_secret_key_takes_a_uuid_in_capitals(prefix: str) -> None:
    token = prefix + U.upper()
    assert spans(f'use {token} now') == [(token, Kind.API_KEY)]


def test_a_robinhood_key_is_one_api_key_and_no_launchdarkly_token() -> None:
    token = PREFIXES['robinhood-crypto-api-key'][0] + U
    assert spans(f'headers = {{"x-api-key": "{token}"}}') == [(token, Kind.API_KEY)]


@pytest.mark.parametrize('case', CASES, ids=case_id)
@pytest.mark.parametrize(
    'line',
    ['android-{k}', 'rest-{k}', '-{k}', '--{k}', 'x{k}', '7{k}', '_{k}'],
    ids=['android word', 'rest word', 'dash', 'two dashes', 'letter', 'digit', 'underscore'],
)
def test_a_token_glued_after_a_word_character_or_a_dash_is_no_match(case: tuple[str, str], line: str) -> None:
    assert spans(f'run {line.format(k=case[1] + U)} now') == []


@pytest.mark.parametrize('case', CASES, ids=case_id)
@pytest.mark.parametrize('after', ['x', '7', '_x', '-x', '+', '/x', '='])
def test_a_token_glued_before_more_token_text_is_no_match(case: tuple[str, str], after: str) -> None:
    assert spans(f'use {case[1]}{U}{after} now') == []


@pytest.mark.parametrize('case', [case for case in CASES if case[0] != 'checkout-secret-key'], ids=case_id)
def test_a_uuid_in_capitals_is_no_match_where_the_shape_is_lowercase(case: tuple[str, str]) -> None:
    assert spans(f'use {case[1]}{U.upper()} now') == []


def test_a_launchdarkly_api_token_needs_a_version_4_uuid() -> None:
    assert spans(f'use {PREFIXES["launchdarkly-api-token"][0]}{OTHER_VERSION} now') == []


@pytest.mark.parametrize('prefix', OTHER_ENVIRONMENTS)
def test_a_plaid_environment_no_shape_lists_is_no_match(prefix: str) -> None:
    assert spans(f'use {prefix}{U} now') == []


@pytest.mark.parametrize('prefix', PUBLIC_PREFIXES)
def test_a_value_its_provider_calls_public_or_ships_to_clients_has_no_shape(prefix: str) -> None:
    assert spans(f'use {prefix}{U} now') == []


@pytest.mark.parametrize('case', CASES, ids=case_id)
def test_a_stand_in_after_the_prefix_is_not_reported(case: tuple[str, str]) -> None:
    digit = '4' if case[0] == 'launchdarkly-api-token' else '0'
    stand_in = '-'.join(digit * length for length in (8, 4, 4, 4, 12))
    assert spans(f'use {case[1]}{stand_in} now') == []


MEGABYTE_LINES = 9_000
SLOWDOWN = 5
"""How many times longer `TokenShapes` may take on lines that hold one prefix each than on lines of plain prose.

The bound catches a scan that grows faster than the text; with one prefix per line, a pattern that reads again from each
prefix to the end of its line stays within it.
"""
WORDS = ['the', 'service', 'reads', 'a', 'value', 'from', 'its', 'settings', 'and', 'starts', 'again', 'later']
ALL_PREFIXES = [prefix for _, prefix in CASES]


def megabyte(line: str) -> str:
    rng = random.Random(5)
    lines = []
    for _ in range(MEGABYTE_LINES):
        words = ' '.join(rng.choice(WORDS) for _ in range(12))
        drawn = uuid.UUID(int=rng.getrandbits(128), version=4)
        lines.append(line.format(prefix=rng.choice(ALL_PREFIXES), uuid=drawn, words=words))
    return '\n'.join(lines)


def seconds_to_detect(text: str) -> float:
    """Return the fewest seconds of three readings of a text, each right after a collection, so a pause does not count."""
    stage = TokenShapes()
    timings = []
    for _ in range(3):
        gc.collect()
        started = time.perf_counter()
        stage.detect(text)
        timings.append(time.perf_counter() - started)
    return min(timings)


def test_a_megabyte_of_prefixes_is_read_about_as_fast_as_plain_prose() -> None:
    tokens = megabyte('{words} {prefix}{uuid} {words}')
    bare = megabyte('{words} {prefix}{words}')
    prose = megabyte('{words} {words} {words}')

    assert min(len(tokens), len(bare), len(prose)) > 900_000
    assert len(TokenShapes().detect(tokens)) == MEGABYTE_LINES
    assert TokenShapes().detect(bare) == []
    limit = SLOWDOWN * seconds_to_detect(prose)
    assert seconds_to_detect(tokens) < limit
    assert seconds_to_detect(bare) < limit

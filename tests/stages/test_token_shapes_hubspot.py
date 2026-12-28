"""Tests of the HubSpot private app access token shape of the built-in table.

A token is `pat-`, the region code `na1` or `eu1`, `-` and a uuid in lowercase. No letter, digit, `_` or `-` stands
before the prefix, and the token ends at a blank, a period, a comma, a closing bracket, a colon or a quote, never before a
letter, a digit, `_`, `+`, `/`, `=` or `-`. Every token here is joined from its prefix and a uuid drawn at run time.
"""

import random
import uuid

import pytest

from secret_redactor import Kind
from secret_redactor.stages import TokenShapes

U = str(uuid.UUID(int=random.Random(20261227).getrandbits(128)))
"""A made-up lowercase uuid."""
PREFIXES = ['pat' + '-na1-', 'pat' + '-eu1-']


def spans(text: str) -> list[tuple[str, str]]:
    return [(text[span.start : span.end], span.kind) for span in TokenShapes().detect(text)]


@pytest.mark.parametrize('prefix', PREFIXES)
def test_a_token_in_prose_is_found_whole_as_a_token(prefix: str) -> None:
    token = prefix + U
    assert spans(f'use {token} in the client') == [(token, Kind.TOKEN)]


@pytest.mark.parametrize('line', ['{k}.', '{k},', '({k})', '"{k}"', "'{k}'", '{k}:'])
def test_a_token_ends_at_the_uuid_before_a_closing_mark(line: str) -> None:
    token = PREFIXES[0] + U
    assert spans(line.format(k=token)) == [(token, Kind.TOKEN)]


@pytest.mark.parametrize('region', ['na2', 'ap1', 'eu2', 'NA1'])
def test_another_region_code_is_no_match(region: str) -> None:
    assert spans(f'use pat-{region}-{U} now') == []


@pytest.mark.parametrize(
    'line',
    ['x{k}', '_{k}', '7{k}', '{k}-x', '{k}_x', '{k}=', '{k}+', '{k}/x'],
    ids=['letter before', 'underscore before', 'digit before', 'dash after', 'underscore after', 'equals', 'plus', 'slash'],
)
def test_a_token_glued_to_more_text_is_no_match(line: str) -> None:
    assert spans(f'use {line.format(k=PREFIXES[0] + U)} now') == []


def test_a_stand_in_after_the_prefix_is_not_reported() -> None:
    zeros = '-'.join('0' * length for length in (8, 4, 4, 4, 12))
    assert spans(f'use {PREFIXES[1]}{zeros} now') == []

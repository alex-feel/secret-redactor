"""Acceptance tests of links that carry a pagination cursor, under the rules alone and under the default pipeline."""

import random
from pathlib import Path
from urllib.parse import quote

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import default_rules

SEED = 20261213
"""The fixed seed of every generated value in these tests."""


def cursor_links() -> list[tuple[str, str]]:
    """Make a link with a page token and a link with a continuation token.

    Returns:
        Each link with the text that stands before its cursor.
    """
    rng = random.Random(SEED)
    page_token = synth.random_string(rng, synth.ALNUM, 24)
    continuation = quote(synth.random_string(rng, synth.BASE64, 40) + '=', safe='')
    page = 'https://api.example.com/v3/files?pageSize=100&pageToken='
    listing = 'https://storage.example.com/?list-type=2&continuation-token='
    return [(page + page_token, page), (listing + continuation, listing)]


CURSOR_IDS = ['page token', 'continuation token']


@pytest.mark.parametrize('link', [link for link, _ in cursor_links()], ids=CURSOR_IDS)
def test_the_rules_alone_leave_a_pagination_cursor_as_written(link: str) -> None:
    redaction = Redactor(default_rules()).redact_with_findings(link)

    assert redaction.text == link
    assert redaction.findings == ()


@pytest.mark.model
@pytest.mark.parametrize(('link', 'before'), cursor_links(), ids=CURSOR_IDS)
def test_the_default_pipeline_replaces_a_pagination_cursor(link: str, before: str, model_dir: Path) -> None:
    with Redactor.default(model_dir) as redactor:
        text = redactor.redact(link)

    assert text == before + '[redacted secret 1]'

"""Tests of what the allowlist marks where a text writes typographic marks in place of plain ones."""

import pytest

from secret_redactor.stages import Allowlist
from tests.stages.allowlist_marks import hex_value
from tests.stages.allowlist_marks import marked

LSQ = '\u2018'
RSQ = '\u2019'


def regions(text: str) -> list[tuple[int, int, str]]:
    return sorted((span.start, span.end, span.kind) for span in Allowlist().detect(text))


def test_a_token_prefix_before_the_ellipsis_character_is_marked_as_before_three_dots() -> None:
    assert marked('the token ghp_... is a placeholder') == [('ghp_...', 'provider prefix')]
    assert marked('the token ghp_… is a placeholder') == [('ghp_…', 'provider prefix')]


@pytest.mark.parametrize(
    'template',
    [
        'the run passed {o}12 of 50{c} checks',
        'commit {o}' + hex_value(7) + '{c} landed',
        'open {o}https://app.example.com/docs/setup{c} first',
    ],
    ids=['count', 'hex id', 'URL'],
)
@pytest.mark.parametrize(('opener', 'closer'), [('“', '”'), (LSQ, RSQ), ('«', '»')], ids=['double', 'single', 'guillemets'])
def test_a_value_between_typographic_quotes_is_marked_as_between_plain_ones(template: str, opener: str, closer: str) -> None:
    plain = '"' if opener in '“«' else "'"
    typographic = regions(template.format(o=opener, c=closer))

    assert typographic
    assert typographic == regions(template.format(o=plain, c=plain))

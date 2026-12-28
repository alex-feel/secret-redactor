"""Tests of what the allowlist marks in a value that follows a quoted label holding a naming word after other words.

The allowlist keeps unmarked the value `Keywords` reads after a naming word. A one-token value that
follows a quoted label after a word that is no connector word is no such value, so a uuid or a hex
id there is marked as anywhere else, while the same value after a connector word stays unmarked.
"""

import pytest

from tests.stages.allowlist_marks import marked

UUID = '3f2b9c1e-' + '7a4d-4e8b-' + '9c2f-5d6e7f8a9b0c'
"""A made-up uuid."""
HEX40 = '9f8e7d6c5b4a' + '39281706f5e4' + 'd3c2b1a09f8e7d6c'
"""A made-up hex id of 40 digits."""
HEX32 = '0a1b2c3d4e5f' + '60718293a4b5' + 'c6d7e8f9'
"""A made-up hex id of 32 digits."""


@pytest.mark.parametrize(
    ('text', 'value', 'kind'),
    [
        (f'Enter "API token" then "{UUID}"', UUID, 'uuid'),
        (f'the `deploy token` value `{HEX40}`', HEX40, 'hex id'),
        (f'Enter "Session secret" then "{HEX32}"', HEX32, 'hex id'),
    ],
)
def test_a_value_after_a_quoted_label_and_a_word_that_is_no_connector_is_marked(text: str, value: str, kind: str) -> None:
    assert marked(text) == [(value, kind)]


@pytest.mark.parametrize(
    'text',
    [
        f'the "API token" is "{UUID}"',
        f'the `deploy token` is `{HEX40}`',
    ],
)
def test_a_value_after_a_quoted_label_and_a_connector_word_stays_unmarked(text: str) -> None:
    assert marked(text) == []

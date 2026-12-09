"""Property tests of redaction pipelines made of the built-in rule stages, over generated chat texts."""

from collections.abc import Callable
from collections.abc import Sequence

import pytest
from hypothesis import given
from hypothesis import settings
from hypothesis import strategies as st

from secret_redactor import Redactor
from secret_redactor import Stage
from secret_redactor.stages import AuthHeaders
from secret_redactor.stages import Entropy
from secret_redactor.stages import KeyValues
from secret_redactor.stages import Keywords
from secret_redactor.stages import PrivateKeys
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages import default_rules
from tests.helpers import check_redaction
from tests.stages.chat_texts import chat_texts
from tests.stages.chat_texts import make_connection_string

PIPELINES: dict[str, Callable[[], Sequence[Stage]]] = {
    'default rules': default_rules,
    'token shapes and keywords': lambda: [TokenShapes(), Keywords()],
    'token shapes and key values': lambda: [TokenShapes(), KeyValues()],
    'token shapes and headers': lambda: [TokenShapes(), AuthHeaders()],
    'token shapes and url credentials': lambda: [TokenShapes(), UrlCredentials()],
    'private keys and entropy': lambda: [PrivateKeys(), Entropy()],
    'keywords alone': lambda: [Keywords()],
    'key values alone': lambda: [KeyValues()],
    'entropy alone': lambda: [Entropy()],
}
REDACTORS = {name: Redactor(make()) for name, make in PIPELINES.items()}


KEY_KINDS = {'AccountKey': 'secret', 'SharedAccessKey': 'api key'}
"""The kind each key parameter name gives; every other connection-string secret is a password."""


PROSE = st.lists(
    st.sampled_from(['the', 'staging', 'database', 'connection', 'string', 'is', 'password', 'token', 'key', 'use', 'it']),
    max_size=8,
).map(' '.join)
"""A line of prose that may hold naming words, to stand on the lines around a connection string."""


@pytest.mark.parametrize('pipeline', sorted(REDACTORS))
@settings(max_examples=150, deadline=None)
@given(text=chat_texts())
def test_rule_pipelines_keep_the_invariants_and_a_second_pass_changes_nothing(pipeline: str, text: str) -> None:
    redactor = REDACTORS[pipeline]

    redaction = redactor.redact_with_findings(text)

    check_redaction(text, redaction)
    assert redactor.redact(redaction.text) == redaction.text


@settings(max_examples=300, deadline=None)
@given(before=PROSE, seed=st.integers(0, 2**32), after=PROSE, wrap=st.sampled_from(['{}', '`{}`', '"{}"', '{};']))
def test_the_default_rules_mask_the_secret_of_a_connection_string_and_keep_every_other_part(
    before: str, seed: int, after: str, wrap: str
) -> None:
    connection, template, secret = make_connection_string(seed)
    # A `;` goes only after a string that ends in a parameter other than its secret. Right after the
    # secret, the templates that end in `;` already hold the one that closes the string, and after
    # a parameter that is a token of its own a `;` is a sentence mark, which `Entropy` takes into a
    # value one character short of its length bound.
    if wrap == '{};' and connection.endswith((';', secret)):
        wrap = '{}'
    text = f'{before}\n{wrap.format(connection)}\n{after}'
    redactor = REDACTORS['default rules']

    redaction = redactor.redact_with_findings(text)

    check_redaction(text, redaction)
    assert [text[finding.start : finding.end] for finding in redaction.findings] == [secret]
    placeholder = f'[redacted {KEY_KINDS.get(template.partition("={secret}")[0].rpartition(";")[2], "password")} 1]'
    assert redaction.text == f'{before}\n{wrap.format(template.format(secret=placeholder))}\n{after}'
    assert redactor.redact(redaction.text) == redaction.text

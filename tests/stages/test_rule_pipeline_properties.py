"""Property tests of redaction pipelines made of the built-in rule stages, over generated chat texts."""

from collections.abc import Callable
from collections.abc import Sequence

import pytest
from hypothesis import given
from hypothesis import settings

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


@pytest.mark.parametrize('pipeline', sorted(REDACTORS))
@settings(max_examples=150, deadline=None)
@given(text=chat_texts())
def test_rule_pipelines_keep_the_invariants_and_a_second_pass_changes_nothing(pipeline: str, text: str) -> None:
    redactor = REDACTORS[pipeline]

    redaction = redactor.redact_with_findings(text)

    check_redaction(text, redaction)
    assert redactor.redact(redaction.text) == redaction.text

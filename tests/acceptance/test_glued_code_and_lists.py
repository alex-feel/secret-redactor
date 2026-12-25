"""Acceptance tests of code, markup and lists glued from plain words, through the public redactor."""

import base64
import random
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

SEED = 20261224
"""The fixed seed of every generated value in these tests."""

GLUED_CALL = 'buffer.clientQueue(invoice.gadget).statusSession(4032)'
PAGE = '\n'.join(
    [
        'The worker calls these while it starts:',
        f'    {GLUED_CALL}',
        '    <section><article><header>Summary42</header></article></section>',
        '    retries=3&timeout=30&region=westeurope&mode=standard42',
        '    search%20results%2Fpage%3Dsecond%26order%3Dnewest42',
        '    <!--section:checkoutFlow,variant:experimentB42-->',
        r'    set PATH=C:\Python312\Scripts;C:\Python312;C:\Windows\System32',
    ]
)
"""A made-up page of glued code, markup and lists, each line replaced without the glued reading."""
ADDRESS = 'support+billing-issue-4821@help.example.com'
TAIL = synth.random_string(random.Random(SEED + 4), synth.ALNUM, 40)
"""Forty random letters and digits glued after a native frame's tail."""


def symbol_password() -> str:
    """Make a generated password of 36 letters, digits and symbols.

    Returns:
        The password.
    """
    return synth.make_password(random.Random(SEED + 2), 36)


def base64_value() -> str:
    """Make a base64 value of 44 characters that holds `+` and `/` and ends in `==`.

    Returns:
        The value.
    """
    rng = random.Random(SEED)
    while True:
        value = base64.b64encode(rng.randbytes(31)).decode()
        if '+' in value and '/' in value and value.endswith('=='):
            return value


def two_passes(redactor: Redactor, text: str) -> tuple[str, str]:
    once = redactor.redact(text)
    return once, redactor.redact(once)


def test_a_page_of_glued_code_markup_and_lists_comes_back_as_written() -> None:
    redactor = Redactor(default_rules())

    assert two_passes(redactor, PAGE) == (PAGE, PAGE)


def test_generated_secrets_and_a_call_with_a_hexadecimal_argument_keep_their_replacement() -> None:
    redactor = Redactor(default_rules())
    values = [symbol_password(), base64_value(), 'client.connectTimeout(0x7fff2a3b).retryPolicy(attempts3)']
    text = ' and '.join(f'see {value}' for value in values)

    once, twice = two_passes(redactor, text)

    assert all(value not in once for value in values)
    assert twice == once


def test_the_head_of_a_native_frame_with_a_part_that_is_no_name_is_replaced_on_a_second_pass() -> None:
    redactor = Redactor(default_rules())

    once, twice = two_passes(redactor, f'org.example.io.Utf8Reader.read0(Native Method){TAIL}')

    assert once == 'org.example.io.Utf8Reader.read0(Native [redacted secret 1]'
    assert twice == '[redacted secret 2] [redacted secret 1]'


def test_the_head_of_a_native_frame_made_of_names_stays_on_a_second_pass() -> None:
    redactor = Redactor(default_rules())
    head = 'org.example.flowcontrol.internal.Scopes.invoke0(Native'

    once, twice = two_passes(redactor, f'{head} Method){TAIL}')

    assert once == f'{head} [redacted secret 1]'
    assert twice == once


def test_a_model_finding_on_an_address_glued_to_braces_is_cut_by_the_allowlist() -> None:
    model = FakeStage('model', values={ADDRESS: 'email'})
    redactor = Redactor([veto(widen(model), by=Allowlist()), *default_rules()])
    text = f'see {{{ADDRESS}}} now'

    assert redactor.redact(text) == text


def test_a_model_finding_on_a_glued_call_stays_replaced() -> None:
    model = FakeStage('model', values={GLUED_CALL: 'secret'})
    redactor = Redactor([veto(widen(model), by=Allowlist()), *default_rules()])

    assert redactor.redact(f'see {GLUED_CALL} now') == 'see [redacted secret 1] now'


@pytest.mark.model
def test_the_default_pipeline_takes_no_entropy_finding_on_a_glued_call(model_dir: Path) -> None:
    password = symbol_password()
    text = f'The worker calls {GLUED_CALL} and logs in with {password} today.'

    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)

    call_start = text.index(GLUED_CALL)
    call_end = call_start + len(GLUED_CALL)
    on_call = [found for found in redaction.findings if found.start < call_end and found.end > call_start]
    assert all('entropy' not in found.stages for found in on_call)
    assert password not in redaction.text

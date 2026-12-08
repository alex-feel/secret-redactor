"""Acceptance test of a model's findings vetoed by the built-in allowlist, through the public API."""

import random

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import Keywords
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage


def test_allowlist_vetoes_harmless_shapes_and_keeps_every_credential() -> None:
    rng = random.Random(7)
    commit = synth.make_hex(rng, 40)
    named = synth.make_hex(rng, 40)
    package = synth.make_package_url(rng)
    placed = synth.make_credential_url(rng, synth.make_password(rng, 20))
    database = placed.text
    userinfo = database[database.index('://') + 3 : placed.end]
    user, password = userinfo.split(':', 1)
    text = f'Fixed in {commit}. Get {package}\nToken for the mirror: `{named}`\nConnect with {database}'
    model = FakeStage('model', values={commit: Kind.SECRET, named: Kind.SECRET, package: Kind.SECRET, database: Kind.SECRET})

    redaction = Redactor([veto(widen(model), by=Allowlist())]).redact_with_findings(text)

    assert [text[finding.start : finding.end] for finding in redaction.findings] == [named, user, password]
    assert redaction.text == (
        f'Fixed in {commit}. Get {package}\nToken for the mirror: `[redacted secret 1]`\n'
        f'Connect with {database.replace(userinfo, "[redacted secret 2]:[redacted secret 3]")}'
    )


def test_a_whole_url_model_finding_is_cut_down_to_the_credential_value_a_rule_reports() -> None:
    rng = random.Random(8)
    value = synth.make_hex(rng, 32)
    text = f'see https://example.com/cb?state=1&sig={value}'
    model = FakeStage('model', values={text[4:]: Kind.SECRET})

    redaction = Redactor([veto(model, by=Allowlist()), *default_rules()]).redact_with_findings(text)

    assert redaction.text == f'see {text[4:].replace(value, "[redacted secret 1]")}'
    assert redaction.findings[0].stages == ('model', 'url-credentials')


def test_a_rule_finding_survives_the_veto_of_the_model_step() -> None:
    rng = random.Random(9)
    value = synth.make_hex(rng, 40)
    text = f'token for the staging database mirror in region two - {value}'
    model = FakeStage('model', values={value: Kind.SECRET})
    keywords = Keywords(max_gap=60)

    assert (value, 'hex id') in [(text[span.start : span.end], span.kind) for span in Allowlist().detect(text)]
    assert [text[span.start : span.end] for span in keywords.detect(text)] == [value]

    redaction = Redactor([veto(model, by=Allowlist()), keywords]).redact_with_findings(text)

    assert redaction.text == text.replace(value, '[redacted token 1]')
    assert [finding.stages for finding in redaction.findings] == [('keywords',)]

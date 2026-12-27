"""Acceptance tests of a model's findings vetoed by the built-in allowlist, through the public API."""

import random
from pathlib import Path

import pytest

from benchmark import synth
from benchmark.generate import generate
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import Keywords
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.stages.uuid_draws import pair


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

    assert [text[finding.start : finding.end] for finding in redaction.findings] == [named, password]
    assert redaction.text == (
        f'Fixed in {commit}. Get {package}\nToken for the mirror: `[redacted secret 1]`\n'
        f'Connect with {database.replace(userinfo, f"{user}:[redacted secret 2]")}'
    )


def test_harmless_values_under_plain_names_are_vetoed_and_secret_names_keep_theirs() -> None:
    rng = random.Random(10)
    digest = f'registry.example.com/team/app@sha256:{synth.make_hex(rng, 64)}'
    docs = f'https://example.com/files/{synth.random_string(rng, synth.ALNUM, 64)}'
    commit = synth.make_hex(rng, 40)
    reset = f'https://example.com/reset/{synth.random_string(rng, synth.ALNUM, 40)}'
    named = synth.make_hex(rng, 40)
    text = f'image: {digest}\nDocs: {docs}\nBUILD={commit}\nDB_PASSWORD={reset}\nCOMMIT={named}'
    model = FakeStage('model', values={value: Kind.SECRET for value in (digest, docs, commit, reset, named)})

    redaction = Redactor([veto(widen(model), by=Allowlist())]).redact_with_findings(text)

    assert [text[finding.start : finding.end] for finding in redaction.findings] == [commit, reset]


@pytest.mark.parametrize(
    'template',
    [
        'the build used (see {}). Today it runs',
        'the build used (fixed in {}). Today it runs',
        'сборка взята из (см. {}). Сегодня работает',
        'the build used (It is in {}.) Today it runs',
    ],
)
def test_a_commit_id_before_a_closer_and_a_mark_stays_when_the_model_flags_it(template: str) -> None:
    commit = synth.make_hex(random.Random(12), 40)
    text = template.format(commit)
    model = FakeStage('model', values={commit: Kind.SECRET})

    redaction = Redactor([veto(widen(model), by=Allowlist())]).redact_with_findings(text)

    assert redaction.text == text
    assert redaction.findings == ()


@pytest.mark.parametrize('separator', ['=', ' = '])
def test_a_hex_id_assigned_and_shown_nowhere_else_is_left_to_the_model_with_either_equals_form(separator: str) -> None:
    rng = random.Random(11)
    commit = synth.make_hex(rng, 40)
    text = f'[build]\nbuild_ref{separator}{commit}\nsee {commit[::-1]}'
    model = FakeStage('model', values={commit: Kind.SECRET, commit[::-1]: Kind.SECRET})

    redaction = Redactor([veto(widen(model), by=Allowlist())]).redact_with_findings(text)

    assert [text[finding.start : finding.end] for finding in redaction.findings] == [commit]


@pytest.mark.parametrize(('template', 'digits'), [('head_sha: {}', 40), ('hash: {}', 64)])
def test_a_hex_digest_under_a_digest_name_stays_as_written_when_the_model_flags_it(template: str, digits: int) -> None:
    value = synth.make_hex(random.Random(13), digits)
    text = template.format(value)
    model = FakeStage('model', values={value: Kind.SECRET})

    redaction = Redactor([veto(widen(model), by=Allowlist())]).redact_with_findings(text)

    assert redaction.text == text
    assert redaction.findings == ()


@pytest.mark.parametrize(
    ('template', 'digits'),
    [
        ('X-Hub-Signature-256: sha256={}', 64),
        ('{{"auth_date": 1700000000, "hash": "{}"}}', 64),
        ('api_hash: {}', 32),
    ],
)
def test_a_hex_value_under_a_material_label_a_proof_or_another_hash_name_keeps_the_model_finding(
    template: str, digits: int
) -> None:
    value = synth.make_hex(random.Random(14), digits)
    text = template.format(value)
    model = FakeStage('model', values={value: Kind.SECRET})

    redaction = Redactor([veto(widen(model), by=Allowlist())]).redact_with_findings(text)

    assert [text[finding.start : finding.end] for finding in redaction.findings] == [value]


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


@pytest.mark.parametrize('tail', ['', '.'])
def test_a_model_finding_on_a_bot_name_spares_the_command_and_keeps_another_value(tail: str) -> None:
    other = synth.make_password(random.Random(13), 16, alphabet=synth.ALNUM)
    text = f'please /stop@ExampleHelperBot{tail} now, then use {other} for the mirror'
    model = FakeStage('model', values={'ExampleHelperBot': Kind.SECRET, other: Kind.SECRET})

    redaction = Redactor([veto(widen(model), by=Allowlist())]).redact_with_findings(text)

    assert redaction.text == text.replace(other, '[redacted secret 1]')
    assert [text[finding.start : finding.end] for finding in redaction.findings] == [other]


COMMIT_LINE = 'Ready to merge.\n\n{name}: [{commit}](https://git.example.com/team/app/commit/{commit})'
"""A comment that ends in a commit link after a name, its label the commit id and its target the commit's page."""


def commit_trailer(name: str = 'Built from') -> tuple[str, str]:
    commit = synth.make_hex(random.Random(14), 40)
    return COMMIT_LINE.format(name=name, commit=commit), commit


@pytest.mark.parametrize('flagged', ['label', 'id in the target', 'opening bracket and label'])
def test_a_model_finding_on_a_commit_link_after_a_plain_name_is_cut(flagged: str) -> None:
    text, commit = commit_trailer()
    label, target = text.index(commit), text.rindex(commit)
    start, end = {
        'label': (label, label + len(commit)),
        'id in the target': (target, target + len(commit)),
        'opening bracket and label': (label - 1, label + len(commit)),
    }[flagged]
    model = FakeStage('model', spans=[Span(start, end, Kind.SECRET)])

    redaction = Redactor([veto(widen(model), by=Allowlist())]).redact_with_findings(text)

    assert redaction.text == text
    assert redaction.findings == ()


def test_a_model_finding_on_a_commit_link_after_a_secret_name_stands() -> None:
    text, commit = commit_trailer('token')
    model = FakeStage('model', values={commit: Kind.SECRET})

    redaction = Redactor([veto(widen(model), by=Allowlist())]).redact_with_findings(text)

    assert [text[finding.start : finding.end] for finding in redaction.findings] == [commit, commit]


def test_a_link_with_credentials_after_a_plain_name_keeps_only_its_password_masked() -> None:
    password = synth.make_password(random.Random(15), 20, alphabet=synth.ALNUM)
    target = f'https://deploy:{password}@git.example.com/team/app.git'
    text = f'Mirror: [mirror]({target})'
    model = FakeStage('model', values={target: Kind.SECRET})

    redaction = Redactor([veto(widen(model), by=Allowlist()), *default_rules()]).redact_with_findings(text)

    assert redaction.text == text.replace(password, '[redacted password 1]')
    assert [text[finding.start : finding.end] for finding in redaction.findings] == [password]


JOINED, _ = pair('joined uuid marks')
"""A drawn uuid, written `<U>` in the lines of the joined uuid tests."""


@pytest.mark.parametrize('template', ['saved to uploads/<U>.png', 'file: logs/session-<U>.log'])
def test_a_model_finding_on_a_path_that_joins_a_uuid_to_plain_parts_is_cut(template: str) -> None:
    text = template.replace('<U>', JOINED)
    model = FakeStage('model', values={JOINED: Kind.SECRET})

    redaction = Redactor([veto(widen(model), by=Allowlist())]).redact_with_findings(text)

    assert redaction.text == text
    assert not redaction.findings


@pytest.mark.parametrize(
    ('template', 'flagged', 'found'),
    [
        ('api_key = /var/log/app/session-<U>.log', '<U>', '/var/log/app/session-<U>.log'),
        ('{\\"token\\":\\"<U>\\"}', '<U>', '<U>\\'),
        ('open https://<U>@api.example.com/v1/items now', '<U>', '<U>'),
        ('open https://tok123@files.example.com/uploads/<U>.png now', 'tok123', 'tok123'),
    ],
)
def test_a_model_finding_beside_a_joined_uuid_that_gets_no_mark_stands(template: str, flagged: str, found: str) -> None:
    text = template.replace('<U>', JOINED)
    model = FakeStage('model', values={flagged.replace('<U>', JOINED): Kind.SECRET})

    redaction = Redactor([veto(widen(model), by=Allowlist())]).redact_with_findings(text)

    assert [text[finding.start : finding.end] for finding in redaction.findings] == [found.replace('<U>', JOINED)]
    assert redaction.text != text


def test_a_path_that_joins_a_uuid_to_plain_parts_comes_back_as_written_on_two_passes() -> None:
    text = f'saved to uploads/{JOINED}.png'
    model = FakeStage('model', values={JOINED: Kind.SECRET})
    redactor = Redactor([veto(widen(model), by=Allowlist()), *default_rules()])

    first = redactor.redact(text)

    assert first == text
    assert redactor.redact(first) == text


BEARER = 'q7' + 'Lm2xR9' + 'vT4kWp8'
"""A made-up credential of letters and digits, written after an `Authorization` scheme word."""


def vetoed(text: str, flagged: str, *, rules: bool = False) -> str:
    model = FakeStage('model', values={flagged: Kind.TOKEN})
    vetoed_step = veto(widen(model), by=Allowlist())
    return Redactor([vetoed_step, *default_rules()] if rules else [vetoed_step]).redact(text)


@pytest.mark.parametrize(
    ('text', 'flagged', 'expected'),
    [
        (f'Authorization: Bearer {BEARER}', f'Bearer {BEARER}', 'Authorization: Bearer [redacted token 1]'),
        (
            f'{{"Authorization": "Bearer {BEARER}"}}',
            f'Bearer {BEARER}',
            '{"Authorization": "Bearer [redacted token 1]"}',
        ),
        (f'token = "Bearer {BEARER}"', f'Bearer {BEARER}', 'token = "[redacted token 1]"'),
        (
            'Authorization: Bearer [redacted token 1]',
            'Bearer [redacted token 1]',
            'Authorization: [redacted token 2][redacted token 1]',
        ),
        (
            f'Authorization: Bearer {BEARER}',
            f'Authorization: Bearer {BEARER}',
            '[redacted token 1]Bearer [redacted token 2]',
        ),
        (
            'Authorization: Bearer $(vault read {{ secret path }})',
            'Bearer $(vault',
            'Authorization: [redacted token 1] read {{ secret path }})',
        ),
    ],
)
def test_a_model_finding_keeps_the_scheme_word_before_a_value_the_header_rule_reports(
    text: str, flagged: str, expected: str
) -> None:
    assert vetoed(text, flagged) == expected


def test_a_scheme_word_a_rule_stage_also_reports_is_still_replaced_by_that_stage() -> None:
    text = f'curl https://api.example.com/v1/token -H "Authorization: Bearer {BEARER}"'

    assert vetoed(text, f'Bearer {BEARER}', rules=True) == 'curl https://api.example.com/v1/token -H "[redacted token 1]"'
    assert vetoed(text, f'Bearer {BEARER}') == (
        'curl https://api.example.com/v1/token -H "Authorization: Bearer [redacted token 1]"'
    )


@pytest.mark.model
def test_the_default_pipeline_leaves_a_commit_link_after_a_plain_name_as_written(model_dir: Path) -> None:
    commit = synth.make_hex(random.Random(14), 40)
    text = f'Built from: [{commit}](https://git.example.com/team/app/commit/{commit})'
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)

    assert redaction.findings == ()
    assert redaction.text == text


@pytest.mark.model
@pytest.mark.parametrize(
    'text', ['/stop@ExampleHelperBot', '/stop@MyTeamAssistantBot', '/stop@ExampleHelperBot.', '/stop@ExampleHelperBot please']
)
def test_the_default_pipeline_leaves_a_chat_command_addressed_to_a_bot_as_written(model_dir: Path, text: str) -> None:
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)

    assert redaction.findings == ()
    assert redaction.text == text


URL_USERINFO_CASES = 40
"""How many short generated url-userinfo cases the model test redacts twice."""


@pytest.mark.model
def test_a_second_pass_of_the_default_redactor_keeps_generated_urls_behind_a_redacted_password(model_dir: Path) -> None:
    """Pin what a second pass does to a URL whose password the first pass replaced.

    The model flags the host, port and path glued behind such a placeholder on the second pass; the
    allowlist reads that URL as it reads the raw URL and vetoes them, so the second pass returns its
    input on these generated texts.
    """
    cases = [case.text for case in generate() if case.category == 'url-userinfo' and len(case.text) <= 300]
    with Redactor.default(model_dir) as redactor:
        firsts = [redactor.redact(text) for text in cases[:URL_USERINFO_CASES]]
        for first in firsts:
            assert redactor.redact(first) == first

    assert len(firsts) == URL_USERINFO_CASES
    assert all(':[redacted password ' in first for first in firsts)

"""Acceptance tests of a public verification record left as written, through the public API."""

import random
from collections.abc import Callable
from collections.abc import Mapping
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor import default_steps
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import Entropy
from secret_redactor.stages import NamingWords
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

NAME = 'example-site-verification'
SECRET_WORD = 'sec' + 'ret'
SECRET_1 = '[redacted secret 1]'
SECRET_2 = '[redacted secret 2]'


def grouped(words: Mapping[str, str]) -> dict[str, list[str]]:
    kinds: dict[str, list[str]] = {}
    for word, kind in words.items():
        kinds.setdefault(kind, []).append(word)
    return kinds


def without_records(words: NamingWords) -> NamingWords:
    """Return the same words without record endings, so the stages read every assignment as any other."""
    return NamingWords(
        kinds=grouped(words.kinds),
        pairs=words.pairs,
        connectors=words.connectors,
        identifiers=grouped(words.identifiers),
    )


PLAIN_WORDS = without_records(NamingWords.builtin())


def rules() -> Redactor:
    return Redactor(default_rules())


def plain_rules() -> Redactor:
    """Return the default rules given words without record endings, which replace a record as any other value."""
    return Redactor(default_rules(naming_words=PLAIN_WORDS))


def drawn(seed: int, length: int, alphabet: str = synth.ALNUM) -> str:
    return synth.random_string(random.Random(seed), alphabet, length)


def first_value(length: int, holds: Callable[[str], bool], seeds: range = range(400)) -> str:
    """Return the first seeded value of letters and digits for which a premise holds.

    Returns:
        The value.

    Raises:
        AssertionError: When no seed gives such a value.
    """
    for seed in seeds:
        value = drawn(seed, length)
        if holds(value):
            return value
    raise AssertionError('no seeded value holds the premise')


def reported(text: str) -> list[str]:
    return [text[span.start : span.end] for span in Entropy().detect(text)]


def scoring(length: int, seeds: range = range(1000, 1400)) -> str:
    return first_value(length, lambda value: reported(f'see {value} there') == [value], seeds)


def replaced_by_plain_rules(template: str) -> Callable[[str], bool]:
    return lambda value: value not in plain_rules().redact(template.format(v=value))


def setup_page(first: str, second: str, third: str) -> str:
    return (
        '# Verify the site\n\n'
        f'Publish this record:\n\n```text\n{NAME}={first}\n```\n\n'
        f'The DNS text string is "acme-domain-verification={second}".\n'
        f'For the app host, add acme-domain-verify=app.example.com,{third} to the zone.\n\n'
        f'Type: TXT\nName: @\nValue: {NAME}={first}\n\n'
        f'{{"type": "TXT", "name": "@", "content": "{NAME}={first}"}}\n'
    )


FIRST = first_value(28, replaced_by_plain_rules(f'{NAME}={{v}}'))
SECOND = first_value(40, replaced_by_plain_rules('"acme-domain-verification={v}"'), range(400, 800))
THIRD = first_value(20, replaced_by_plain_rules('add acme-domain-verify=app.example.com,{v} to'), range(800, 1200))
PAGE = setup_page(FIRST, SECOND, THIRD)


# the rules alone


def test_a_setup_page_with_records_comes_back_as_written() -> None:
    assert all(value not in plain_rules().redact(PAGE) for value in (FIRST, SECOND, THIRD))

    redaction = rules().redact_with_findings(PAGE)

    assert redaction.findings == ()
    assert redaction.text == PAGE


def test_a_record_after_a_secret_name_stays_replaced() -> None:
    text = f'password: {NAME}={FIRST}'

    assert FIRST not in rules().redact(text)


def test_a_secret_beside_a_record_in_its_token_is_replaced_and_the_record_comes_back() -> None:
    session = scoring(40)
    value = drawn(21, 30)
    text = f'owner-site-verification={value};session={session}'

    assert rules().redact(text) == f'owner-site-verification={value}{SECRET_1}'


def test_a_record_value_also_written_in_backticks_is_replaced_as_a_copy_of_it() -> None:
    value = scoring(43)
    text = f'Add {NAME}={value} and also `{value}` here.'

    redaction = rules().redact_with_findings(text)

    assert redaction.text == f'Add {NAME}={SECRET_1} and also `{SECRET_1}` here.'
    assert [finding.stages for finding in redaction.findings] == [(), ('entropy',)]


def test_a_record_written_as_a_field_of_its_own_name_is_redacted_as_any_field() -> None:
    long_value = scoring(43)
    short_value = drawn(22, 28)
    long_text = f'example_site_verification: "{long_value}"'
    short_text = f'example_site_verification: "{short_value}"'

    assert rules().redact(long_text) == plain_rules().redact(long_text) == f'example_site_verification: "{SECRET_1}"'
    assert rules().redact(short_text) == plain_rules().redact(short_text) == short_text


def header_line(header: str, value: str) -> str:
    return f'Send `{header}`, `{NAME}={value}` with it.'


HEADER_WITH_THE_WORD = f'X-API-Key: my-{SECRET_WORD}-9x'


def test_a_record_after_a_credential_value_that_holds_a_naming_word_comes_back() -> None:
    value = first_value(28, lambda value: value not in plain_rules().redact(header_line(HEADER_WITH_THE_WORD, value)))

    assert f'`{NAME}={value}`' in rules().redact(header_line(HEADER_WITH_THE_WORD, value))


@pytest.mark.parametrize(
    'text',
    [
        PAGE,
        f'password: {NAME}={FIRST}',
        f'owner-site-verification={drawn(21, 30)};session={scoring(40)}',
        f'Add {NAME}={scoring(43)} and also `{scoring(43)}` here.',
        f'example_site_verification: "{scoring(43)}"',
        header_line(HEADER_WITH_THE_WORD, FIRST),
    ],
)
def test_a_second_pass_of_a_redacted_text_changes_nothing(text: str) -> None:
    first = rules().redact(text)

    assert rules().redact(first) == first


@pytest.mark.parametrize(
    'template',
    ['passphrase: {n}: {v}', 'Authorization: Bearer {n}: {v}', 'curl -u admin:{n}: {v}', 'secrets: {n}: {v}'],
)
def test_a_second_pass_changes_nothing_where_a_rule_replaces_the_name_of_a_record_written_apart(template: str) -> None:
    text = template.format(n=NAME, v=scoring(43))
    first = rules().redact(text)

    assert rules().redact(first) == first


# the two lines on which a second pass changes the text


def test_a_second_pass_replaces_a_record_the_first_pass_moved_out_of_a_comment() -> None:
    value = first_value(28, lambda value: reported(f'<!-- {NAME}={value} -->') == [f'{NAME}={value}'])
    text = f'<!-- password: ab12-->cd34ef {NAME}={value} -->'

    first = rules().redact(text)
    second = rules().redact(first)

    assert first == f'<!-- password: [redacted password 1] {NAME}={value} -->'
    assert second == f'<!-- password: [redacted password 1] {SECRET_1} -->'


def test_with_the_entropy_stage_alone_a_second_pass_reports_a_neighbor_once_the_first_took_the_secret_name() -> None:
    redactor = Redactor([Entropy()])
    rng = random.Random(20261219)
    for repeat in range(8, 60):
        low = 'a1' * repeat
        session = synth.random_string(rng, synth.ALNUM, 40)
        outer = rng.choice(synth.LETTERS) + synth.random_string(rng, synth.ALNUM, 33)
        if reported(f'see {session} there') != [session]:
            continue
        text = f'{outer}_PASS: {NAME}={low};session={session}'
        if redactor.redact(text) == f'{SECRET_1}: {NAME}={low};session={session}':
            break
    else:
        raise AssertionError('no repeat count gives the first pass the line is about')

    assert redactor.redact(redactor.redact(text)) == f'{SECRET_1}: {NAME}={low}{SECRET_2}'


# a model finding vetoed by the allowlist


def with_model(values: Mapping[str, str]) -> Redactor:
    return Redactor([veto(widen(FakeStage('model', values=values)), by=Allowlist()), *default_rules()])


def test_a_model_finding_on_a_record_value_no_rule_reports_is_cut() -> None:
    value = drawn(31, 15)
    text = f'{NAME}={value}'

    assert with_model({value: 'secret'}).redact(text) == text


def test_a_model_finding_that_starts_at_the_separator_of_a_record_is_cut() -> None:
    value = drawn(31, 15)
    text = f'{NAME}={value}'

    assert with_model({f'={value}': 'secret'}).redact(text) == text


@pytest.mark.parametrize(
    'template',
    [
        '{n}={short}',
        'site-verification-token={v}',
        '<!-- {n}={v} -->',
        'DB_PASS: {n}: {v}',
        'DB_PASS: {n} = {v}',
        'DB_PASS: {n} := {v}',
        'DB_PASS: "{n}": "{v}"',
    ],
)
def test_a_model_finding_on_what_is_no_record_stays(template: str) -> None:
    value = drawn(32, 20)
    short = value[:14]
    text = template.format(n=NAME, v=value, short=short)
    found = short if '{short}' in template else value

    redacted = with_model({found: 'secret'}).redact(text)

    assert found not in redacted
    assert with_model({found: 'secret'}).redact(redacted) == redacted


def test_a_model_finding_on_a_field_of_its_own_name_is_cut_unless_the_entropy_rule_reports_the_value() -> None:
    short_value = drawn(33, 28)
    long_value = scoring(43)
    short_text = f'example_site_verification: "{short_value}"'

    assert with_model({short_value: 'secret'}).redact(short_text) == short_text
    assert long_value not in with_model({long_value: 'secret'}).redact(f'example_site_verification: "{long_value}"')


def test_a_model_finding_on_a_record_after_a_credential_value_that_holds_a_naming_word_stands() -> None:
    value = drawn(34, 28)
    text = header_line(HEADER_WITH_THE_WORD, value)

    findings = with_model({value: 'secret'}).redact_with_findings(text).findings

    assert [finding.stages for finding in findings if text[finding.start : finding.end] == value] == [('model',)]


def test_a_model_finding_on_a_record_after_a_header_value_without_a_naming_word_is_cut() -> None:
    value = drawn(34, 28)
    plain_header = header_line('X-API-Key: k29dj2x7', value)
    request_id = header_line('X-Request-Id: abc', value)

    redacted = with_model({value: 'secret'}).redact(plain_header)

    assert f'`{NAME}={value}`' in redacted
    assert redacted == Redactor(default_rules()).redact(plain_header)
    assert 'k29dj2x7' not in redacted
    assert with_model({value: 'secret'}).redact(request_id) == request_id


def test_a_random_secret_written_as_a_record_comes_back_as_the_stated_cost() -> None:
    value = drawn(35, 24, synth.ALNUM + '_-')
    text = f'{NAME}={value}'

    assert with_model({value: 'secret'}).redact(text) == text


# the endings a caller adds


def caller_words(tmp_path: Path) -> NamingWords:
    path = tmp_path / 'records.toml'
    path.write_text("[records]\n'domain proof' = 24\n", encoding='utf-8')
    return NamingWords.from_toml(path)


def test_an_ending_a_caller_adds_leaves_its_records_as_written(tmp_path: Path) -> None:
    words = NamingWords.builtin().merged(caller_words(tmp_path))
    long_value = drawn(41, 24)
    short_value = drawn(42, 23)
    builtin_value = drawn(43, 28)
    model = FakeStage('model', values={long_value: 'secret', short_value: 'secret', builtin_value: 'secret'})
    redactor = Redactor(default_steps(model, naming_words=words))

    assert redactor.redact(f'acme-domain-proof={long_value}') == f'acme-domain-proof={long_value}'
    assert short_value not in redactor.redact(f'acme-domain-proof={short_value}')
    assert redactor.redact(f'{NAME}={builtin_value}') == f'{NAME}={builtin_value}'


def test_words_not_merged_with_the_builtin_words_hold_no_builtin_ending(tmp_path: Path) -> None:
    redactor = Redactor(default_steps(FakeStage('model'), naming_words=caller_words(tmp_path)))
    text = f'{NAME}={FIRST}'

    redaction = redactor.redact_with_findings(text)

    assert FIRST not in redaction.text
    assert [finding.stages for finding in redaction.findings] == [('entropy',)]


# the default model


@pytest.mark.model
def test_the_default_pipeline_leaves_a_setup_page_with_records_as_written(model_dir: Path) -> None:
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(PAGE)

    assert redaction.findings == ()
    assert redaction.text == PAGE


@pytest.mark.model
def test_the_default_pipeline_replaces_a_secret_named_record_name(model_dir: Path) -> None:
    value = scoring(40)
    with Redactor.default(model_dir) as redactor:
        redacted = redactor.redact(f'token-site-verification={value}')

    assert value not in redacted

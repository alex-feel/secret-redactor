"""Tests of the benchmark's measuring core in `benchmark.run`: measuring, the results document and reading a cases file."""

import io
import itertools
import json
import random
from collections.abc import Sequence
from pathlib import Path

import pytest

from benchmark import cli
from benchmark import configs
from benchmark import run
from benchmark import synth
from benchmark.generate import LANGUAGES
from benchmark.generate import Case
from benchmark.generate import generate
from benchmark.score import Counts
from benchmark.score import Prediction
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from tests.helpers import FakeStage

SEED = 20261208
SECRET = synth.make_password(random.Random(SEED), 18, alphabet=synth.ALNUM)


def case(text: str, secrets: Sequence[tuple[int, int, str]] = (), category: str = 'chat', language: str = 'en') -> Case:
    return Case(f'{category}-{language}', language, category, text, list(secrets))


def call(argv: Sequence[str], results: Path) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(argv, results_dir=results, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def test_a_prediction_holds_the_findings_and_whether_a_second_pass_changed_the_text() -> None:
    text = f'one {SECRET} two'
    redactor = Redactor([FakeStage('fake', values={SECRET: Kind.PASSWORD})])
    prediction, stages = run.predict(redactor, text)
    assert prediction == Prediction(((4, 4 + len(SECRET)),), second_pass_changed=False)
    assert stages == frozenset({'fake'})

    grow = FakeStage('grow', find=lambda t: [Span(t.index('two'), len(t), Kind.TOKEN)] if 'two' in t else [])
    growing = Redactor([grow])
    prediction, _ = run.predict(growing, 'one two')
    assert prediction.second_pass_changed is False
    placeholder = FakeStage('placeholder', find=lambda t: [Span(0, 3, Kind.TOKEN)] if t.startswith('one') else [])
    second = FakeStage('second', find=lambda t: [Span(t.index('two'), len(t), Kind.TOKEN)] if t.startswith('[') else [])
    prediction, stages = run.predict(Redactor([placeholder, second]), 'one two')
    assert prediction == Prediction(((0, 3),), second_pass_changed=True)
    assert stages == frozenset({'placeholder'})


def test_measuring_scores_every_case_and_counts_the_stages_that_flag_negatives() -> None:
    cases = [
        case(f'key {SECRET}', [(4, 4 + len(SECRET), 'password')], category='named-password'),
        case('ordinary words', category='chat'),
        case('build 42 is green', category='chat', language='ru'),
        case('build 42 again', category='chat', language='ru'),
    ]
    stages = [FakeStage('secrets', values={SECRET: Kind.PASSWORD}), FakeStage('numbers', values={'42': Kind.SECRET})]
    measurement = run.measure(Redactor(stages), cases)
    assert measurement.score.groups['named-password', 'en'].caught == 1
    assert measurement.score.groups['chat', 'en'] == Counts(cases=1, negatives=1, other_characters=14)
    assert measurement.score.groups['chat', 'ru'].flagged == 2
    assert measurement.flagged_by_stage == {('chat', 'ru'): {'numbers': 2}}
    assert measurement.seconds >= 0


def test_the_results_document_holds_every_count_per_group_in_a_fixed_order() -> None:
    cases = generate(SEED, 60)
    with configs.open_redactor('rules') as redactor:
        measurement = run.measure(redactor, cases)
    document = run.document({'rules': measurement}, seed=SEED, size=60)
    assert document['seed'] == SEED
    assert document['size'] == 60
    assert document['caught_fraction'] == 0.8
    assert set(document) == {'seed', 'size', 'caught_fraction', 'platform', 'python', 'configurations'}
    groups = document['configurations']['rules']
    assert [(g['category'], g['language']) for g in groups] == sorted(
        ((g['category'], g['language']) for g in groups),
        key=lambda pair: (run.CATEGORY_ORDER.index(pair[0]), ('ru', 'en', 'mixed').index(pair[1])),
    )
    assert sum(g['cases'] for g in groups) == 60
    assert all(set(g) == {'category', 'language', *Counts.__dataclass_fields__, 'flagged_by_stage'} for g in groups)


def test_two_documents_list_every_differing_count() -> None:
    cases = generate(SEED, 40)
    with configs.open_redactor('rules') as redactor:
        expected = run.document({'rules': run.measure(redactor, cases)}, seed=SEED, size=40)
    actual = json.loads(json.dumps(expected))
    group = actual['configurations']['rules'][0]
    group['caught'] += 1
    group['flagged_by_stage'] = {'entropy': 3}
    actual['configurations']['rules'].pop()
    stored = {(g['category'], g['language']) for g in expected['configurations']['rules']}
    extra = next(pair for pair in itertools.product(run.CATEGORY_ORDER, LANGUAGES) if pair not in stored)
    actual['configurations']['rules'].append({**group, 'category': extra[0], 'language': extra[1]})
    differences = run.differences(expected, actual, ['rules'])
    first = expected['configurations']['rules'][0]
    last = expected['configurations']['rules'][-1]
    where = f'rules {first["category"]}/{first["language"]}'
    assert f'{where} caught: results.json {first["caught"]}, measured {first["caught"] + 1}' in differences
    assert any(line.startswith(f'{where} flagged_by_stage:') for line in differences)
    assert f'rules {last["category"]}/{last["language"]}: in results.json, not measured' in differences
    assert f'rules {extra[0]}/{extra[1]}: measured, not in results.json' in differences
    assert len(differences) == 4
    assert run.differences(expected, expected, ['rules']) == []
    assert run.differences(expected, actual, ['model']) == ['model: not in results.json']


@pytest.mark.parametrize('field', [*Counts.__dataclass_fields__, 'flagged_by_stage'])
def test_a_difference_in_any_stored_count_is_listed(field: str) -> None:
    cases = generate(SEED, 40)
    with configs.open_redactor('rules') as redactor:
        expected = run.document({'rules': run.measure(redactor, cases)}, seed=SEED, size=40)
    actual = json.loads(json.dumps(expected))
    group = actual['configurations']['rules'][0]
    group[field] = {'entropy': 99} if field == 'flagged_by_stage' else group[field] + 1

    differences = run.differences(expected, actual, ['rules'])

    assert len(differences) == 1
    assert differences[0].startswith(f'rules {group["category"]}/{group["language"]} {field}: ')


def test_merging_keeps_other_configurations_and_refuses_another_setting() -> None:
    settings = {'seed': 1, 'size': 10, 'caught_fraction': 0.8, 'platform': 'p', 'python': 'v'}
    base = {**settings, 'configurations': {'rules': [], 'model': [1]}}
    new = {**base, 'configurations': {'rules': [2]}}
    assert run.merge(base, new)['configurations'] == {'rules': [2], 'model': [1]}
    added = run.merge(base, {**base, 'configurations': {'default': [3]}})
    assert list(added['configurations']) == ['rules', 'model', 'default']
    assert run.merge(None, new) == new
    earlier = run.merge({**base, 'configurations': {'model': [1]}}, new)
    assert list(earlier['configurations']) == ['rules', 'model']
    for field in ('seed', 'size', 'caught_fraction', 'platform', 'python'):
        with pytest.raises(configs.UsageError, match=field):
            run.merge(base, {**new, field: 'other'})


def test_the_markdown_table_is_a_function_of_the_document() -> None:
    cases = generate(SEED, 80)
    with configs.open_redactor('rules') as redactor:
        document = run.document({'rules': run.measure(redactor, cases)}, seed=SEED, size=80)
    page = run.render(document)
    assert page == run.render(json.loads(json.dumps(document)))
    assert page.startswith('# Benchmark results\n')
    assert page.endswith('\n') and not page.endswith('\n\n')
    assert f'seed {SEED}, 80 cases' in page
    assert '| rules |' in page
    assert '## rules' in page
    assert 'docs/benchmark.md' in page
    measured = run.render_measured(document, 'The counts below were measured by this run.')
    assert measured.startswith('# Benchmark run\n')
    assert measured.partition('\n- Platform: ')[2] == page.partition('\n- Platform: ')[2] != ''


def test_every_heading_of_the_markdown_table_is_unique() -> None:
    cases = generate(SEED, 40)
    with configs.open_redactor('rules') as redactor:
        measurement = run.measure(redactor, cases)
    page = run.render(run.document({'rules': measurement, 'default': measurement}, seed=SEED, size=40))
    headings = [line for line in page.splitlines() if line.startswith('#')]
    assert len(headings) == len(set(headings)) == 10
    assert '### default by category' in headings


def test_the_committed_table_is_rendered_from_the_committed_counts() -> None:
    document = json.loads((run.RESULTS_DIR / 'results.json').read_text(encoding='utf-8'))
    assert (run.RESULTS_DIR / 'results.md').read_text(encoding='utf-8') == run.render(document)
    assert list(document['configurations']) == list(configs.CHECKED)
    assert (document['seed'], document['size']) == (SEED, 2000)
    assert (document['platform'], document['python']) == ('Linux x86_64', 'CPython 3.14')
    assert (run.RESULTS_DIR / 'results.json').read_text(encoding='utf-8') == run.dump(document)


def test_a_results_document_is_stored_as_indented_json_ending_in_one_line_break() -> None:
    text = run.dump({'seed': 1, 'configurations': {}})
    assert text == '{\n  "seed": 1,\n  "configurations": {}\n}\n'


def write_lines(path: Path, lines: Sequence[str]) -> Path:
    path.write_text(''.join(f'{line}\n' for line in lines), encoding='utf-8')
    return path


def test_an_external_labeled_file_is_scored(tmp_path: Path) -> None:
    text = f'the password is {SECRET} now'
    good = {'id': 'a', 'language': 'en', 'category': 'mine', 'text': text, 'secrets': [[16, 16 + len(SECRET), 'password']]}
    other = {**good, 'id': 'b', 'text': 'nothing to see', 'secrets': []}
    path = write_lines(tmp_path / 'cases.jsonl', [json.dumps(good), '', json.dumps(other)])

    assert run.load_cases(path) == [
        Case('a', 'en', 'mine', text, [(16, 16 + len(SECRET), 'password')]),
        Case('b', 'en', 'mine', 'nothing to see', []),
    ]
    code, out, _ = call(['run', '--config', 'rules', '--cases', str(path)], tmp_path)
    assert code == 0
    assert '| mine |' in out


HIDDEN = 'hunter-Q7v-unique'


def record(**fields: object) -> str:
    return json.dumps({'id': 'a', 'language': 'en', 'category': 'c', 'text': HIDDEN, 'secrets': [], **fields})


@pytest.mark.parametrize(
    ('line', 'problem'),
    [
        (f'{{"id": "a", "text": "{HIDDEN}"', 'is not valid JSON'),
        (f'["{HIDDEN}"]', 'is not a JSON object'),
        (record(secrets=None).replace(', "secrets": null', ''), 'lacks the field secrets'),
        (record(text=5), 'text must be a string'),
        (record(id=None), 'id must be a string'),
        (record(secrets=HIDDEN), 'secrets must be a list'),
        (record(secrets=[[0, 3]]), 'secret 1 must be'),
        (record(secrets=[[0, '3', 'x']]), 'secret 1 must be'),
        (record(secrets=[[0, True, 'x']]), 'secret 1 must be'),
        (record(secrets=[[0, 99, 'x']]), 'secret 1 lies outside'),
        (record(secrets=[[-1, 3, 'x']]), 'secret 1 lies outside'),
        (record(secrets=[[4, 4, 'x']]), 'secret 1 starts at or after its end'),
        (record(secrets=[[4, 8, 'x'], [0, 3, 'x']]), 'secret 2 starts before the end of secret 1'),
        (record(secrets=[[0, 5, 'x'], [4, 8, 'x']]), 'secret 2 starts before the end of secret 1'),
    ],
)
def test_a_malformed_case_names_its_line_and_never_quotes_the_text(tmp_path: Path, line: str, problem: str) -> None:
    good = json.dumps({'id': 'g', 'language': 'en', 'category': 'c', 'text': 'fine', 'secrets': []})
    path = write_lines(tmp_path / 'cases.jsonl', [good, line])
    with pytest.raises(run.CasesError) as error:
        run.load_cases(path)
    message = str(error.value)
    assert message.startswith(f'{path}:2: ')
    assert problem in message
    assert HIDDEN not in message
    assert 'hunter' not in repr(error.value)

    code, _, err = call(['run', '--config', 'rules', '--cases', str(path)], tmp_path)
    assert code == 2
    assert problem in err
    assert HIDDEN not in err


def test_a_file_that_is_not_utf8_or_holds_no_case_is_refused(tmp_path: Path) -> None:
    path = tmp_path / 'cases.jsonl'
    path.write_bytes(b'{"text": "\xff\xfe"}\n')
    with pytest.raises(run.CasesError, match=r':1: the line is not UTF-8'):
        run.load_cases(path)
    write_lines(path, ['', '   '])
    with pytest.raises(run.CasesError, match='holds no case'):
        run.load_cases(path)
    with pytest.raises(run.CasesError, match='cannot be read'):
        run.load_cases(tmp_path / 'missing.jsonl')

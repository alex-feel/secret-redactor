"""Tests of the issue forms, their chooser configuration and the pull request template.

The gates read these files: the issue gate expects the checkbox group every form opens with, and the
pull request gate reads its boxes from the template. Each test that ties a file to a gate reads the rule
from the gate's own code, so a form or a template that drifts from the gate fails here.
"""

from pathlib import Path
from typing import Any

import pytest
import yaml

from tools import contribution_gate

ROOT = Path(__file__).resolve().parent.parent
FORMS_DIR = ROOT / '.github' / 'ISSUE_TEMPLATE'
TEMPLATE = ROOT / '.github' / 'PULL_REQUEST_TEMPLATE.md'
REPOSITORY = 'https://github.com/alex-feel/secret-redactor'

FORM_LABELS = {
    'bug-report.yml': 'bug',
    'detection-report.yml': 'detection',
    'docs-issue.yml': 'documentation',
    'feature-request.yml': 'enhancement',
    'question.yml': 'question',
}
LATEST_VERSION = 'I am using the latest version of secret-redactor'
NO_DUPLICATES = 'I searched existing issues and found no duplicates'
NO_REAL_SECRET = 'This issue contains no real secret: every value in it is made up'
TEMPLATE_BOXES = [
    'The issue above is assigned to me.',
    'I have read every line of this change and can explain it.',
    'The tests and the quality gate pass on my machine: `uv run pytest -n 4 -m "not network and not benchmark"` and '
    '`uv run pre-commit run --all-files`.',
    'A behavior change comes with a test that failed before it.',
    'The title follows Conventional Commits.',
    'The change holds no real secret and no string shaped like a real provider token.',
]


def load_form(name: str) -> dict[str, Any]:
    form: dict[str, Any] = yaml.safe_load((FORMS_DIR / name).read_text(encoding='utf-8'))
    return form


def fields(name: str) -> dict[str, dict[str, Any]]:
    return {element['id']: element for element in load_form(name)['body'] if element['type'] != 'markdown'}


def introduction(name: str) -> str:
    first: dict[str, Any] = load_form(name)['body'][0]
    assert first['type'] == 'markdown'
    value: str = first['attributes']['value']
    return value


def checks_group(name: str) -> dict[str, Any]:
    group: dict[str, Any] = load_form(name)['body'][1]
    return group


def option_labels(name: str) -> list[str]:
    return [option['label'] for option in checks_group(name)['attributes']['options']]


def rendered(name: str, *, unticked: int | None = None) -> str:
    """Write the issue body GitHub makes of a submitted form, with every field answered.

    Args:
        name: The form file.
        unticked: The index of one box of the checks group to leave unticked, or None to tick every box.

    Returns:
        The body: one level-three heading per field, its answer below it.
    """
    parts: list[str] = []
    for element in load_form(name)['body']:
        if element['type'] == 'markdown':
            continue
        attributes = element['attributes']
        if element['type'] == 'checkboxes':
            labels = [option['label'] for option in attributes['options']]
            answer = '\n'.join(f'- [{" " if index == unticked else "x"}] {label}' for index, label in enumerate(labels))
        elif element['type'] == 'dropdown':
            answer = attributes['options'][0]
        else:
            answer = 'made-up answer'
        parts.append(f'### {attributes["label"]}\n\n{answer}')
    return '\n\n'.join(parts)


def test_the_forms_directory_holds_the_five_forms_and_the_chooser_configuration() -> None:
    assert sorted(path.name for path in FORMS_DIR.iterdir()) == sorted([*FORM_LABELS, 'config.yml'])


@pytest.mark.parametrize('name', sorted(FORM_LABELS))
def test_each_form_carries_its_one_label_and_no_title_type_project_or_assignee(name: str) -> None:
    form = load_form(name)

    assert {'name', 'description', 'body'} <= set(form)
    assert form['labels'] == [FORM_LABELS[name]]
    assert set(form) == {'name', 'description', 'labels', 'body'}


@pytest.mark.parametrize('name', sorted(FORM_LABELS))
def test_each_form_opens_with_the_checks_group_the_issue_gate_requires(name: str) -> None:
    group = checks_group(name)
    options = group['attributes']['options']

    assert group['type'] == 'checkboxes'
    assert group['attributes']['label'] == contribution_gate.FORM_CHECKS_HEADING
    assert len(options) >= contribution_gate.MIN_FORM_BOXES
    assert all(option['required'] is True for option in options)
    assert NO_DUPLICATES in option_labels(name)
    assert NO_REAL_SECRET in option_labels(name)
    assert len(option_labels(name)) == 3


@pytest.mark.parametrize('name', ['bug-report.yml', 'detection-report.yml'])
def test_the_bug_and_detection_forms_ask_for_the_latest_version(name: str) -> None:
    assert option_labels(name)[0] == LATEST_VERSION


@pytest.mark.parametrize('name', sorted(FORM_LABELS))
def test_a_submitted_form_passes_the_issue_gate_and_one_unticked_box_fails_it(name: str) -> None:
    assert contribution_gate.form_checks_ticked(rendered(name))
    assert not contribution_gate.form_checks_ticked(rendered(name, unticked=1))


@pytest.mark.parametrize('name', sorted(FORM_LABELS))
def test_each_introduction_says_never_to_paste_a_real_secret_and_how_to_stand_in_for_one(name: str) -> None:
    text = ' '.join(introduction(name).split())

    assert 'never paste a real secret' in text.lower()
    assert 'same length, character kinds and prefix' in text
    for host in ('example.com', 'example.net', 'example.org'):
        assert host in text


@pytest.mark.parametrize('name', ['bug-report.yml', 'detection-report.yml'])
def test_the_bug_and_detection_introductions_ask_for_a_reproduction_over_a_diagnosis(name: str) -> None:
    text = ' '.join(introduction(name).split())

    assert 'reproduction' in text
    assert 'harder to work with than none' in text


@pytest.mark.parametrize('name', sorted(FORM_LABELS))
def test_no_dropdown_offers_the_word_github_reserves_for_no_choice(name: str) -> None:
    """GitHub rejects a form whose dropdown lists None, which it adds itself to an optional dropdown."""
    options = [option for element in fields(name).values() for option in element['attributes'].get('options', [])]

    assert options
    assert [option for option in options if isinstance(option, str) and option.lower() == 'none'] == []


@pytest.mark.parametrize('name', sorted(FORM_LABELS))
def test_every_field_has_a_unique_id(name: str) -> None:
    elements = [element for element in load_form(name)['body'] if element['type'] != 'markdown']

    assert all('id' in element for element in elements)
    assert len({element['id'] for element in elements}) == len(elements)


def assert_required(field: dict[str, Any], kind: str, render: str | None = None) -> None:
    assert field['type'] == kind
    assert field['validations']['required'] is True
    assert field['attributes'].get('render') == render


def test_the_detection_form_requires_the_text_the_result_and_the_setup() -> None:
    found = fields('detection-report.yml')

    assert found['kind']['attributes']['options'] == [
        'A secret was not replaced',
        'Part of a secret was left in the text',
        'Harmless text was replaced',
        'A placeholder has the wrong kind or number',
    ]
    assert found['pipeline']['attributes']['options'] == [
        'Redactor.default',
        'The default rules alone (default_rules)',
        'The ONNX route (OnnxTokenClassifier)',
        'The transformers stage (TransformersTokenClassifier)',
        'A custom pipeline',
    ]
    assert_required(found['kind'], 'dropdown')
    assert_required(found['text'], 'textarea', 'text')
    assert_required(found['output'], 'textarea', 'text')
    assert_required(found['expected'], 'textarea')
    assert_required(found['code'], 'textarea', 'python')
    assert_required(found['pipeline'], 'dropdown')
    assert_required(found['version'], 'input')
    assert_required(found['python-version'], 'input')
    assert_required(found['os'], 'dropdown')
    assert found['additional']['type'] == 'textarea'
    assert 'validations' not in found['additional']
    assert len(found) == 11


def test_the_bug_form_requires_the_code_the_extras_and_the_setup() -> None:
    found = fields('bug-report.yml')

    assert found['extras']['attributes']['options'] == ['No extras', 'onnx', 'transformers', 'Both']
    assert_required(found['description'], 'textarea')
    assert_required(found['code'], 'textarea', 'python')
    assert_required(found['extras'], 'dropdown')
    assert_required(found['version'], 'input')
    assert_required(found['python-version'], 'input')
    assert_required(found['os'], 'dropdown')
    assert found['error-output']['attributes']['render'] == 'text'
    assert 'validations' not in found['error-output']
    assert len(found) == 8


def test_the_documentation_form_lists_every_page() -> None:
    options = fields('docs-issue.yml')['affected-docs']['attributes']['options']
    docs = [f'docs/{path.name}' for path in sorted((ROOT / 'docs').glob('*.md'))]
    pages = ['README.md', 'CONTRIBUTING.md', 'SECURITY.md', *docs]

    assert options == [*pages, 'Other or not sure']
    assert all((ROOT / page).is_file() for page in pages)


def test_the_chooser_offers_forms_only_and_links_the_private_channel_and_the_documentation() -> None:
    config = yaml.safe_load((FORMS_DIR / 'config.yml').read_text(encoding='utf-8'))
    urls = [link['url'] for link in config['contact_links']]

    assert config['blank_issues_enabled'] is False
    assert urls == [f'{REPOSITORY}/security/advisories/new', f'{REPOSITORY}/blob/main/README.md']


def test_the_template_names_the_issue_on_a_line_of_its_own() -> None:
    lines = TEMPLATE.read_text(encoding='utf-8').splitlines()

    assert 'Fixes #' in lines
    assert contribution_gate.closing_references('Fixes #') == []


def test_the_template_asks_for_a_summary_in_the_authors_own_words() -> None:
    text = TEMPLATE.read_text(encoding='utf-8')
    lines = text.splitlines()
    summary = next(index for index, line in enumerate(lines) if line.lstrip('#').strip() == 'Summary')

    assert lines[summary].startswith('#')
    assert lines[summary + 2].startswith('<!--') and lines[summary + 2].endswith('-->')
    assert 'own words' in lines[summary + 2]
    assert '## Checklist' in lines


def test_the_boxes_the_pull_request_gate_requires_are_the_boxes_of_the_template() -> None:
    boxes = contribution_gate.template_boxes(TEMPLATE.read_text(encoding='utf-8'))

    assert boxes == TEMPLATE_BOXES
    assert contribution_gate.TEMPLATE.resolve() == TEMPLATE.resolve()


def test_a_description_written_from_the_template_with_every_box_ticked_lacks_no_box() -> None:
    template = TEMPLATE.read_text(encoding='utf-8')
    boxes = contribution_gate.template_boxes(template)
    description = template.replace('- [ ]', '- [x]').replace('Fixes #', 'Fixes #12')

    assert contribution_gate.unticked_boxes(description, boxes) == []
    assert contribution_gate.unticked_boxes(template, boxes) == boxes
    assert contribution_gate.closing_references(description) == [12]

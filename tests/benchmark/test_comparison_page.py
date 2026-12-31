"""The comparison page is rendered from a comparison document alone, and refuses data its sentences do not hold for.

Every test renders the made-up document of `tests.benchmark.comparison_data`, for which every relation of
`CLAIMS` holds, or a copy of it with one thing changed.
"""

import re
from collections.abc import Callable
from typing import Any

import pytest

from benchmark import comparison
from benchmark import comparison_page
from benchmark import comparison_render
from benchmark import generate
from benchmark import run
from benchmark.comparison import DEFAULT
from benchmark.comparison import DEFAULT_LIKE
from benchmark.comparison import DEFAULT_RULE_TESTS
from benchmark.comparison import MODEL
from benchmark.comparison import PAGE_CLASSES
from benchmark.comparison import PATH
from benchmark.comparison import REPETITIVE
from benchmark.comparison import RULES
from benchmark.comparison import RULES_LIKE
from benchmark.comparison import TOOL
from benchmark.comparison import TOOL_LIKE
from benchmark.comparison import TOOL_RULE_TESTS
from benchmark.comparison import UNION
from benchmark.comparison import URL
from benchmark.run import without_second_pass
from tests.benchmark import comparison_data as data

CLASS_NAMES = tuple(PAGE_CLASSES)

type Document = dict[str, Any]


def table_line(page: str, first_cell: str) -> list[str]:
    lines = [line for line in page.splitlines() if line.startswith(f'| {first_cell} |')]
    assert len(lines) == 1, (first_cell, lines)
    return [cell.strip() for cell in lines[0].strip('|').split('|')]


def table_lines(page: str, first_cell: str) -> list[list[str]]:
    lines = [line for line in page.splitlines() if line.startswith(f'| {first_cell} |')]
    return [[cell.strip() for cell in line.strip('|').split('|')] for line in lines]


def header_after(page: str, row_line: str) -> list[str]:
    lines = page.splitlines()
    index = next(number for number, line in enumerate(lines) if line.startswith(row_line))
    while not lines[index - 1].startswith('| ---'):
        index -= 1
    return [cell.strip() for cell in lines[index - 2].strip('|').split('|')]


def test_the_page_names_the_stored_date_versions_and_commits() -> None:
    page = comparison_render.render(data.document())

    assert 'made on 2026-12-30' in page
    assert f'Secret Redactor 0.2.0, commit `{"a" * 40}`' in page
    assert ' 2.0.3 (`made-up==2.0.3`), source [https://example.org/tool](https://example.org/tool) at tag `v2.0.3`' in page
    assert f'commit `{"c" * 40}`' in page
    assert '- Platform: Linux x86_64, CPython 3.14' in page
    assert '- Caught fraction: 0.8' in page
    assert f'These are the 20 cases the benchmark generates from seed 20261208 at commit `{"a" * 40}`' in page
    assert '(7 cases changed)' in page
    assert 'the tests of the 7 rules its default configuration holds' in page
    assert '1 tests that expect a finding on a file path' in page
    assert not re.search(r'\{[a-z_]+(\.[a-z_]+)*\}', page)
    assert page.endswith('| License | MIT | MIT |\n')


def test_the_union_row_shows_no_second_pass_figure_and_a_row_shows_its_own() -> None:
    document = data.document()

    page = comparison_render.render(document)

    union = table_line(page, UNION)
    header = header_after(page, f'| {UNION} |')
    assert 'Second-pass changes' not in header
    assert len(union) == len(header)
    like = table_line(page, DEFAULT_LIKE)
    like_header = header_after(page, f'| {DEFAULT_LIKE} |')
    assert like[like_header.index('Second-pass changes')] == '5'
    document['rows'][DEFAULT_LIKE]['second_pass'] = None
    again = table_line(comparison_render.render(document), DEFAULT_LIKE)
    assert again[like_header.index('Second-pass changes')] == ''


def test_the_totals_come_from_the_stored_groups() -> None:
    page = comparison_render.render(data.document())

    tool = table_line(page, TOOL)
    header = header_after(page, f'| {TOOL} |')
    assert dict(zip(header, tool, strict=True)) == {
        'Configuration': TOOL,
        'Cases': '20',
        'Caught': '4',
        'Fully masked': '3',
        'Partial': '0',
        'Missed': '12',
        'Flagged': '2',
        'Leak %': f'{100 * 121 / 160:.2f}',
        'Over-masking %': '1.00',
        'Placeholders reported': '0',
    }
    assert table_line(page, 'rules')[1:3] == ['20', '14']
    assert "replaces something in 2, the library's rule stages in 1 and its default pipeline in 3" in page
    assert 'the union catches 13 cases against 4 for' in page


def test_the_prose_figures_come_from_the_row_each_sentence_names() -> None:
    page = comparison_render.render(data.document())

    assert 'Of the 4 harmless cases ' in page
    assert 'replaces 1.00 %, the rule stages 0.10 % and the default pipeline 0.50 %.' in page
    assert "The library's default pipeline catches 16 and replaces 0.50 % of the characters outside secrets" in page
    assert 'outside secrets against 3.00 % for the union:' in page
    assert 'catches 7 of these cases against 4 of the unchanged ones;' in page


def test_the_summary_places_the_other_tool_between_the_rule_stages_and_the_default_pipeline_on_harmless_cases() -> None:
    page = comparison_render.render(data.document())

    assert (
        "and replaces something in fewer harmless cases of the generated set than the library's default pipeline, "
        "though in more than the library's rule stages.\n"
    ) in page


def test_the_cross_table_counts_each_case_under_the_category_stored_for_it() -> None:
    page = comparison_render.render(data.document())

    crosses = table_lines(page, 'named-password')
    assert ['named-password', '2', '1', '0', '1', '0'] in crosses
    assert ['provider-token', '2', '1', '0', '1', '0'] in table_lines(page, 'provider-token')
    assert ['unnamed-password', '2', '0', '0', '0', '2'] in table_lines(page, 'unnamed-password')
    assert ['named-password', '2', '1', '2', '2'] in crosses
    assert ['provider-token', '2', '1', '2', '2', '2'] in table_lines(page, 'provider-token')
    assert not table_lines(page, 'chat')


def test_the_same_document_gives_the_same_page_whatever_the_generator_holds(monkeypatch: pytest.MonkeyPatch) -> None:
    first = comparison_render.render(data.document())
    second = comparison_render.render(data.document())

    monkeypatch.setattr(generate, 'CATEGORIES', tuple(reversed(generate.CATEGORIES)))
    monkeypatch.setattr(generate, 'POSITIVE_CATEGORIES', ('chat',))
    monkeypatch.setattr(run, 'CATEGORY_ORDER', tuple(reversed(run.CATEGORY_ORDER)))
    third = comparison_render.render(data.document())

    assert first == second == third


def test_the_path_sentence_counts_the_lines_left_or_partly_replaced_without_the_path() -> None:
    page = comparison_render.render(data.document())

    assert '3 of those lines come from tests that set a file path' in page
    assert 'leaves or replaces only in part 2 of those lines, measured in the same run' in page
    assert "The table sorts the 2 lines the library's rule stages leave" in page


def test_the_rule_test_tables_count_the_stored_letters_and_classes() -> None:
    page = comparison_render.render(data.document())

    assert table_line(page, 'match') == ['match', '5', '4', '1', '0', '3', '0', '2', '3', '1', '1']
    assert table_line(page, 'no-match') == ['no-match', '17', '2', '15', '3', '14', '15', '2']
    assert table_line(page, 'Provider value with no fixed prefix') == [
        'Provider value with no fixed prefix',
        '1',
        '1',
        '`r-a` 1',
    ]
    assert table_line(page, 'Test that sets a file path') == ['Test that sets a file path', '1', '0', '`r-b` 1']
    random = table_line(page, CLASS_NAMES[0])
    assert random[1:] == ['4', '2', '1']
    assert table_line(page, CLASS_NAMES[3])[1:] == ['2', '0', '1']
    assert 'itself replaces something in 2 of them with all its rules active' in page
    assert 'replaces something in 15, including 1 of those 2.' in page
    assert 'The table sorts the 14 lines only the library replaces in' in page
    assert 'The largest class, 4 lines, holds random-looking values' in page
    assert 'In 8 lines the replaced value has a shape' in page
    assert 'The other 2 hold a short value' in page


def _set(path: tuple[str | int, ...], value: object) -> Callable[[Document], None]:
    def change(document: Document) -> None:
        target: Any = document
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value

    return change


def _over_masked(row: str, characters: int) -> Callable[[Document], None]:
    def change(document: Document) -> None:
        document['rows'][row]['groups'][0]['over_masked_characters'] = characters

    return change


def _letters(row: str, row_letters: str) -> Callable[[Document], None]:
    def change(document: Document) -> None:
        stored = document['rows'][row]
        first = stored['groups'][0]
        rule_tests = stored['set'] == 'rule-tests'
        labels = [f'{kind}/-' for kind, _, _ in data.LINES] if rule_tests else data.CASES
        counts = (first['over_masked_characters'], first.get('second_pass_changes', 0))
        stored['letters'] = row_letters
        rebuilt = data.groups(row_letters, labels, *counts)
        stored['groups'] = rebuilt if 'second_pass_changes' in first else without_second_pass(rebuilt)

    return change


def _code(line: int, code: str) -> Callable[[Document], None]:
    return _set(('rows', DEFAULT_RULE_TESTS, 'classes', line), code)


def _codes(lines: tuple[int, ...], code: str) -> Callable[[Document], None]:
    def change(document: Document) -> None:
        for line in lines:
            _code(line, code)(document)

    return change


def _rule_test(row: str, base: str, changed: dict[int, str]) -> Callable[[Document], None]:
    letters = list(base)
    for index, letter in changed.items():
        letters[index] = letter
    return _letters(row, ''.join(letters))


BREAKS = [
    _letters(RULES, data.letters({category: 'mm' for category in data.POSITIVE}, 'x---')),
    _letters(DEFAULT, data.letters({'named-password': 'mm'}, 'xxx-')),
    _letters(RULES, data.letters({'unnamed-password': 'mm', 'named-password': 'mf'}, 'x---')),
    _letters(TOOL, data.TOOL[:1] + 'f' + data.TOOL[2:]),
    _letters(TOOL, data.TOOL[:7] + 'f' + data.TOOL[8:]),
    _letters(TOOL, data.TOOL[:10] + 'f' + data.TOOL[11:]),
    _letters(TOOL, data.TOOL.replace('-', 'x')),
    _letters(RULES, data.letters({'unnamed-password': 'mm'}, 'xx--')),
    _over_masked(TOOL, 1),
    _letters(UNION, data.letters({}, 'xxxx')),
    _over_masked(UNION, 1),
    _over_masked(MODEL, 1),
    _letters(TOOL_LIKE, data.TOOL),
    _letters(TOOL_LIKE, data.TOOL_LIKE[:10] + 'f' + data.TOOL_LIKE[11:]),
    _letters(RULES_LIKE, 'f' * 20),
    _rule_test(TOOL_RULE_TESTS, data.TOOL_RULE_TESTS, dict.fromkeys(range(4), 'm')),
    _set(('rows', TOOL_RULE_TESTS, 'without_path'), 'ffm-'),
    _rule_test(TOOL_RULE_TESTS, data.TOOL_RULE_TESTS, dict.fromkeys(range(6, 23), 'x')),
    _codes((9, 10), 'code expression'),
    _code(15, REPETITIVE),
    _code(17, 'random-looking value'),
    _code(18, 'random-looking value'),
    _code(19, 'random-looking value'),
    _code(20, URL),
    _code(22, 'random-looking value'),
    _code(14, 'random-looking value'),
    _code(13, 'random-looking value'),
]
"""One change per relation of `CLAIMS`, in its order, that makes that relation false."""


def test_every_relation_has_a_change_that_makes_it_false() -> None:
    assert len(BREAKS) == len(comparison_page.CLAIMS)


def test_every_relation_names_one_claim_and_no_tool() -> None:
    relations = [claim.relation for claim in comparison_page.CLAIMS]

    assert len(set(relations)) == len(relations)
    assert [relation for relation in relations if comparison.TOOL in relation.lower()] == []


@pytest.mark.parametrize('number', range(len(BREAKS)))
def test_a_relation_made_false_makes_render_raise_naming_its_relation(number: int) -> None:
    claim = comparison_page.CLAIMS[number]
    document = data.document()
    assert claim.holds(comparison.Facts(document))
    BREAKS[number](document)

    assert not claim.holds(comparison.Facts(document))
    with pytest.raises(comparison_render.PageError) as raised:
        comparison_render.render(document)
    assert claim.relation in str(raised.value)
    assert comparison.TOOL not in str(raised.value).lower()


def test_each_narrower_code_is_held_on_its_own_while_its_class_keeps_lines() -> None:
    run_break = data.document()
    _code(15, REPETITIVE)(run_break)
    path_break = data.document()
    _code(20, URL)(path_break)

    for document, code in ((run_break, REPETITIVE), (path_break, URL)):
        assert code in document['rows'][DEFAULT_RULE_TESTS]['classes']
        with pytest.raises(comparison_render.PageError):
            comparison_render.render(document)
    assert PATH not in path_break['rows'][DEFAULT_RULE_TESTS]['classes']


def test_a_missing_row_or_a_tool_rule_test_row_without_letters_without_the_path_makes_render_raise() -> None:
    document = data.document()
    del document['rows'][RULES]
    del document['rows'][DEFAULT_RULE_TESTS]
    with pytest.raises(comparison_render.PageError) as raised:
        comparison_render.render(document)
    assert RULES in str(raised.value)
    assert DEFAULT_RULE_TESTS in str(raised.value)

    document = data.document()
    del document['rows'][TOOL_RULE_TESTS]['without_path']
    with pytest.raises(comparison_render.PageError) as raised:
        comparison_render.render(document)
    assert str(raised.value) == (
        "the other tool's row on the rule tests holds no without_path letters: record it with --path-arg"
    )


def test_the_missing_rows_of_the_other_tool_are_named_without_its_name() -> None:
    document = data.document()
    for name in (TOOL, UNION, TOOL_LIKE, TOOL_RULE_TESTS, RULES_LIKE):
        del document['rows'][name]

    with pytest.raises(comparison_render.PageError) as raised:
        comparison_render.render(document)

    assert str(raised.value) == (
        "these rows are not stored: the other tool's row on the generated cases; "
        'the union of the other tool and the model stage; '
        "the other tool's row on the like-for-like cases; rules@like-for-like; "
        "the other tool's row on the rule tests"
    )

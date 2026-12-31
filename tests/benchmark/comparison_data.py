"""A complete made-up comparison document for which every relation of the page holds.

The generated set holds one English and one Russian case of eight positive categories and four harmless
cases, the categories interleaved as the generator interleaves them; the rule-test set holds 24 made-up
lines of every kind. The rule stages flag one harmless case, the other tool two and the default pipeline
three, and of the two `no-match` lines the other tool replaces something in, the default pipeline
replaces something in one. Each row's groups are summed from its outcome letters, so the counts and the
letters agree as they do in a recorded document, and the union's groups hold no second-pass count, as
`comparison.row` stores them. `letters` and `rule_test_letters` build the letters of
a row from what differs from a default, so a test changes one outcome by naming it.
"""

from dataclasses import asdict
from typing import Any

from benchmark.comparison import OTHER_SECRET
from benchmark.comparison import PAGE_ROWS
from benchmark.comparison import PATH
from benchmark.comparison import REPETITIVE
from benchmark.comparison import RUN
from benchmark.comparison import URL
from benchmark.run import without_second_pass
from benchmark.score import Counts

POSITIVE = (
    'named-password',
    'unnamed-password',
    'login-password',
    'human-password',
    'provider-token',
    'url-userinfo',
    'authorization-header',
    'long-message',
)
"""The positive categories of the made-up generated set, in their order."""

CASES = [
    *(f'{category}/en' for category in POSITIVE),
    'chat/en',
    'chat/en',
    *(f'{category}/ru' for category in POSITIVE),
    'chat/ru',
    'chat/ru',
]
"""The category and language of each generated case: first every English case, then every Russian one."""

OTHER_CHARACTERS = 100
"""The characters outside secrets in each case."""


def letters(changed: dict[str, str] | None = None, negatives: str = '----') -> str:
    """Build the outcome letters of a row on the generated set.

    Args:
        changed: Per category, the letters of its English and its Russian case; `ff` for any other.
        negatives: The letters of the four harmless cases, the two English ones first.

    Returns:
        One letter per case of `CASES`.
    """
    per = {category: 'ff' for category in POSITIVE} | (changed or {})
    english = ''.join(per[category][0] for category in POSITIVE)
    russian = ''.join(per[category][1] for category in POSITIVE)
    return english + negatives[:2] + russian + negatives[2:]


TOOL = letters(
    {
        'named-password': 'fm',
        'unnamed-password': 'mm',
        'login-password': 'fm',
        'human-password': 'cm',
        'provider-token': 'fm',
        'url-userinfo': 'mm',
        'authorization-header': 'mm',
        'long-message': 'mm',
    },
    '--xx',
)
RULES = letters({'unnamed-password': 'mm'}, 'x---')
DEFAULT = letters({}, 'xxx-')
UNION = letters({'unnamed-password': 'mm', 'long-message': 'mf'}, 'xxxx')
MODEL = letters({'unnamed-password': 'pm'}, 'xxxx')
TOOL_LIKE = letters(
    {
        'named-password': 'fm',
        'unnamed-password': 'mm',
        'login-password': 'fm',
        'human-password': 'cm',
        'provider-token': 'ff',
        'url-userinfo': 'fm',
        'authorization-header': 'fm',
        'long-message': 'mm',
    },
    '--xx',
)

LINES = [
    ('match', 'r-a', False),
    ('match', 'r-b', True),
    ('match', 'r-c', True),
    ('match', 'r-d', False),
    ('match', 'r-e', True),
    ('match-component', 'r-f', False),
    ('no-match', 'r-g', False),
    ('no-match', 'r-h', False),
    ('no-match', 'r-i', True),
    *(('no-match', f'r-{index}', False) for index in range(9, 23)),
    ('no-match-component', 'r-z', False),
]
"""The kind, rule id and path flag of each rule-test line."""

DEFAULT_ONLY_CODES = {
    9: 'random-looking value',
    10: 'random-looking value',
    11: 'random-looking value',
    12: 'random-looking value',
    13: OTHER_SECRET,
    14: 'short value',
    15: RUN,
    16: REPETITIVE,
    17: 'placeholder word',
    18: 'reference to a variable or template',
    19: 'code expression',
    20: PATH,
    21: URL,
    22: 'hex digest or id',
}
"""The class code of each `no-match` line only the default pipeline replaces something in."""


def rule_test_letters(changed: dict[int, str]) -> str:
    """Build the outcome letters of a row on the rule tests.

    Args:
        changed: The letter of each line that is not left clean.

    Returns:
        One letter per line of `LINES`.
    """
    return ''.join(changed.get(index, '-') for index in range(len(LINES)))


TOOL_RULE_TESTS = rule_test_letters({0: 'f', 1: 'f', 2: 'f', 3: 'f', 4: 'p', 5: 'm', 6: 'x', 7: 'x'})
RULES_RULE_TESTS = rule_test_letters({0: 'm', 1: 'm', 2: 'f', 3: 'f', 4: 'f', 5: 'f', 6: 'x', 9: 'x', 10: 'x'})
DEFAULT_RULE_TESTS = rule_test_letters(
    {0: 'p', 1: 'm', 2: 'f', 3: 'f', 4: 'f', 5: 'f', 6: 'x', **dict.fromkeys(DEFAULT_ONLY_CODES, 'x')}
)
WITHOUT_PATH = 'mfm-'
"""The tool's letters without the path, for lines 1, 2, 4 and 8, the lines whose test sets a path."""

CONTEXTS = {0: 'provider value with no fixed prefix', 1: 'line from a test that sets a file path'}
"""The context class of each `match` line the rule stages leave."""

_LEAKED = {'f': 0, 'c': 1, 'p': 5, 'm': 10}


def groups(row_letters: str, labels: list[str], over_masked: int, second_pass: int = 0) -> list[dict[str, Any]]:
    """Sum outcome letters into the groups of a row.

    Args:
        row_letters: The row's letter of each case.
        labels: The `category/language` of each case.
        over_masked: The characters outside secrets the row replaces, all counted in its first group.
        second_pass: The second-pass changes, all counted in its first group.

    Returns:
        One group per category and language, in the order they first occur.
    """
    sums: dict[tuple[str, str], Counts] = {}
    for letter, label in zip(row_letters, labels, strict=True):
        category, language = label.split('/')
        positive = letter in 'fcpm'
        counts = Counts(
            cases=1,
            positives=int(positive),
            caught=int(letter in 'fc'),
            fully_masked=int(letter == 'f'),
            partial=int(letter == 'p'),
            missed=int(letter == 'm'),
            negatives=int(not positive),
            flagged=int(letter == 'x'),
            secret_characters=10 * positive,
            leaked_characters=_LEAKED.get(letter, 0),
            other_characters=OTHER_CHARACTERS,
        )
        sums[category, language] = sums.get((category, language), Counts()) + counts
    entries = []
    for number, ((category, language), counts) in enumerate(sums.items()):
        fields = asdict(counts)
        if number == 0:
            fields['over_masked_characters'] = over_masked
            fields['second_pass_changes'] = second_pass
        entries.append({'category': category, 'language': language, **fields, 'flagged_by_stage': {}})
    return entries


def _row(set_name: str, row_letters: str, over_masked: int, second_pass: int | None = 0) -> dict[str, Any]:
    labels = [f'{kind}/-' for kind, _, _ in LINES] if set_name == 'rule-tests' else CASES
    return {
        'set': set_name,
        'ran': {'configuration': 'made-up'},
        'groups': groups(row_letters, labels, over_masked, second_pass or 0),
        'letters': row_letters,
        'second_pass': second_pass,
    }


def _rule_test_row(row_letters: str, classes: dict[int, str], stages: dict[int, list[str]]) -> dict[str, Any]:
    row = _row('rule-tests', row_letters, 0)
    row['classes'] = [classes.get(index) for index in range(len(LINES))]
    row['stages'] = [stages.get(index, []) for index in range(len(LINES))]
    return row


def document() -> dict[str, Any]:
    """Build the complete comparison document.

    Returns:
        A new document each call, so a test can change it freely.
    """
    tool_rule_tests = _rule_test_row(TOOL_RULE_TESTS, {6: 'random-looking value', 7: 'short value'}, {})
    tool_rule_tests['without_path'] = WITHOUT_PATH
    rules_classes = {**CONTEXTS, 6: 'random-looking value', 9: 'random-looking value', 10: 'random-looking value'}
    default_classes = {1: CONTEXTS[1], 6: 'random-looking value', **DEFAULT_ONLY_CODES}
    default_stages = {index: ['entropy'] for index in (6, *DEFAULT_ONLY_CODES)} | {9: ['newmean'], 15: ['newmean']}
    totals = {'match': 5, 'no-match': 17, 'match-component': 1, 'no-match-component': 1}
    return {
        'settings': {
            'seed': 20261208,
            'size': len(CASES),
            'caught_fraction': 0.8,
            'platform': 'Linux x86_64',
            'python': 'CPython 3.14',
        },
        'library': {'version': '0.2.0', 'commit': 'a' * 40},
        'date': '2026-12-30',
        'tool': {
            'name': 'made-up',
            'version': '2.0.3',
            'source': 'https://example.org/tool',
            'tag': 'v2.0.3',
            'commit': 'c' * 40,
            'license': 'MIT',
            'install': 'made-up==2.0.3',
            'binary_digest': '0' * 64,
        },
        'sets': {
            'generated': {'cases': list(CASES)},
            'like-for-like': {'cases_changed': 7, 'hosts_renamed': 5, 'values_changed': 2},
            'rule-tests': {
                'commit': 'c' * 40,
                'rules': 7,
                'totals': totals,
                'left_out': 1,
                'lines': [{'kind': kind, 'rule': rule, 'path': path} for kind, rule, path in LINES],
            },
        },
        'rows': dict(
            zip(
                PAGE_ROWS,
                (
                    _row('generated', TOOL, 20),
                    _row('generated', UNION, 60, None) | {'groups': without_second_pass(groups(UNION, CASES, 60, 7))},
                    _row('generated', RULES, 2),
                    _row('generated', MODEL, 50, 3),
                    _row('generated', DEFAULT, 10, 1),
                    _row('like-for-like', TOOL_LIKE, 20),
                    _row('like-for-like', RULES, 2),
                    _row('like-for-like', MODEL, 50, 3),
                    _row('like-for-like', DEFAULT, 10, 5) | {'groups': groups(DEFAULT, CASES, 10, 0)},
                    tool_rule_tests,
                    _rule_test_row(RULES_RULE_TESTS, rules_classes, {}),
                    _rule_test_row(DEFAULT_RULE_TESTS, default_classes, default_stages),
                ),
                strict=True,
            )
        ),
    }

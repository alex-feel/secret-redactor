"""The comparison page: `comparison.md`, rendered from `comparison.json` alone.

`render` fills the page text with figures computed from the stored rows and lays out its tables. It
reads no other file and calls nothing of the library or of the generator: the categories, languages and
their order, the counts, the date, the versions and the commits all come from the document, so a later
change to the generator, a rule or `results.json` leaves the page of a stored document as it was.

Each comparative sentence of the page rests on a relation between stored rows, listed in `CLAIMS` with
the sentence it supports. `render` raises `PageError` when a relation does not hold, when a row the page
reads is missing, or when the other tool's row on the rule tests holds no outcome letters without the
path, so data that makes a sentence false never reaches the page under that sentence.

`publish` writes the page after a `--record` once every row of the page is stored, and `rerender`
writes it from the stored data alone, measuring nothing, for `python -m benchmark render-comparison`.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable
from collections.abc import Iterable
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

from benchmark import comparison
from benchmark import variant
from benchmark.comparison import DEFAULT
from benchmark.comparison import DEFAULT_LIKE
from benchmark.comparison import DEFAULT_RULE_TESTS
from benchmark.comparison import MODEL
from benchmark.comparison import MODEL_LIKE
from benchmark.comparison import RULES
from benchmark.comparison import RULES_LIKE
from benchmark.comparison import RULES_RULE_TESTS
from benchmark.comparison import TOOL
from benchmark.comparison import TOOL_LIKE
from benchmark.comparison import TOOL_RULE_TESTS
from benchmark.comparison import UNION
from benchmark.configs import UsageError
from secret_redactor.stages import NewmeanStage

PAGE_NAME = 'comparison.md'
"""The page, in the results directory beside `comparison.json`."""

PASSWORD_CATEGORIES = ('named-password', 'unnamed-password', 'login-password', 'human-password')
"""The four password categories the page names."""

GAINED_CATEGORIES = ('url-userinfo', 'authorization-header', 'provider-token')
"""The categories in which the page says the other tool gains cases on the like-for-like set."""

MODEL_STAGE = NewmeanStage.name
"""The stage name the findings of the library's model stage carry, `newmean`, which the rows store per line."""

RANDOM = 0
"""The position of the random-looking class among the seven classes of the page, `comparison.PAGE_CLASSES`."""

HARMLESS = range(3, 7)
"""The positions of the four classes whose replaced value has a shape a reader can see is harmless."""

UNDECIDED = range(1, 3)
"""The positions of the two classes whose replaced value cannot be told harmless from the line."""

CONTEXT_NAMES = {
    'URL that carries the credential (webhook URL, URI)': 'URL that is itself the credential (webhook URL, URI)',
    'credential in a curl command': 'Credential in a curl command',
    'line from a test that sets a file path': 'Test that sets a file path',
    'value in a multi-line block (YAML, JSON, XML, config)': 'Value in a multi-line block (YAML, JSON, XML)',
    'generic password or key after a naming word': 'Line of a `generic-` rule: a password or key after a naming word',
    'provider token with a fixed prefix': 'Provider token with a fixed prefix',
    'short provider value (under 16 characters)': 'Short provider value (under 16 characters)',
    'provider value with no fixed prefix': 'Provider value with no fixed prefix',
}
"""The page's name of each context class of an uncovered `match` line, in the order the classes are tested."""


class PageError(ValueError):
    """The page cannot be rendered from a document; the message says why."""


def missing(document: comparison.Document) -> list[str]:
    """Name the rows of the page that a document does not hold yet.

    Args:
        document: The comparison document.

    Returns:
        The missing rows, in page order.
    """
    return [name for name in comparison.PAGE_ROWS if name not in document['rows']]


def _only(facts: comparison.Facts) -> list[int]:
    return facts.only(DEFAULT_RULE_TESTS, TOOL_RULE_TESTS)


@dataclass(frozen=True, slots=True)
class Claim:
    """A relation between stored rows that a sentence of the page rests on.

    Attributes:
        sentence: The words of the page the relation supports.
        relation: The relation, in words.
        holds: Whether the relation holds in a document's facts.
    """

    sentence: str
    relation: str
    holds: Callable[[comparison.Facts], bool]


def _per_category(facts: comparison.Facts, test: Callable[[str], bool]) -> bool:
    return all(test(category) for category in facts.positive_categories())


def _tool_only(facts: comparison.Facts, category: str) -> int:
    tool, rules = facts.letters(TOOL), facts.letters(RULES)
    return sum(tool[index] in comparison.CAUGHT and rules[index] not in comparison.CAUGHT for index in facts.cases(category))


def _gains(facts: comparison.Facts) -> set[str]:
    return {c for c in facts.positive_categories() if facts.caught(TOOL_LIKE, c) > facts.caught(TOOL, c)}


def _lost_without_path(facts: comparison.Facts) -> bool:
    tool, without = facts.letters(TOOL_RULE_TESTS), facts.without_path(TOOL_RULE_TESTS)
    return any(tool[index] in comparison.CAUGHT and without[index] not in comparison.CAUGHT for index in facts.path_lines())


def _subset(facts: comparison.Facts) -> bool:
    tool, default = facts.letters(TOOL_RULE_TESTS), facts.letters(DEFAULT_RULE_TESTS)
    return all(default[index] == 'x' for index in facts.lines('no-match') if tool[index] == 'x')


def _largest(facts: comparison.Facts) -> bool:
    classes = facts.classes(DEFAULT_RULE_TESTS, _only(facts))
    random = classes[facts.class_names[RANDOM]]
    return all(random > count for name, count in classes.items() if name != facts.class_names[RANDOM])


def _over_masking(facts: comparison.Facts, row: str) -> float:
    return facts.total(row).over_masking_percent


_PASSWORD_SENTENCE = (
    'In the four password categories it catches no case written in Russian, and in any language it catches none '
    'of the passwords that have no naming word and none of the passwords at the end of a long message.'
)
_HARMLESS_SENTENCE = 'a dummy run of one character, a placeholder, a reference to a variable, code, a path or an id'
_UNDECIDED_SENTENCE = "a short value that could be a password, or a value that another rule's test expects as its secret"

CLAIMS = (
    Claim(
        'On the generated cases Secret Redactor catches more',
        'the tool catches fewer positive cases than rules on the generated set',
        lambda facts: facts.caught(TOOL) < facts.caught(RULES),
    ),
    Claim(
        'its default pipeline catches at least as many cases as Betterleaks in every category',
        'in every positive category the tool catches no more than rules and no more than default',
        lambda facts: _per_category(
            facts, lambda c: facts.caught(TOOL, c) <= min(facts.caught(RULES, c), facts.caught(DEFAULT, c))
        ),
    ),
    Claim(
        "Betterleaks caught no case that the library's rule stages missed.",
        'the tool-only cell of the cross-table is 0 in every category',
        lambda facts: _per_category(facts, lambda c: _tool_only(facts, c) == 0),
    ),
    Claim(
        _PASSWORD_SENTENCE,
        'the tool catches 0 cases in unnamed-password',
        lambda facts: facts.caught(TOOL, 'unnamed-password') == 0,
    ),
    Claim(
        _PASSWORD_SENTENCE,
        'the tool catches 0 cases in long-message',
        lambda facts: facts.caught(TOOL, 'long-message') == 0,
    ),
    Claim(
        _PASSWORD_SENTENCE,
        'the tool catches 0 cases in the ru group of each of the four password categories',
        lambda facts: all(facts.caught(TOOL, category, 'ru') == 0 for category in PASSWORD_CATEGORIES),
    ),
    Claim(
        'replaces something in fewer harmless cases of the generated set',
        'the tool flags fewer harmless cases than rules and than default',
        lambda facts: facts.total(TOOL).flagged < min(facts.total(RULES).flagged, facts.total(DEFAULT).flagged),
    ),
    Claim(
        'The library also replaces a smaller share of the characters outside secrets there.',
        "the tool's Over-masking % is above that of rules and that of default",
        lambda facts: _over_masking(facts, TOOL) > max(_over_masking(facts, RULES), _over_masking(facts, DEFAULT)),
    ),
    Claim(
        "catch more cases than Betterleaks alone and fewer than the library's pipeline",
        'the union catches more cases than the tool and fewer than default',
        lambda facts: facts.caught(TOOL) < facts.caught(UNION) < facts.caught(DEFAULT),
    ),
    Claim(
        'replace a larger share of the characters outside secrets than either',
        "the union's Over-masking % is above the tool's and above that of default",
        lambda facts: _over_masking(facts, UNION) > max(_over_masking(facts, TOOL), _over_masking(facts, DEFAULT)),
    ),
    Claim(
        "the pipeline's [allowlist](../docs/rules.md#allowlist) cuts harmless shapes out of the model's findings",
        'model has a higher Over-masking % than default',
        lambda facts: _over_masking(facts, MODEL) > _over_masking(facts, DEFAULT),
    ),
    Claim(
        'Betterleaks catches {tool.like_for_like.caught} of these cases against {tool.caught} of the unchanged ones',
        'the tool catches more cases on the like-for-like set than on the generated set',
        lambda facts: facts.caught(TOOL_LIKE) > facts.caught(TOOL),
    ),
    Claim(
        'the cases it gains are credentials in a URL, authorization headers and provider tokens',
        'the tool catches more on the like-for-like set in url-userinfo, authorization-header and provider-token, '
        'and in no other category',
        lambda facts: _gains(facts) == set(GAINED_CATEGORIES),
    ),
    Claim(
        "The rule stages' row is the same on both sets, case for case.",
        'the outcome letters of rules@like-for-like equal those of rules@generated',
        lambda facts: facts.letters(RULES_LIKE) == facts.letters(RULES),
    ),
    Claim(
        'On the lines a rule must match, Betterleaks replaces the expected secret in more lines than the library.',
        "on match lines the tool, given each test's path, replaces more than rules and more than default",
        lambda facts: (
            facts.replaced(TOOL_RULE_TESTS, 'match')
            > max(facts.replaced(RULES_RULE_TESTS, 'match'), facts.replaced(DEFAULT_RULE_TESTS, 'match'))
        ),
    ),
    Claim(
        'without it Betterleaks leaves or replaces only in part {rule_tests.not_replaced_without_path} of those lines',
        'at least one path-bound match line the tool catches with the path it does not catch without it',
        _lost_without_path,
    ),
    Claim(
        'replaces something in fewer of the lines those tests say a rule must not match',
        'on no-match lines the tool replaces something in fewer lines than default',
        lambda facts: facts.replaced(TOOL_RULE_TESTS, 'no-match') < facts.replaced(DEFAULT_RULE_TESTS, 'no-match'),
    ),
    Claim(
        'including every one of those {tool.no_match_replaced}',
        'every no-match line the tool replaces something in, default replaces something in too',
        _subset,
    ),
    Claim(
        'The largest class, {classes.random} lines, holds random-looking values of 12 or more characters',
        'of the no-match lines only default replaces in, the random-looking class has more lines than any other',
        _largest,
    ),
    Claim(
        _HARMLESS_SENTENCE,
        'a line only default replaces in holds a run of 8 or more of one character',
        lambda facts: facts.has(DEFAULT_RULE_TESTS, TOOL_RULE_TESTS, comparison.RUN),
    ),
    Claim(
        _HARMLESS_SENTENCE,
        "a line only default replaces in has the code 'placeholder word'",
        lambda facts: facts.has(DEFAULT_RULE_TESTS, TOOL_RULE_TESTS, 'placeholder word'),
    ),
    Claim(
        _HARMLESS_SENTENCE,
        "a line only default replaces in has the code 'reference to a variable or template'",
        lambda facts: facts.has(DEFAULT_RULE_TESTS, TOOL_RULE_TESTS, 'reference to a variable or template'),
    ),
    Claim(
        _HARMLESS_SENTENCE,
        "a line only default replaces in has the code 'code expression'",
        lambda facts: facts.has(DEFAULT_RULE_TESTS, TOOL_RULE_TESTS, 'code expression'),
    ),
    Claim(
        _HARMLESS_SENTENCE,
        'a line only default replaces in holds a path that is not a web address',
        lambda facts: facts.has(DEFAULT_RULE_TESTS, TOOL_RULE_TESTS, comparison.PATH),
    ),
    Claim(
        _HARMLESS_SENTENCE,
        "a line only default replaces in has the code 'hex digest or id' or 'UUID'",
        lambda facts: facts.has(DEFAULT_RULE_TESTS, TOOL_RULE_TESTS, 'hex digest or id', 'UUID'),
    ),
    Claim(
        _UNDECIDED_SENTENCE,
        "a line only default replaces in has the code 'short value' or 'other value'",
        lambda facts: facts.has(DEFAULT_RULE_TESTS, TOOL_RULE_TESTS, 'short value', 'other value'),
    ),
    Claim(
        _UNDECIDED_SENTENCE,
        "a line only default replaces in holds a value another rule's test expects as its secret",
        lambda facts: facts.has(DEFAULT_RULE_TESTS, TOOL_RULE_TESTS, comparison.OTHER_SECRET),
    ),
)
"""Every relation the page's sentences rest on, with the words of the page each supports."""


def _number(value: int) -> str:
    return f'{value:,}'


def _percent(value: float) -> str:
    return f'{value:.2f}'


def _table(header: Sequence[str], rows: Iterable[Sequence[str]]) -> list[str]:
    lines = [f'| {" | ".join(header)} |', f'|{" --- |" * len(header)}']
    lines.extend(f'| {" | ".join(row)} |' for row in rows)
    return lines


_TOTAL_COLUMNS = ('Cases', 'Caught', 'Fully masked', 'Partial', 'Missed', 'Flagged', 'Leak %', 'Over-masking %')


def _totals(facts: comparison.Facts, rows: Sequence[str], *, second_pass: bool) -> list[str]:
    header = ['Configuration', *_TOTAL_COLUMNS, *(['Second-pass changes'] if second_pass else []), 'Placeholders reported']
    cells = []
    for row in rows:
        counts = facts.total(row)
        numbers = [counts.cases, counts.caught, counts.fully_masked, counts.partial, counts.missed, counts.flagged]
        line = [row.removesuffix('@generated'), *map(_number, numbers)]
        line += [_percent(counts.leak_percent), _percent(counts.over_masking_percent)]
        if second_pass:
            stored = facts.rows[row]['second_pass']
            line.append('' if stored is None else _number(stored))
        cells.append([*line, _number(counts.placeholders_reported)])
    return _table(header, cells)


def _positives(facts: comparison.Facts, category: str) -> str:
    return _number(len(facts.cases(category)))


def _caught_table(facts: comparison.Facts) -> list[str]:
    rows = [
        [c, _positives(facts, c), *(_number(facts.caught(row, c)) for row in (TOOL, RULES, DEFAULT))]
        for c in facts.positive_categories()
    ]
    return _table(('Category', 'Positives', 'Betterleaks', 'rules', 'default'), rows)


def _cross_table(facts: comparison.Facts) -> list[str]:
    tool, rules = facts.letters(TOOL), facts.letters(RULES)
    rows = []
    for category in facts.positive_categories():
        caught = comparison.CAUGHT
        pairs = Counter((tool[index] in caught, rules[index] in caught) for index in facts.cases(category))
        cells = (pairs[True, True], pairs[True, False], pairs[False, True], pairs[False, False])
        rows.append([category, _positives(facts, category), *map(_number, cells)])
    return _table(('Category', 'Positives', 'Both', 'Betterleaks only', 'rules only', 'Neither'), rows)


def _like_table(facts: comparison.Facts) -> list[str]:
    columns = (TOOL, TOOL_LIKE, RULES, RULES_LIKE)
    rows = [
        [c, _positives(facts, c), *(_number(facts.caught(row, c)) for row in columns)] for c in facts.positive_categories()
    ]
    header = ('Category', 'Positives', 'Betterleaks, generated', 'Betterleaks, like-for-like')
    return _table((*header, 'rules, generated', 'rules, like-for-like'), rows)


_TOOLS = (('Betterleaks', TOOL_RULE_TESTS), ('rules', RULES_RULE_TESTS), ('default', DEFAULT_RULE_TESTS))


def _kind_tables(facts: comparison.Facts) -> list[str]:
    match = ['Kind of test', 'Lines', *(f'{name}: {what}' for name, _ in _TOOLS for what in ('replaced', 'partly', 'left'))]
    rows = []
    for kind in ('match', 'match-component'):
        cells = [kind, _number(len(facts.lines(kind)))]
        for _, row in _TOOLS:
            counts = facts.letters_of(row, kind)
            cells += [_number(counts['f'] + counts['c']), _number(counts['p']), _number(counts['m'])]
        rows.append(cells)
    kept = ('replaced something', 'left clean')
    clean = ['Kind of test', 'Lines', *(f'{name}: {what}' for name, _ in _TOOLS for what in kept)]
    others = []
    for kind in ('no-match', 'no-match-component'):
        cells = [kind, _number(len(facts.lines(kind)))]
        for _, row in _TOOLS:
            counts = facts.letters_of(row, kind)
            cells += [_number(counts['x']), _number(counts['-'])]
        others.append(cells)
    return [*_table(match, rows), '', *_table(clean, others)]


def _context_table(facts: comparison.Facts) -> list[str]:
    rules, default = facts.letters(RULES_RULE_TESTS), facts.letters(DEFAULT_RULE_TESTS)
    codes = facts.rows[RULES_RULE_TESTS]['classes']
    left = [index for index in facts.lines('match') if rules[index] == 'm']
    order = list(CONTEXT_NAMES)
    found = Counter(codes[index] for index in left)
    rows = []
    for code in sorted(found, key=lambda code: (-found[code], order.index(code))):
        held = [index for index in left if codes[index] == code]
        covered = sum(default[index] != 'm' for index in held)
        ids = Counter(facts.rule_ids[index] for index in held)
        most = sorted(ids.items(), key=lambda item: (-item[1], item[0]))[:2]
        rows.append([CONTEXT_NAMES[code], _number(len(held)), _number(covered), ', '.join(f'`{i}` {n}' for i, n in most)])
    return _table(('Class', 'Lines', 'Default pipeline covers part', 'Rule ids with most lines'), rows)


def _class_table(facts: comparison.Facts) -> list[str]:
    rules, stages = facts.letters(RULES_RULE_TESTS), facts.rows[DEFAULT_RULE_TESTS]['stages']
    only = _only(facts)
    lines = facts.classes(DEFAULT_RULE_TESTS, _only(facts))
    alone = facts.classes(DEFAULT_RULE_TESTS, (index for index in only if rules[index] == 'x'))
    model = facts.classes(DEFAULT_RULE_TESTS, (index for index in only if stages[index] == [MODEL_STAGE]))
    names = facts.class_names
    rows = [[name, _number(lines[name]), _number(alone[name]), _number(model[name])] for name in names]
    header = ('Class', 'Lines', 'Of them with the rule stages alone', 'Of them by the model stage alone')
    return _table(header, rows)


def _fields(facts: comparison.Facts) -> dict[str, str]:
    document = facts.document
    tool, library, settings = document['tool'], document['library'], document['settings']
    rule_tests = document['sets']['rule-tests']
    without = facts.without_path(TOOL_RULE_TESTS)
    classes = facts.classes(DEFAULT_RULE_TESTS, _only(facts))
    totals = {name: facts.total(row) for name, row in (('tool', TOOL), ('rules', RULES), ('default', DEFAULT))}
    union = facts.total(UNION)
    computed = {
        'date': document['date'],
        'library.version': library['version'],
        'library.commit': library['commit'],
        'platform': settings['platform'],
        'python': settings['python'],
        'caught_fraction': str(settings['caught_fraction']),
        'seed': str(settings['seed']),
        'cases': _number(settings['size']),
        'negatives': _number(totals['tool'].negatives),
        'union.caught': _number(union.caught),
        'union.over_masking': _percent(union.over_masking_percent),
        'variant.cases': _number(document['sets'][variant.NAME]['cases_changed']),
        'tool.like_for_like.caught': _number(facts.total(TOOL_LIKE).caught),
        'rules_count': _number(rule_tests['rules']),
        'rule_tests.left_out': _number(rule_tests['left_out']),
        'rule_tests.path_lines': _number(len(facts.path_lines())),
        'rule_tests.not_replaced_without_path': _number(sum(without[index] in 'pm' for index in facts.path_lines())),
        'rules.match_left': _number(facts.letters_of(RULES_RULE_TESTS, 'match')['m']),
        'tool.no_match_replaced': _number(facts.replaced(TOOL_RULE_TESTS, 'no-match')),
        'default.no_match_replaced': _number(facts.replaced(DEFAULT_RULE_TESTS, 'no-match')),
        'default_only': _number(len(_only(facts))),
        'classes.random': _number(classes[facts.class_names[RANDOM]]),
        'classes.harmless': _number(sum(classes[facts.class_names[index]] for index in HARMLESS)),
        'classes.undecided': _number(sum(classes[facts.class_names[index]] for index in UNDECIDED)),
    }
    for name, counts in totals.items():
        computed |= {f'{name}.caught': _number(counts.caught), f'{name}.flagged': _number(counts.flagged)}
        computed[f'{name}.over_masking'] = _percent(counts.over_masking_percent)
    computed |= {name: tool[name] for name in ('version', 'install', 'source', 'tag', 'commit')}
    return computed


def _tables(facts: comparison.Facts) -> dict[str, list[str]]:
    return {
        'generated_totals': _totals(facts, (TOOL, UNION, RULES, MODEL, DEFAULT), second_pass=False),
        'generated_caught': _caught_table(facts),
        'generated_cross': _cross_table(facts),
        'like_totals': _totals(facts, (TOOL_LIKE, RULES_LIKE, MODEL_LIKE, DEFAULT_LIKE), second_pass=True),
        'like_caught': _like_table(facts),
        'rule_test_kinds': _kind_tables(facts),
        'rule_test_contexts': _context_table(facts),
        'rule_test_classes': _class_table(facts),
    }


PAGE = """# Secret Redactor and Betterleaks

This page records one measurement, made on {date}, and is rendered from [`comparison.json`](comparison.json) alone by
  `python -m benchmark`. The metrics are defined in [the benchmark documentation](../docs/benchmark.md#the-metrics);
  how each row was measured is in [Comparing another redactor](../docs/benchmark.md#comparing-another-redactor).

- Secret Redactor {library.version}, commit `{library.commit}`
- Betterleaks {version} (`{install}`), source [{source}]({source}) at tag `{tag}`, commit `{commit}`
- Platform: {platform}, {python}
- Caught fraction: {caught_fraction}

## Reproducing and updating this page

Nothing updates this page on its own, and no automated check repeats the measurement: the page holds the rows of the
  versions and commits named above. [Comparing another redactor](../docs/benchmark.md#comparing-another-redactor) says
  which tree those rows are reproduced on and gives the commands, and the steps that measure and render the page anew
  for other versions.

## What was compared, and why this tool

Secret Redactor takes a text people wrote, such as a chat message or a tracker comment, and returns it with each
  secret replaced by a numbered placeholder. [Betterleaks](https://github.com/betterleaks/betterleaks) is a secrets
  scanner. Since version 2.0.0 it has a `redact` command that reads a text on standard input and writes it back with
  the secrets it finds replaced, so it can be given the same job. Gitleaks 8.30.1 detects secrets and reports them:
  its `stdin` command detects secrets in piped text, its `--redact` option hides the found secrets in its own logs and
  output, and its command list has no command that writes the scanned text back. That is why the comparison uses
  Betterleaks.

Every Betterleaks row gives `betterleaks redact` one text per call, on standard input, with the configuration built
  into the program. One call sets `--replacement` to a marker so that the replaced spans can be read back; a call
  without that option must replace the same spans, and a further call on that output shows whether a second pass
  changes it. A call that fails is an error and stops the row; it is never counted as a miss. The command's arguments,
  the version and the digest of the binary are stored with the data.

## The benchmark's own cases

These are the {cases} cases the benchmark generates from seed {seed} at commit `{library.commit}`, the cases [the
  results table](results.md) was measured on at that commit. The library's rows here are those of that commit; the
  results table follows the main branch, so its cases and its rows can differ from these. This project wrote the
  generator and built its rule stages against the same kinds of text. In the categories where a word names the
  password (`named-password`, `login-password`, `human-password` and `long-message`) about half of those words are
  Russian, a language the library ships naming words for. Read the rows with that in mind.

{table:generated_totals}

{table:generated_caught}

{table:generated_cross}

Betterleaks caught no case that the library's rule stages missed. Its password rule reads a value after a name such as
  `password` and `:` or `=`, when a line end, a comment or one of `,` `;` `)` `}` `]` follows the value, and its rules
  name a secret in English. In the four password categories it catches no case written in Russian, and in any language
  it catches none of the passwords that have no naming word and none of the passwords at the end of a long message.

Of the {negatives} harmless cases Betterleaks replaces something in {tool.flagged}, the library's rule stages in
  {rules.flagged} and its default pipeline in {default.flagged}. Of all characters outside a secret, in every case of
  the set, Betterleaks replaces {tool.over_masking} %, the rule stages {rules.over_masking} % and the default pipeline
  {default.over_masking} %.

The row `betterleaks+model` unites, per case, what Betterleaks replaces with what the library's model stage finds on
  the same text. It shows what the model stage adds to Betterleaks' rules: the union catches {union.caught} cases
  against {tool.caught} for Betterleaks alone. The library's default pipeline catches {default.caught} and replaces
  {default.over_masking} % of the characters outside secrets against {union.over_masking} % for the union: the
  pipeline's [allowlist](../docs/rules.md#allowlist) cuts harmless shapes out of the model's findings, and a plain
  union does not.

## The same cases without two things Betterleaks skips on purpose

Apart from a webhook address that is itself a provider token, every URL the generator writes names a host under
  `example.com`, `example.net` or `example.org`, and Betterleaks skips a credential in a URL on such a host by design.
  The generator also builds a JWT-shaped value as `ey` and random characters. A JWT starts with its encoded header, a
  JSON object; written the usual way, as `{"` and a name, it encodes as `eyJ`, and Betterleaks' JWT rule runs only on
  a text that holds those three letters. This variant renames each such host under the reserved `.test` domain,
  keeping its length, and gives each JWT-shaped value `J` as its third character; nothing else changes
  ({variant.cases} cases changed). Betterleaks rates a credential on a `.test` host as low confidence. It replaces
  such a credential at its default setting, which these rows use, and leaves it at `--confidence=medium` or `high`.

{table:like_totals}

{table:like_caught}

Betterleaks catches {tool.like_for_like.caught} of these cases against {tool.caught} of the unchanged ones; the cases
  it gains are credentials in a URL, authorization headers and provider tokens. The rule stages' row is the same on
  both sets, case for case.

## Betterleaks' own rule tests

Betterleaks ships tests with each of its rules: lines a rule must match, with the secret it must find, and lines it
  must not match. These rows run both tools on the tests of the {rules_count} rules its default configuration holds,
  read at run time from the tool's source at the commit above; this repository holds none of them.
  {rule_tests.left_out} tests that expect a finding on a file path and no value in the text are left out. Each line
  was written to test one rule, by the tool's authors. The two component kinds test rules that support another rule.
  Betterleaks never reports such a rule on its own: it runs one only for a match of the rule it supports.

{table:rule_test_kinds}

On the lines a rule must match, Betterleaks replaces the expected secret in more lines than the library.
  {rule_tests.path_lines} of those lines come from tests that set a file path; Betterleaks got each of them on
  standard input with that path as a source attribute (`--set-attr path=...`), and the table shows those outcomes. A
  text that arrives with no file name, such as a chat message, carries no path: without it Betterleaks leaves or
  replaces only in part {rule_tests.not_replaced_without_path} of those lines, measured in the same run. The library
  takes no path, so its rows are the same either way. The table sorts the {rules.match_left} lines the library's rule
  stages leave by where the value stands:

{table:rule_test_contexts}

A line a rule must not match tells only that this one rule must stay silent; it does not say the line holds no secret,
  and Betterleaks itself replaces something in {tool.no_match_replaced} of them with all its rules active. The
  library's default pipeline replaces something in {default.no_match_replaced}, including every one of those
  {tool.no_match_replaced}. The table sorts the {default_only} lines only the library replaces in by what it replaces
  there. The classes are a reading of the replaced value's shape by stated rules (`benchmark/comparison.py`), one
  class per line; no person judged the lines one by one:

{table:rule_test_classes}

The largest class, {classes.random} lines, holds random-looking values of 12 or more characters; Secret Redactor reads
  them as secrets. In {classes.harmless} lines the replaced value has a shape a reader can see is harmless: a dummy
  run of one character, a placeholder, a reference to a variable, code, a path or an id. The other {classes.undecided}
  hold a short value that could be a password, or a value that another rule's test expects as its secret. On these
  lines the library replaces more than it needs to, and Betterleaks less.

## What each tool does better, from these rows

- On the generated cases Secret Redactor catches more: its default pipeline catches at least as many cases as
  Betterleaks in every category, and Betterleaks catches no password written without a naming word, at the end of a
  long message, or in a Russian case of the password categories. The library also replaces a smaller share of the
  characters outside secrets there.
- Betterleaks replaces more of the secrets its own rule tests expect, replaces something in fewer of the lines those
  tests say a rule must not match, and replaces something in fewer harmless cases of the generated set.
- Betterleaks' rules plus the library's model stage catch more cases than Betterleaks alone and fewer than the
  library's pipeline, and replace a larger share of the characters outside secrets than either.

## What the comparison cannot show

- Both sets of cases were written by one side: the generated cases by this project, the rule tests by Betterleaks'
  authors. Neither is a sample of real chat or tracker text.
- The rows run Betterleaks with its default settings, on standard input only, with a file path given as a source
  attribute only to its own rule tests that set one; reading files, git history or container images, and checking a
  found credential with its provider, are outside what was measured.
- Both tools ran unadapted: Secret Redactor with its built-in rule stages, its default model and its default pipeline,
  Betterleaks with its built-in configuration. Either can be adapted (the row "Adapting it" below), so rows measured
  on your own texts with a pipeline or a configuration of your own can differ from these. No adapted setup of either
  tool was measured.
- The figures hold for the versions and commits named above, on the platform named above.

## Other differences

| | Secret Redactor | Betterleaks |
| --- | --- | --- |
| Form | a Python library, used in your process | a command-line program written in Go, with a Go library and bindings
  for Node.js, Python, C and Rust (the Python, C and Rust ones experimental, for macOS and glibc Linux) |
| What it finds secrets with | rule stages and a token-classification model stage; the rule stages also run alone |
  {rules_count} rules, all but one a regular expression with keywords that must occur in the text, most with an
  entropy threshold and some with a token-ratio test; no model finds a secret. A rule can carry a validation
  expression that checks a candidate the rule found: those of the built-in rules ask the credential's provider, and
  the configuration reference shows one that asks a language model. The scanning commands run validation only on
  request (`--validate`, `--analyze`), and `redact` never runs it |
| Adapting it | a pipeline composed in Python: which stages run and in what order, a step wrapped with `veto`,
  `confirm` or `widen`, stages of your own and a second token-classification model, the model's sensitivity, the
  naming words (other languages from a word file), the token shapes and the placeholder form | a TOML configuration,
  given as a file with `--config` or `BETTERLEAKS_CONFIG` or inline in `BETTERLEAKS_CONFIG_TOML`, that extends the
  built-in rules or replaces them: rules of your own with a regular expression, keywords, Expr filter expressions and
  a confidence level, an inherited rule replaced by its id or removed, and filters over all findings. For one call,
  `--disable-rule` and `--isolate-rule` choose the rules, `--confidence` sets the lowest confidence that is replaced,
  and `--max-decode-depth` sets how many layers of encoding are decoded. A finding always comes from one of the rules:
  the Go library builds its scanner and its redactor from such a configuration and a set of options, its `pipeline`
  package joins the scanner to the provider checks of found credentials, and none of them takes a detector that is not
  a rule |
| Replacement | a numbered placeholder that names the kind, such as `[redacted password 1]` | `[REDACTED]`, or a
  template that numbers distinct values |
| Naming words | English and Russian built in; other languages from a word file | English in the built-in rules |
| Beyond redacting a text | nothing | scans files, directories, git history, container images and remote sources;
  checks, analyzes and revokes found credentials on request; decodes encoded values before matching |
| Network | redacting opens no connection | `redact` opens no connection |
| License | MIT | MIT |"""
"""The page text: a `{name}` field is filled from the data, a `{table:name}` line becomes a table, and a line
that starts with blanks continues the line before it."""

_FIELD = re.compile(r'\{([a-z_]+(?:\.[a-z_]+)*)\}')
_TABLE = re.compile(r'\{table:([a-z_]+)\}')


def render(document: comparison.Document) -> str:
    """Render the comparison page from a comparison document alone.

    Args:
        document: The document, as `comparison.json` holds it.

    Returns:
        The page as Markdown.

    Raises:
        PageError: When a row the page reads is missing, the other tool's row on the rule tests holds no
            `without_path` letters, or a relation of `CLAIMS` does not hold.
    """
    absent = missing(document)
    if absent:
        raise PageError(f'the rows {", ".join(absent)} are not stored')
    if 'without_path' not in document['rows'][TOOL_RULE_TESTS]:
        raise PageError(f'the row {TOOL_RULE_TESTS} holds no without_path letters: record it with --path-arg')
    facts = comparison.Facts(document)
    failed = [claim for claim in CLAIMS if not claim.holds(facts)]
    if failed:
        reasons = [f'the sentence "{c.sentence}" rests on a relation that does not hold: {c.relation}' for c in failed]
        raise PageError('\n'.join(reasons))
    values, tables = _fields(facts), _tables(facts)
    lines: list[str] = []
    for line in re.sub(r'\n +', ' ', PAGE).split('\n'):
        table = _TABLE.fullmatch(line)
        lines.extend(tables[table.group(1)] if table else [_FIELD.sub(lambda field: values[field.group(1)], line)])
    return '\n'.join(lines) + '\n'


def _write(results_dir: Path, document: comparison.Document, out: TextIO) -> int:
    try:
        page = render(document)
    except PageError as error:
        print(f'The page is not written: {error}', file=out)
        return 1
    (results_dir / PAGE_NAME).write_text(page, encoding='utf-8', newline='\n')
    print(f'wrote {PAGE_NAME} in {results_dir}', file=out)
    return 0


def publish(results_dir: Path, document: comparison.Document, out: TextIO) -> int:
    """Write the page of a document just stored by `--record`, once it holds every row the page reads.

    Args:
        results_dir: The directory holding `comparison.json` and the page.
        document: The stored document.
        out: Where the command reports what it wrote, or why it wrote no page.

    Returns:
        0 when the page is written or rows are still missing, 1 when the stored rows are complete and
        `render` refuses them; the page is then left as it is.
    """
    absent = missing(document)
    if absent:
        print(f'The page is not written: the rows {", ".join(absent)} are not stored yet.', file=out)
        return 0
    return _write(results_dir, document, out)


def rerender(results_dir: Path, out: TextIO) -> int:
    """Write the page from `comparison.json` alone, measuring nothing, for `render-comparison`.

    Args:
        results_dir: The directory holding `comparison.json` and the page.
        out: Where the command reports what it wrote, or why it wrote no page.

    Returns:
        0 when the page is written, 1 when `render` refuses the stored data; the page is then left as it is.

    Raises:
        UsageError: When there is no `comparison.json`, or it is not a JSON object holding every block.
    """
    document = comparison.read(results_dir)
    if document is None:
        raise UsageError(f'there is no {comparison.FILE_NAME} in {results_dir} to render the page from')
    return _write(results_dir, document, out)

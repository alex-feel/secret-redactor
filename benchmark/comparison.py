"""The comparison data: rows of another redactor and of the library's own configurations, kept in one file.

`comparison.json`, next to this module, holds every row a comparison page reads. `python -m benchmark
external --record ROW` stores the row of a command, and `python -m benchmark run --record` stores each
named configuration as the row `<config>@<set>`; `--check-record` measures the same rows again and lists
every difference from the stored ones (`benchmark.comparison_store`). `row` builds the stored row of a
measurement, and `benchmark.case_sets` the cases it was measured on. The file holds six blocks:

- `settings`: seed, size, caught fraction, platform and Python, in the form `results.json` holds them.
- `library`: the version given with `--library-version`, or else that of the installed package, and the
  commit given with `--library-commit`.
- `date`: the UTC date of the latest `--record`, as `YYYY-MM-DD`; `--check-record` does not compare it.
- `tool`: the other tool's name, version, source repository, tag, commit, license, how it was installed and
  the SHA-256 of its binary; null until a row of a command is recorded.
- `sets`: per set of cases, what a page needs to know of it without generating it: for `generated`, the
  category and language of each case in case order, written `category/language`; for `like-for-like`,
  the counts of what the variant changed (`benchmark.variant`), its cases sharing the categories and
  languages of the generated ones; for `rule-tests`, the commit of the other tool's source, the number of
  rules its default configuration registers, the tests of each kind, the tests left out, and per line
  its kind, its rule id and whether its test sets a file path (`benchmark.rule_tests`).
- `rows`: per row id, the set, what ran (a command with its arguments, the program named by its file name
  alone so that a check with the program at another path compares equal, its marker arguments and its
  path argument apart, or a configuration, or both for a union), the groups in the form of `results.json`,
  one outcome letter per case in the order of the set, and the second-pass changes, or null where they
  are undefined, as for a union, whose groups then hold no second-pass count either. A row of a command
  measured with `--path-arg` also holds `without_path`, one outcome letter per line whose test sets a
  path, from the call that gave that line no path. A row on the rule tests also holds, per line, the
  class of a replaced `no-match` line by what is replaced there, the class of an uncovered `match` line
  by where its expected secret stands, and the library's stage names behind its findings.

The outcome letters are `f` fully masked, `c` caught, `p` partial and `m` missed for a case holding a
secret, and `x` replaced in and `-` left clean for a case holding none. No case text, no path and no span
offset is stored.

`Facts` reads what the comparison page (`benchmark.comparison_page`) shows from a complete document.

The classes are a reading of a value's shape by stated rules, not a judgment of each line. A replaced
value gets one class code (`classify_value`), a line the code of its value that reads most like a secret
(`ORDER`), or `expected secret of another rule` when a replaced value is the expected secret of another
rule's test (`classify_line`); the page sums the codes into seven classes (`PAGE_CLASSES`). An uncovered
`match` line gets the first context class that holds (`classify_context`).
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Collection
from collections.abc import Iterable
from collections.abc import Mapping
from collections.abc import Sequence
from dataclasses import dataclass
from dataclasses import fields
from typing import Any

from benchmark import rule_tests
from benchmark import run
from benchmark.generate import Case
from benchmark.score import Counts
from benchmark.score import Prediction
from benchmark.score import score_case
from secret_redactor._intervals import Interval

TOOL = 'betterleaks'
"""The row of the other tool's command on the generated cases."""

UNION = 'betterleaks+model'
"""The row that unites the other tool's spans with those of the library's model stage."""

RULES = 'rules@generated'
"""The row of the library's rule stages on the generated cases."""

MODEL = 'model@generated'
"""The row of the library's model stage on the generated cases."""

DEFAULT = 'default@generated'
"""The row of the library's default pipeline on the generated cases."""

TOOL_LIKE = 'betterleaks@like-for-like'
"""The row of the other tool's command on the like-for-like cases."""

RULES_LIKE = 'rules@like-for-like'
"""The row of the library's rule stages on the like-for-like cases."""

MODEL_LIKE = 'model@like-for-like'
"""The row of the library's model stage on the like-for-like cases."""

DEFAULT_LIKE = 'default@like-for-like'
"""The row of the library's default pipeline on the like-for-like cases."""

TOOL_RULE_TESTS = 'betterleaks@rule-tests'
"""The row of the other tool's command on its own rule tests."""

RULES_RULE_TESTS = 'rules@rule-tests'
"""The row of the library's rule stages on the other tool's rule tests."""

DEFAULT_RULE_TESTS = 'default@rule-tests'
"""The row of the library's default pipeline on the other tool's rule tests."""

PAGE_ROWS = (
    TOOL,
    UNION,
    RULES,
    MODEL,
    DEFAULT,
    TOOL_LIKE,
    RULES_LIKE,
    MODEL_LIKE,
    DEFAULT_LIKE,
    TOOL_RULE_TESTS,
    RULES_RULE_TESTS,
    DEFAULT_RULE_TESTS,
)
"""The rows the comparison page reads, in the order the data file keeps them."""

CAUGHT = 'fc'
"""The outcome letters of a case or line whose every secret is covered to the caught fraction."""

type Document = dict[str, Any]
"""A comparison document, as `comparison.json` holds it."""

type Row = dict[str, Any]
"""One stored row."""

RUN = 'repetitive or low-entropy value: run'
"""The narrower code of a repetitive value whose letters and digits hold a run of 8 or more of one character."""

REPETITIVE = 'repetitive or low-entropy value'
"""The code of a value of one character repeated, few distinct characters or low entropy."""

PATH = 'path or URL: path'
"""The narrower code of a path or URL that does not start with `http://` or `https://`."""

URL = 'path or URL'
"""The code of a web address, and of a path or URL the narrower code does not take."""

OTHER_SECRET = 'expected secret of another rule'
"""The code of a line whose replaced value another rule's test expects as its secret."""

ORDER = (
    'random-looking value',
    'other value',
    'short value',
    'code expression',
    RUN,
    REPETITIVE,
    'placeholder word',
    'reference to a variable or template',
    PATH,
    URL,
    'hex digest or id',
    'UUID',
    'word or identifier',
    'blank',
)
"""The value codes, the one that reads most like a secret first: a line takes the first of its values' codes."""

_RANDOM_CLASS = (
    'Random-looking value: 12 or more characters with letters and digits and an entropy of at least 3.3 bits per character'
)
_SHORT_CLASS = 'Short value (under 12 characters), or a longer one that lacks letters or digits or stays below that entropy'
_DUMMY_CLASS = 'Dummy value: one character repeated, few distinct characters or low entropy, often after a provider prefix'

PAGE_CLASSES = {
    _RANDOM_CLASS: ('random-looking value',),
    "Value another rule's test expects as its secret": (OTHER_SECRET,),
    _SHORT_CLASS: ('short value', 'other value'),
    _DUMMY_CLASS: (RUN, REPETITIVE),
    'Placeholder word, variable reference or template (`$VAR`, `${...}`, `{{...}}`)': (
        'placeholder word',
        'reference to a variable or template',
    ),
    'Code, identifier, path or URL': ('code expression', 'word or identifier', PATH, URL),
    'Hex run of 16 or more characters, or UUID': ('hex digest or id', 'UUID'),
}
"""The seven classes of the page, each with the codes it sums."""

_PLACEHOLDER_WORDS = re.compile(
    r'(?i)(x{3,}|\*{3,}|your|example|placeholder|changeme|change_me|redacted|dummy|sample|fake|mock|'
    r'insert|replace|todo|test|foo|bar|secret|password|passwd|token|apikey|api_key|key_here|here|value|'
    r'undefined|null|none|true|false|empty|abc|demo)'
)
_REFERENCE = re.compile(
    r'(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[A-Za-z_][A-Za-z0-9_]*%|process\.env|os\.environ|getenv|\{\{|\}\}|ENV\[|env\()'
)
_HEX = re.compile(r'^[0-9a-fA-F]+$')
_UUID = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
_WORDISH = re.compile(r'^[A-Za-z]+([_.\-][A-Za-z]+)*$')
_CODEISH = re.compile(r'[()\[\];]|=>|->|::|\bnew\b|\breturn\b|\bfunc\b|\bdef\b|\bconst\b|\bvar\b|\blet\b')
_PREFIXED = re.compile(r'^[A-Za-z]{2,10}[_-]')
_URL_RULE = re.compile(r'(^|-)(url|uri|webhook)(-|$)')


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    return -sum(count / len(value) * math.log2(count / len(value)) for count in counts.values())


def classify_value(text: str) -> str:
    """Give a replaced value the code of its shape.

    Args:
        text: The replaced value.

    Returns:
        One of `ORDER`: the rules are tried in a fixed order, and the first that holds decides.
    """
    value = text.strip().strip('\'"`').strip()
    if not value:
        return 'blank'
    if _REFERENCE.search(value):
        return 'reference to a variable or template'
    web = value.startswith(('http://', 'https://'))
    if web or value.count('/') >= 2 or value.count('\\') >= 2:
        return URL if web else PATH
    core = re.sub(r'[^A-Za-z0-9]', '', value)
    longest_run = max((len(match.group(0)) for match in re.finditer(r'(.)\1*', core)), default=0)
    repetitive = RUN if longest_run >= 8 else REPETITIVE
    if len(core) >= 8 and (longest_run >= 8 or len(set(core.lower())) <= 4 or _entropy(core) < 2.5):
        return repetitive
    if _UUID.match(value):
        return 'UUID'
    if _HEX.match(value) and len(value) >= 16:
        return 'hex digest or id'
    if _CODEISH.search(value):
        return 'code expression'
    if len(value) >= 8 and len(set(value.lower())) / len(value) < 0.3:
        return repetitive
    if _WORDISH.match(value):
        return 'placeholder word' if _PLACEHOLDER_WORDS.search(value) else 'word or identifier'
    if _PLACEHOLDER_WORDS.search(value) and _entropy(value) < 3.6:
        return 'placeholder word'
    has_digit = any(character.isdigit() for character in value)
    has_alpha = any(character.isalpha() for character in value)
    if len(value) >= 12 and has_digit and has_alpha and _entropy(value) >= 3.3:
        return 'random-looking value'
    return 'short value' if len(value) < 12 else 'other value'


def classify_line(text: str, spans: Iterable[Interval], rule: str, owners: Mapping[str, Collection[str]]) -> str:
    """Give a line in which something is replaced the code of what is replaced there.

    Args:
        text: The line.
        spans: The replaced spans; at least one.
        rule: The id of the rule the line's test belongs to.
        owners: For each secret a test of the set expects, the rules whose tests expect it.

    Returns:
        `expected secret of another rule` when a replaced value is a secret only other rules' tests
        expect, and otherwise the code of the replaced value that comes first in `ORDER`.
    """
    codes: list[str] = []
    other = False
    for start, end in spans:
        value = text[start:end]
        codes.append(classify_value(value))
        rules = owners.get(value.strip().strip('\'"`'), ())
        other = other or bool(rules and rule not in rules)
    return OTHER_SECRET if other else min(codes, key=ORDER.index)


def classify_context(text: str, secret: str, rule: str, *, has_path: bool) -> str:
    """Give a line whose expected secret is left uncovered the class of where the secret stands.

    Args:
        text: The line.
        secret: Its longest expected secret.
        rule: The id of the rule the line's test belongs to.
        has_path: Whether the line's test sets a file path.

    Returns:
        The first class that holds, in this order: a credential URL, a curl command, a test with a path,
        a multi-line block, a `generic-` rule, a token with a fixed prefix, a short value, any other.
    """
    if '://' in secret or _URL_RULE.search(rule):
        return 'URL that carries the credential (webhook URL, URI)'
    if rule.startswith('curl-'):
        return 'credential in a curl command'
    if has_path:
        return 'line from a test that sets a file path'
    if '\n' in text:
        return 'value in a multi-line block (YAML, JSON, XML, config)'
    if rule.startswith('generic-'):
        return 'generic password or key after a naming word'
    if _PREFIXED.match(secret) and len(secret) >= 20:
        return 'provider token with a fixed prefix'
    if len(secret) < 16:
        return 'short provider value (under 16 characters)'
    return 'provider value with no fixed prefix'


def page_classes(codes: Iterable[str]) -> Counter[str]:
    """Sum line codes into the seven classes of the page.

    Args:
        codes: The code of each line.

    Returns:
        The lines of each class of `PAGE_CLASSES`, every class present and in its order.

    Raises:
        ValueError: When a code belongs to no class of the page.
    """
    class_of = {code: name for name, held in PAGE_CLASSES.items() for code in held}
    sums = Counter(dict.fromkeys(PAGE_CLASSES, 0))
    for code in codes:
        if code not in class_of:
            raise ValueError(f'the code {code!r} belongs to no class of the page')
        sums[class_of[code]] += 1
    return sums


def line_classes(tests: rule_tests.RuleTests, letters: str, predictions: Sequence[Prediction]) -> list[str | None]:
    """Classify the lines of a rule-test row that the page sorts into classes.

    Args:
        tests: The rule tests the row was measured on.
        letters: The row's outcome letter of each line.
        predictions: The row's prediction of each line.

    Returns:
        Per line, the code of a replaced `no-match` line, the context class of a `match` line whose
        expected secret no replaced span touches, and None for every other line.
    """
    owners: dict[str, set[str]] = {}
    for case, rule, expected in zip(tests.cases, tests.rules, tests.expected, strict=True):
        if not case.category.startswith('no-match'):
            for secret in expected:
                owners.setdefault(secret, set()).add(rule)
    classes: list[str | None] = []
    for index, (case, outcome, prediction) in enumerate(zip(tests.cases, letters, predictions, strict=True)):
        rule = tests.rules[index]
        if case.category == 'no-match' and outcome == 'x':
            classes.append(classify_line(case.text, prediction.spans, rule, owners))
        elif case.category == 'match' and outcome == 'm':
            secret = max(tests.expected[index], key=len)
            classes.append(classify_context(case.text, secret, rule, has_path=tests.paths[index] is not None))
        else:
            classes.append(None)
    return classes


class Facts:
    """What the comparison page reads from a complete comparison document.

    A row is named by its id, one of `PAGE_ROWS`, and a rule-test line or a generated case by its position
    in its set.

    Args:
        document: The document, holding every row of the page.
    """

    def __init__(self, document: Document) -> None:
        self.document = document
        self.rows: dict[str, Row] = {name: document['rows'][name] for name in PAGE_ROWS}
        self.class_names: tuple[str, ...] = tuple(PAGE_CLASSES)
        generated = [entry.split('/', 1) for entry in document['sets']['generated']['cases']]
        self.categories = [category for category, _ in generated]
        self.languages = [language for _, language in generated]
        lines = document['sets']['rule-tests']['lines']
        self.kinds: list[str] = [line['kind'] for line in lines]
        self.rule_ids: list[str] = [line['rule'] for line in lines]
        self.paths: list[bool] = [line['path'] for line in lines]

    def total(self, row: str) -> Counts:
        """Sum a row's stored groups.

        Args:
            row: The row id.

        Returns:
            The counts over every case of the row's set.
        """
        names = [field.name for field in fields(Counts)]
        groups = self.rows[row]['groups']
        return sum((Counts(**{name: group[name] for name in names if name in group}) for group in groups), Counts())

    def letters(self, row: str) -> str:
        """Give a row's outcome letters.

        Args:
            row: The row id.

        Returns:
            One letter per case or line of the row's set.
        """
        letters: str = self.rows[row]['letters']
        return letters

    def positive_categories(self) -> list[str]:
        """Name the categories of the generated set that hold a secret, in the order they first occur.

        Returns:
            The categories.
        """
        letters = next(row['letters'] for row in self.rows.values() if row['set'] == 'generated')
        return list(dict.fromkeys(c for c, letter in zip(self.categories, letters, strict=True) if letter not in 'x-'))

    def cases(self, category: str) -> list[int]:
        """Give the positions of a category's cases.

        Args:
            category: The category.

        Returns:
            The positions, in case order.
        """
        return [index for index, name in enumerate(self.categories) if name == category]

    def caught(self, row: str, category: str | None = None, language: str | None = None) -> int:
        """Count the cases a row on the generated or like-for-like set catches.

        Args:
            row: The row id.
            category: Only the cases of this category, when given.
            language: Only the cases of this language, when given.

        Returns:
            The cases.
        """
        return sum(
            letter in CAUGHT
            for letter, name, spoken in zip(self.letters(row), self.categories, self.languages, strict=True)
            if category in (None, name) and language in (None, spoken)
        )

    def lines(self, kind: str) -> list[int]:
        """Give the positions of the rule-test lines of a kind.

        Args:
            kind: The kind, such as `match` or `no-match`.

        Returns:
            The positions, in set order.
        """
        return [index for index, name in enumerate(self.kinds) if name == kind]

    def letters_of(self, row: str, kind: str) -> Counter[str]:
        """Count a rule-test row's outcome letters on the lines of a kind.

        Args:
            row: The row id.
            kind: The kind of line.

        Returns:
            The lines of each letter.
        """
        letters = self.letters(row)
        return Counter(letters[index] for index in self.lines(kind))

    def replaced(self, row: str, kind: str) -> int:
        """Count the lines of a kind in which a rule-test row replaces the expected secret, or anything.

        Args:
            row: The row id.
            kind: The kind of line.

        Returns:
            The `match` lines caught, or the `no-match` lines replaced in.
        """
        counts = self.letters_of(row, kind)
        return counts['x'] if kind.startswith('no-match') else counts['f'] + counts['c']

    def without_path(self, row: str) -> dict[int, str]:
        """Give a command's outcome letter without the path of each rule-test line whose test sets one.

        Args:
            row: The command's row on the rule tests.

        Returns:
            The letter of each such line, by its position.
        """
        positions = [index for index, path in enumerate(self.paths) if path]
        return dict(zip(positions, self.rows[row]['without_path'], strict=True))

    def path_lines(self) -> list[int]:
        """Give the `match` lines whose test sets a file path.

        Returns:
            Their positions.
        """
        return [index for index in self.lines('match') if self.paths[index]]

    def only(self, row: str, other: str) -> list[int]:
        """Give the `no-match` lines one rule-test row replaces something in and another leaves clean.

        Args:
            row: The row that replaces something.
            other: The row that leaves the lines clean.

        Returns:
            Their positions.
        """
        letters, others = self.letters(row), self.letters(other)
        return [index for index in self.lines('no-match') if letters[index] == 'x' and others[index] != 'x']

    def has(self, row: str, other: str, *codes: str) -> bool:
        """Tell whether a line only one rule-test row replaces something in has one of some class codes.

        Args:
            row: The row that replaces something, whose class codes are read.
            other: The row that leaves the lines clean.
            *codes: The codes.

        Returns:
            Whether such a line has one of them.
        """
        stored = self.rows[row]['classes']
        found = Counter(stored[index] for index in self.only(row, other))
        return any(found[code] for code in codes)

    def classes(self, row: str, positions: Iterable[int]) -> Counter[str]:
        """Sum the class codes a rule-test row stores for some lines into the seven classes of the page.

        Args:
            row: The row.
            positions: The lines.

        Returns:
            The lines of each class, every class present.
        """
        codes = self.rows[row]['classes']
        return page_classes(codes[index] for index in positions)


@dataclass(frozen=True, slots=True)
class Recording:
    """What a run that stores or checks rows measured them under.

    Attributes:
        settings: The settings block of the run.
        library: The library block: the version given, or else the installed one, and the commit given.
        tool: The tool fields the run was given, a field not given as None; None for a run of library
            configurations, which names no tool.
        set_name: The name of the set of cases.
        set_entry: What the set's entry in `sets` holds for these cases.
        cases: The cases, which name the case of a differing outcome letter.
        tests: The rule tests behind the cases of the set `rule-tests`, or None for any other set.
    """

    settings: dict[str, Any]
    library: dict[str, str]
    tool: dict[str, str | None] | None
    set_name: str
    set_entry: dict[str, Any]
    cases: tuple[Case, ...]
    tests: rule_tests.RuleTests | None = None


def letter(case: Case, prediction: Prediction) -> str:
    """Give a case's outcome letter.

    Args:
        case: The labeled case.
        prediction: What was replaced in it.

    Returns:
        `f`, `c`, `p` or `m` for a case holding a secret, `x` or `-` for a case holding none.
    """
    counts = score_case(case, prediction)
    if counts.negatives:
        return 'x' if counts.flagged else '-'
    if counts.fully_masked:
        return 'f'
    if counts.caught:
        return 'c'
    return 'p' if counts.partial else 'm'


def row(
    recording: Recording,
    ran: Mapping[str, Any],
    measurement: run.Measurement,
    second_pass: int | None,
    *,
    without_path: str | None = None,
) -> Row:
    """Build the stored row of a measurement.

    Args:
        recording: The run the row was measured in.
        ran: What ran: a command, a configuration, or both.
        measurement: The measurement, holding the prediction and the stage names of each case.
        second_pass: The second-pass changes, or None where they are undefined.
        without_path: For a command measured with `--path-arg`, the outcome letter of each line whose
            test sets a path, from the call that gave it no path; None otherwise.

    Returns:
        The row; on the rule tests it also holds the class and the stage names of each line.
    """
    letters = ''.join(map(letter, recording.cases, measurement.predictions))
    groups = run.groups(measurement) if second_pass is not None else run.without_second_pass(run.groups(measurement))
    stored: Row = {'set': recording.set_name, 'ran': dict(ran), 'groups': groups, 'letters': letters}
    if without_path is not None:
        stored['without_path'] = without_path
    stored['second_pass'] = second_pass
    if recording.tests is not None:
        stored['classes'] = line_classes(recording.tests, letters, measurement.predictions)
        stored['stages'] = [sorted(stages) for stages in measurement.stages]
    return stored

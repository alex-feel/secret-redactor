"""Tests of the benchmark case generator in `benchmark.generate`."""

import base64
import dataclasses
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path
from types import ModuleType
from urllib.parse import urlsplit

import pytest

from benchmark import generate as gen
from benchmark import run
from benchmark import vocab_en
from benchmark import vocab_ru
from benchmark.generate import Case
from benchmark.generate import Piece
from secret_redactor import DEFAULT_PLACEHOLDER
from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor.stages import PasswordShapes
from secret_redactor.stages import PrivateKeys
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import builtin_token_shapes
from secret_redactor.stages import default_rules
from secret_redactor.stages._connection import starts_documented_parameter

ROOT = Path(__file__).resolve().parents[2]
CYRILLIC = re.compile('[\u0400-\u04ff]')
LATIN_WORD = re.compile('[A-Za-z]{3,}')
SHAPE_PATTERNS = [(re.compile(shape.pattern, re.ASCII), shape.group, shape.kind) for shape in builtin_token_shapes()]
LOOK_ALIKE = 'password-look-alike'
SHARED_TURN = ('identifier', LOOK_ALIKE)
TURNS = tuple(category for category in gen.CATEGORIES if category != LOOK_ALIKE)
DRIVE_PATH_SETTING = r'(?:_CREDENTIALS=|PASSWORD_FILE=|credentials: )[C-E]:[\\/]Users[\\/]'
"""A Windows drive path under a secret-naming name, which the rules leave as written."""
GLUED_PASSWORD_LINE = r'(?:\bPGPASSWORD=\S+ psql |\n(?:DBPASSWORD|MYSQLPASSWORD|REDISPASSWORD|SMTPPASSWORD|rootpassword)=)'
"""A password under a setting name glued from words that ends in `password`."""
VERSIONED_FILE_NAME = (
    r'\b(?:[a-z]+-\d+\.\d+\.\d+-linux-x86_64\.tar\.gz|[a-z]+_\d+\.\d+\.\d+_amd64\.deb|release-notes-\d+\.\d+\.\d+-rc\d\.md)'
)
"""A file name with a version, in the release archive forms; a wheel file name is a class of its own."""
WINDOWS_LOG_PATH = r'\b[C-E]:(?:\\[a-z]+){4,7}\\[a-z]+-\d+\.log\b'
"""A long Windows path made of plain lowercase parts, whose file name holds a number."""


@pytest.fixture(scope='module')
def cases() -> list[Case]:
    return gen.generate()


@pytest.fixture(scope='module')
def larger_cases() -> list[Case]:
    return gen.generate(gen.DEFAULT_SEED, 4 * gen.DEFAULT_SIZE)


def of(cases: list[Case], category: str) -> list[Case]:
    return [case for case in cases if case.category == category]


def secret_texts(case: Case) -> list[str]:
    return [case.text[start:end] for start, end, _ in case.secrets]


def outside_secrets(case: Case) -> str:
    pieces: list[str] = []
    position = 0
    for start, end, _ in case.secrets:
        pieces.append(case.text[position:start])
        position = end
    pieces.append(case.text[position:])
    return ' '.join(pieces)


def test_the_default_set_has_the_default_size_and_unique_ids(cases: list[Case]) -> None:
    assert gen.DEFAULT_SEED == 20261208
    assert len(cases) == gen.DEFAULT_SIZE == 2000
    assert len({case.id for case in cases}) == len(cases)


def test_every_category_appears_in_every_language(cases: list[Case]) -> None:
    pairs = Counter((case.category, case.language) for case in cases)
    assert set(pairs) == {(category, language) for category in gen.CATEGORIES for language in gen.LANGUAGES}
    assert min(count for (category, _), count in pairs.items() if category not in SHARED_TURN) >= 30
    assert min(pairs.values()) >= 10
    assert set(gen.CATEGORIES) == set(gen.POSITIVE_CATEGORIES) | set(gen.NEGATIVE_CATEGORIES)
    assert len(set(gen.CATEGORIES)) == len(gen.CATEGORIES)
    assert gen.CATEGORIES == gen.TEMPLATE_GROUPS
    assert gen.LANGUAGES == ('ru', 'en', 'mixed')


def test_password_look_alikes_are_a_negative_category_of_their_own() -> None:
    assert LOOK_ALIKE in gen.NEGATIVE_CATEGORIES
    assert LOOK_ALIKE not in gen.POSITIVE_CATEGORIES


def test_categories_take_turns_and_the_language_changes_after_each_round(cases: list[Case]) -> None:
    rounds = len(TURNS)
    for index, case in enumerate(cases[: rounds * 4]):
        turn = TURNS[index % rounds]
        assert case.category in (SHARED_TURN if turn == 'identifier' else (turn,)), case.id
        assert case.language == gen.LANGUAGES[index // rounds % len(gen.LANGUAGES)]


@pytest.mark.parametrize('size', [gen.DEFAULT_SIZE, 10 * gen.DEFAULT_SIZE])
def test_password_look_alikes_take_a_third_of_the_identifier_turns_in_every_language(size: int) -> None:
    cases = gen.generate(gen.DEFAULT_SEED, size)
    counts = Counter(case.category for case in cases)
    turns = {category: len(range(TURNS.index(category), size, len(TURNS))) for category in TURNS}
    for category in TURNS:
        if category != 'identifier':
            assert counts[category] == turns[category], category
    assert counts['identifier'] + counts[LOOK_ALIKE] == turns['identifier']
    assert abs(3 * counts[LOOK_ALIKE] - turns['identifier']) <= 3
    languages = Counter(case.language for case in cases if case.category == LOOK_ALIKE)
    assert set(languages) == set(gen.LANGUAGES)
    assert max(languages.values()) - min(languages.values()) <= 1


def test_nine_rounds_hold_every_category_in_every_language() -> None:
    cases = gen.generate(3, 9 * len(TURNS))
    pairs = {(case.category, case.language) for case in cases}
    assert pairs == {(category, language) for category in gen.CATEGORIES for language in gen.LANGUAGES}


MARKED_CASES = """
import json, sys
from benchmark import synth
for name in ('make_windows_path', 'make_joined_settings', 'make_build_version'):
    def marked(rng, original=getattr(synth, name)):
        return '<<look-alike>>' + original(rng)
    setattr(synth, name, marked)
from benchmark.generate import DEFAULT_SEED, generate
cases = generate(DEFAULT_SEED, int(sys.argv[1]))
print(json.dumps([[case.category, '<<look-alike>>' in case.text, bool(case.secrets)] for case in cases]))
"""


@pytest.mark.parametrize('size', [gen.DEFAULT_SIZE, 10 * gen.DEFAULT_SIZE])
def test_only_password_look_alike_cases_hold_a_password_shaped_look_alike(size: int) -> None:
    environ = {**os.environ, 'PYTHONPATH': str(ROOT)}
    result = subprocess.run(
        [sys.executable, '-c', MARKED_CASES, str(size)], cwd=ROOT, env=environ, capture_output=True, text=True, check=True
    )
    marked: list[tuple[str, bool, bool]] = [tuple(row) for row in json.loads(result.stdout)]
    assert len(marked) == size
    look_alikes = [row for row in marked if row[0] == LOOK_ALIKE]
    assert len(look_alikes) >= size // 100
    assert all(holds and not secrets for _, holds, secrets in look_alikes)
    assert [category for category, holds, _ in marked if holds and category != LOOK_ALIKE] == []


def test_the_fields_of_password_shaped_look_alikes_belong_to_their_category_alone() -> None:
    own = gen.VALUE_FIELDS[LOOK_ALIKE] - gen.VALUE_FIELDS['chat']
    assert len(own) == 3
    for group, fields in gen.VALUE_FIELDS.items():
        if group != LOOK_ALIKE:
            assert not own & fields, group


def test_the_runner_and_the_documentation_list_the_categories_of_the_generator() -> None:
    assert run.CATEGORY_ORDER == gen.CATEGORIES
    page = (ROOT / 'docs' / 'benchmark.md').read_text(encoding='utf-8')
    listed: dict[str, list[str]] = {}
    for heading in ('Positive', 'Negative'):
        section = page.split(f'### {heading} categories', 1)[1].split('\n#', 1)[0]
        listed[heading] = re.findall(r'^\| `([a-z-]+)` \|', section, flags=re.MULTILINE)
    assert tuple(listed['Positive']) == gen.POSITIVE_CATEGORIES
    assert tuple(listed['Negative']) == gen.NEGATIVE_CATEGORIES


def test_the_same_seed_gives_the_same_cases_and_another_seed_other_cases() -> None:
    assert gen.generate(7, 120) == gen.generate(7, 120)
    assert [case.text for case in gen.generate(7, 120)] != [case.text for case in gen.generate(8, 120)]


def test_a_smaller_set_is_the_start_of_a_larger_one() -> None:
    assert gen.generate(5, 40) == gen.generate(5, 400)[:40]


@pytest.mark.parametrize('size', [0, 1, 7])
def test_any_size_gives_that_many_cases(size: int) -> None:
    assert len(gen.generate(3, size)) == size


def test_the_cases_do_not_depend_on_the_process_hash_seed() -> None:
    script = (
        'import hashlib, json, dataclasses\n'
        'from benchmark.generate import generate\n'
        'data = json.dumps([dataclasses.astuple(c) for c in generate(11, 300)], ensure_ascii=False)\n'
        'print(hashlib.sha256(data.encode()).hexdigest())\n'
    )
    digests = set()
    for hash_seed in ('1', '2'):
        environ = {**os.environ, 'PYTHONHASHSEED': hash_seed, 'PYTHONPATH': str(ROOT)}
        result = subprocess.run(
            [sys.executable, '-c', script], cwd=ROOT, env=environ, capture_output=True, text=True, check=True
        )
        digests.add(result.stdout.strip())
    local = json.dumps([dataclasses.astuple(case) for case in gen.generate(11, 300)], ensure_ascii=False)
    assert digests == {hashlib.sha256(local.encode()).hexdigest()}


def test_positive_cases_hold_secrets_and_negative_cases_none(cases: list[Case]) -> None:
    for case in cases:
        if case.category in gen.POSITIVE_CATEGORIES:
            assert case.secrets, case.id
        else:
            assert case.secrets == [], case.id


def test_secret_spans_are_sorted_disjoint_and_trimmed(cases: list[Case]) -> None:
    kinds = {str(kind) for kind in Kind}
    for case in cases:
        position = 0
        for start, end, kind in case.secrets:
            assert position <= start < end <= len(case.text), case.id
            position = end
            assert kind in kinds
            value = case.text[start:end]
            assert value == value.strip(), case.id
            assert value[0] not in '`"\'' and value[-1] not in '`"\'', case.id


def test_token_spans_are_whole_provider_tokens(cases: list[Case]) -> None:
    for case in of(cases, 'provider-token'):
        for start, end, label in case.secrets:
            value = case.text[start:end]
            assert any(
                (match := pattern.search(value)) is not None and match.group(group) == value and kind == label
                for pattern, group, kind in SHAPE_PATTERNS
            ), case.id


@pytest.mark.parametrize('size', [gen.DEFAULT_SIZE, len(TURNS) * len(builtin_token_shapes())])
def test_every_built_in_shape_has_a_token_case(size: int) -> None:
    found = set()
    provider_tokens = of(gen.generate(gen.DEFAULT_SEED, size), 'provider-token')
    for value in (value for case in provider_tokens for value in secret_texts(case)):
        for shape in builtin_token_shapes():
            match = re.compile(shape.pattern, re.ASCII).search(value)
            if match is not None and match.group(shape.group) == value:
                found.add(shape.id)
    assert found == {shape.id for shape in builtin_token_shapes()}


def test_labels_hold_no_whitespace_and_plain_kind_strings(cases: list[Case]) -> None:
    for case in cases:
        for start, end, kind in case.secrets:
            assert type(kind) is str
            if case.category != 'private-key':
                assert not re.search(r'\s', case.text[start:end]), case.id


def test_tokens_stand_before_sentence_punctuation(cases: list[Case]) -> None:
    following = Counter(case.text[end : end + 1] for case in of(cases, 'provider-token') for _, end, _ in case.secrets)
    for mark in ',.):':
        assert following[mark] >= 5, mark


def test_query_tokens_stand_before_an_ampersand(cases: list[Case]) -> None:
    for case in of(cases, 'query-token'):
        for start, end, _ in case.secrets:
            assert case.text[end] == '&', case.id
            assert case.text[start - 1] == '=', case.id


def test_private_key_spans_are_the_whole_blocks(cases: list[Case]) -> None:
    for case in of(cases, 'private-key'):
        found = [(span.start, span.end) for span in PrivateKeys().detect(case.text)]
        assert found == [(start, end) for start, end, _ in case.secrets], case.id
        assert all(kind == Kind.PRIVATE_KEY for _, _, kind in case.secrets)


def test_userinfo_spans_are_the_url_passwords_encoded_or_as_typed(cases: list[Case]) -> None:
    encoded = typed = 0
    for case in of(cases, 'url-userinfo'):
        ((start, end, kind),) = case.secrets
        url = re.search(r'[a-z]+://[a-z-]+:$', case.text[:start])
        tail = re.match(r'@[a-z.]+:\d+/[a-z0-9]+', case.text[end:])
        assert url is not None and tail is not None, case.id
        password = case.text[start:end]
        assert kind == Kind.PASSWORD
        if set(password) & set(gen.URL_MARKS):
            typed += 1
        else:
            assert urlsplit(url.group() + password + tail.group()).password == password, case.id
            encoded += '%' in password
    assert encoded >= 30
    assert typed >= 30
    typed_marks = Counter(
        mark for case in of(cases, 'url-userinfo') for value in secret_texts(case) for mark in gen.URL_MARKS if mark in value
    )
    assert set(typed_marks) == set(gen.URL_MARKS)


CONNECTION_FORMS = {
    'ado': re.compile(r'Server=[a-z.]+;Database=[a-z]+;User Id=[a-z-]+;Password="?$'),
    'npgsql': re.compile(r'Host=[a-z.]+;Port=5432;Database=[a-z]+;Username=[a-z-]+;Password="?$'),
    'mysql': re.compile(r'Server=[a-z.]+;Port=3306;Database=[a-z]+;Uid=[a-z-]+;Pwd="?$'),
    'spaced': re.compile(r'Data Source=[a-z.]+;Initial Catalog=[a-z]+;User ID=[a-z-]+;Password="?$'),
    'odbc': re.compile(
        r'Driver=\{ODBC Driver 18 for SQL Server\};Server=tcp:[a-z.]+,1433;Database=[a-z]+;Uid=[a-z-]+;Pwd=\{?$'
    ),
    'user-password': re.compile(r'Data Source=[a-z.]+;User ID=[a-z-]+;User Password="?$'),
    'jdbc-parameters': re.compile(r'jdbc:sqlserver://[a-z.]+:1433;databaseName=[a-z]+;user=[a-z-]+;password=$'),
    'jdbc-query': re.compile(r'jdbc:(?:postgresql://[a-z.]+:5432|mysql://[a-z.]+:3306)/[a-z]+\?user=[a-z-]+&password=$'),
    'redis': re.compile(r'[a-z.]+:6380,password=$'),
    'libpq': re.compile(r'host=[a-z.]+ port=5432 dbname=[a-z]+ user=[a-z-]+ password=$'),
    'storage': re.compile(r'DefaultEndpointsProtocol=https;AccountName=[a-z]+;AccountKey=$'),
    'service-bus': re.compile(r'Endpoint=sb://[a-z]+\.servicebus\.example\.net/;SharedAccessKeyName=\w+;SharedAccessKey=$'),
}
SEMICOLON_FORMS = ('ado', 'npgsql', 'mysql', 'spaced', 'odbc', 'user-password')


def connection_form(case: Case) -> str:
    ((start, _, _),) = case.secrets
    names = [name for name, pattern in CONNECTION_FORMS.items() if pattern.search(case.text[:start])]
    assert len(names) == 1, case.id
    return names[0]


@pytest.fixture(scope='module')
def connection_cases() -> list[Case]:
    return of(gen.generate(gen.DEFAULT_SEED, 8 * gen.DEFAULT_SIZE), 'connection-string')


def test_connection_strings_take_every_vendor_form_and_label_the_value_alone(connection_cases: list[Case]) -> None:
    forms = Counter(connection_form(case) for case in connection_cases)
    assert set(forms) == set(CONNECTION_FORMS)
    assert min(forms.values()) >= 40
    for case in connection_cases:
        ((start, end, kind),) = case.secrets
        form = connection_form(case)
        value = case.text[start:end]
        after = case.text[end:]
        if form in ('storage', 'service-bus'):
            assert kind == Kind.API_KEY
            assert base64.b64decode(value, validate=True), case.id
            assert after.startswith(';EndpointSuffix=') if form == 'storage' else not re.match(r'[\w;+/=]', after), case.id
            continue
        assert kind == Kind.PASSWORD
        if form == 'redis':
            assert ',' not in value and after.startswith(',ssl=True'), case.id
        elif form == 'libpq':
            assert re.match(r'(?: sslmode=require| connect_timeout=10)?(?:\W|$)', after), case.id
        elif form == 'jdbc-parameters':
            assert not set(value) & set(';{}'), case.id
            assert re.match(r'(?:;|;encrypt=true)?(?:[^\w;=]|$)', after), case.id
        elif form == 'jdbc-query':
            assert not set(value) & set('&#%+;'), case.id
            assert re.match(r'(?:&ssl=true|&useSSL=true)?(?:[^\w&=]|$)', after), case.id
        elif form == 'user-password':
            assert re.match(r'"?;Pooling=true', after), case.id


def test_semicolon_forms_quote_a_password_holding_a_semicolon_and_vary_the_final_semicolon(
    connection_cases: list[Case],
) -> None:
    quoted: Counter[bool] = Counter()
    finals: Counter[bool] = Counter()
    for case in (case for case in connection_cases if connection_form(case) in SEMICOLON_FORMS):
        ((start, end, _),) = case.secrets
        value = case.text[start:end]
        opening, closing = ('{', '}') if connection_form(case) == 'odbc' else ('"', '"')
        semicolon = ';' in value
        assert (case.text[start - 1] == opening and case.text[end] == closing) == semicolon, case.id
        assert not set(value) & set('{}'), case.id
        quoted[semicolon] += 1
        rest = case.text[end + semicolon :]
        finals[rest.startswith(';')] += 1
        if connection_form(case) == 'odbc':
            assert rest.startswith(';'), case.id
    assert quoted[True] and quoted[False]
    assert finals[True] and finals[False]


def test_template_connection_strings_end_their_template_password_with_a_semicolon(cases: list[Case]) -> None:
    found: Counter[str] = Counter()
    for case in of(cases, 'naming-word'):
        match = re.search(r'(?:Password|Pwd)=("?)([^;"]+|[^"]*;[^"]*)\1;', case.text)
        if match is not None:
            found[match.group(2)] += 1
    assert sum(found.values()) >= 10
    assert len(found) >= 4


@pytest.mark.parametrize(
    ('category', 'pattern'),
    [
        ('documentation', r'(?<!!)\[[^\]]+ [^\]]+\]\([\w/.-]+\.md#[a-z]+(?:-[a-z]+){3,}\)'),
        ('documentation', r'!\[[^\]]+ [^\]]+\]\([\w/.-]+#[a-z]+(?:-[a-z]+){3,}\)'),
        ('documentation', r'\]\([\w/.-]+\.md#[a-z-]+ "[^"]+"\)'),
        ('documentation', r'\(\S+ \[[^\]]+\]\([\w/.-]+\.md#[a-z-]+\)\)'),
        ('identifier', VERSIONED_FILE_NAME),
        ('identifier', r'\b(?:feature|fix|bugfix|chore|release)/[\w.-]+'),
        ('identifier', r'\b(?:src|services|internal|lib|app)/[a-z/]+_[a-z_0-9]+\.'),
        ('identifier', r'\b[A-Z][A-Z0-9_]*\d[A-Z0-9_]*\b'),
        ('identifier', r'\b[a-z_]+ = [0-9]+\b'),
        ('identifier', r'\b(?:commit|sha|build_id) = [0-9a-f]{32,40}\b'),
        ('identifier', r'\b(?:auth_token|password|api_key|secret_name) = \S'),
        ('env-block', r'\ndb_password = "[^"]+"\n[a-z_]+ = \S'),
        ('identifier', r'\bPWD=(?:/|\./|~/)[a-z/._-]+'),
        ('env-block', r'\nDB_PASSWORD=\'[^\']+\'\n'),
        ('env-block', GLUED_PASSWORD_LINE),
        ('identifier', DRIVE_PATH_SETTING),
        ('naming-word', r'\b(?:nopassword=true|showpassword: false|changepassword=required)\b'),
        (LOOK_ALIKE, r'(?:\b[C-G]:|\\\\[A-Za-z]+)\\[A-Za-z]+\d*\\'),
        (LOOK_ALIKE, r'\b[a-z]+=\d+[;,&+][A-Z][A-Za-z]+=\d+\b'),
        (LOOK_ALIKE, r'\b[A-Za-z]+=\d+\.\d+\.\d+\+[A-Z][a-z]+\d+\b'),
        ('naming-word', r'(?i)(?:password|token|secret|пароль|токен|секрет)\s+\w+,'),
        ('naming-word', r'(?i)(?:password|token|secret|пароль|токен|секрет)\s+[(\[*]'),
        ('naming-word', r'(?i)(?:password|пароль)\s+[A-Z]+-\d+:'),
    ],
)
def test_the_look_alike_classes_appear_in_their_categories(larger_cases: list[Case], category: str, pattern: str) -> None:
    hits = [case for case in of(larger_cases, category) if re.search(pattern, case.text)]
    assert len(hits) >= 5
    assert {case.language for case in hits} == set(gen.LANGUAGES)


def test_the_rules_leave_a_drive_path_under_a_secret_naming_name_and_find_a_password_under_a_glued_name(
    larger_cases: list[Case],
) -> None:
    redactor = Redactor(default_rules())
    drive_paths = [case for case in of(larger_cases, 'identifier') if re.search(DRIVE_PATH_SETTING, case.text)]
    assert drive_paths
    assert [case.id for case in drive_paths if redactor.find(case.text)] == []
    glued = [case for case in of(larger_cases, 'env-block') if re.search(GLUED_PASSWORD_LINE, case.text)]
    assert glued
    for case in glued:
        found = {(finding.start, finding.end) for finding in redactor.find(case.text)}
        assert {(start, end) for start, end, _ in case.secrets} <= found, case.id


def test_long_windows_paths_appear_in_every_language_and_neither_the_rules_nor_password_shapes_report_one(
    larger_cases: list[Case],
) -> None:
    paths = [case for case in of(larger_cases, 'identifier') if re.search(WINDOWS_LOG_PATH, case.text)]
    assert len(paths) >= 5
    assert {case.language for case in paths} == set(gen.LANGUAGES)
    redactor = Redactor(default_rules())
    stage = PasswordShapes()
    assert [case.id for case in paths if redactor.find(case.text) or stage.detect(case.text)] == []


def splits_at_a_documented_parameter(text: str) -> bool:
    """Tell whether a `;` in the text comes before a parameter name the client libraries document.

    The rules read such a `;` as the start of the next connection-string parameter, so two settings
    joined that way, as in `retries=3;Timeout=30`, give two values, and neither mixes the four classes.

    Args:
        text: The text of a case.

    Returns:
        Whether some `;` in the text starts a documented parameter name.
    """
    return any(text[offset] == ';' and starts_documented_parameter(text, offset + 1) for offset in range(len(text)))


@pytest.mark.parametrize('size', [gen.DEFAULT_SIZE, 10 * gen.DEFAULT_SIZE])
def test_the_opt_in_stage_flags_password_look_alikes_and_no_other_negative_case(size: int) -> None:
    stage = PasswordShapes()
    cases = gen.generate(gen.DEFAULT_SEED, size)
    look_alikes = of(cases, LOOK_ALIKE)
    flagged = [case for case in look_alikes if stage.detect(case.text)]
    split = [case for case in look_alikes if splits_at_a_documented_parameter(case.text)]
    assert [case.id for case in look_alikes if case not in split] == [case.id for case in flagged]
    assert {case.language for case in flagged} == set(gen.LANGUAGES)
    others = [case.id for case in cases if not case.secrets and case.category != LOOK_ALIKE and stage.detect(case.text)]
    assert others == []


def test_two_settings_joined_before_a_documented_parameter_name_are_read_as_two_values() -> None:
    stage = PasswordShapes()
    assert stage.detect('Settings: retries=925;Timeout=993.') == []
    assert stage.detect('Settings: retries=925;Height=993.') != []
    assert stage.detect('Settings: retries=925,Timeout=993.') != []
    look_alikes = of(gen.generate(gen.DEFAULT_SEED, gen.DEFAULT_SIZE), LOOK_ALIKE)
    assert any(splits_at_a_documented_parameter(case.text) for case in look_alikes)


def test_curl_user_passwords_are_quoted_and_env_blocks_hold_several_secrets(cases: list[Case]) -> None:
    for case in of(cases, 'curl-user'):
        ((start, end, _),) = case.secrets
        assert case.text[end] == "'", case.id
        assert re.search(r"-u '[^ ']+:$", case.text[:start]), case.id
    assert all(len(case.secrets) >= 2 for case in of(cases, 'env-block'))


def test_long_messages_hide_the_secret_near_the_end(cases: list[Case]) -> None:
    for case in of(cases, 'long-message'):
        assert 3600 <= len(case.text) <= 4600, case.id
        assert case.secrets[0][0] > 0.8 * len(case.text), case.id


def test_unnamed_passwords_have_no_naming_word(cases: list[Case]) -> None:
    naming_word = re.compile(r'(?i)\b(?:password|passwd|pwd|token|secret)\b|парол|пасс|токен|секрет')
    unnamed = of(cases, 'unnamed-password')
    assert {case.language for case in unnamed} == set(gen.LANGUAGES)
    for case in unnamed:
        assert not naming_word.search(outside_secrets(case)), case.id


def test_passwords_have_the_asked_lengths(cases: list[Case]) -> None:
    lengths = {len(value) for case in of(cases, 'named-password') for value in secret_texts(case)}
    assert min(lengths) == 8
    assert max(lengths) == 32


def test_each_language_writes_its_own_words(cases: list[Case]) -> None:
    for case in cases:
        rest = outside_secrets(case)
        if case.language == 'en':
            assert not CYRILLIC.search(rest), case.id
        elif case.language == 'ru':
            assert CYRILLIC.search(rest), case.id
        else:
            assert CYRILLIC.search(rest), case.id
            assert LATIN_WORD.search(rest), case.id


def test_negative_cases_hold_no_token_shape_or_key_block(cases: list[Case]) -> None:
    stages = (TokenShapes(), PrivateKeys())
    for case in cases:
        if not case.secrets:
            assert all(stage.detect(case.text) == [] for stage in stages), case.id


def test_must_stay_cases_hold_placeholders_and_bare_prefixes(cases: list[Case]) -> None:
    texts = [case.text for case in of(cases, 'must-stay')]
    assert sum(1 for text in texts if list(DEFAULT_PLACEHOLDER.finditer(text))) >= 10
    prefixes = {prefix for shape in builtin_token_shapes() for prefix in shape.prefixes if prefix.endswith('_')}
    assert any(prefix in text for text in texts for prefix in prefixes)
    assert any('#sha256=' in text for text in texts)


@pytest.mark.parametrize('vocab', [vocab_en, vocab_ru], ids=['en', 'ru'])
def test_every_template_names_known_fields(vocab: ModuleType) -> None:
    templates: dict[str, tuple[str, ...]] = vocab.TEMPLATES
    words: dict[str, tuple[str, ...]] = vocab.WORDS
    assert set(templates) == set(gen.TEMPLATE_GROUPS)
    assert set(words) == set(vocab_en.WORDS)
    for group, entries in templates.items():
        assert entries, group
        for template in entries:
            fields = set(re.findall(r'\{([a-z_0-9]+)\}', template))
            assert fields <= set(words) | gen.VALUE_FIELDS[group], (group, template)
            assert template.count('{') == template.count('}') == len(re.findall(r'\{[a-z_0-9]+\}', template))
    for entries in words.values():
        assert entries
        assert all('{' not in word for word in entries)


def test_fill_places_values_and_shifts_inner_secrets() -> None:
    piece = gen.fill(
        'a {word} b {secret}.',
        {'word': 'XYZ', 'secret': Piece('uv', ((0, 2, 'password'),))},
    )
    assert piece == Piece('a XYZ b uv.', ((8, 10, 'password'),))
    joined = gen.join((Piece('ab'), Piece('cd', ((1, 2, 'token'),))), ' ')
    assert joined == Piece('ab cd', ((4, 5, 'token'),))


def test_fill_rejects_an_unknown_field() -> None:
    with pytest.raises(KeyError, match='missing'):
        gen.fill('a {missing} b', {})

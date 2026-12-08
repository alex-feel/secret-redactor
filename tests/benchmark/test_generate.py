"""Tests of the benchmark case generator in `benchmark.generate`."""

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
from benchmark import vocab_en
from benchmark import vocab_ru
from benchmark.generate import Case
from benchmark.generate import Piece
from secret_redactor._placeholders import DEFAULT_PLACEHOLDER
from secret_redactor._types import Kind
from secret_redactor.stages import PrivateKeys
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import builtin_token_shapes

ROOT = Path(__file__).resolve().parents[2]
CYRILLIC = re.compile('[\u0400-\u04ff]')
LATIN_WORD = re.compile('[A-Za-z]{3,}')
SHAPE_PATTERNS = [(re.compile(shape.pattern, re.ASCII), shape.group, shape.kind) for shape in builtin_token_shapes()]


@pytest.fixture(scope='module')
def cases() -> list[Case]:
    return gen.generate()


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
    assert min(pairs.values()) >= 30
    assert set(gen.CATEGORIES) == set(gen.POSITIVE_CATEGORIES) | set(gen.NEGATIVE_CATEGORIES)
    assert not set(gen.POSITIVE_CATEGORIES) & set(gen.NEGATIVE_CATEGORIES)
    assert gen.LANGUAGES == ('ru', 'en', 'mixed')


def test_categories_take_turns_and_the_language_changes_after_each_round(cases: list[Case]) -> None:
    rounds = len(gen.CATEGORIES)
    for index, case in enumerate(cases[: rounds * 4]):
        assert case.category == gen.CATEGORIES[index % rounds]
        assert case.language == gen.LANGUAGES[index // rounds % len(gen.LANGUAGES)]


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


def test_every_built_in_shape_has_a_token_case(cases: list[Case]) -> None:
    found = set()
    for value in (value for case in of(cases, 'provider-token') for value in secret_texts(case)):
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


def test_userinfo_spans_are_the_url_passwords(cases: list[Case]) -> None:
    for case in of(cases, 'url-userinfo'):
        ((start, end, kind),) = case.secrets
        url = re.search(r'\S*$', case.text[:start])
        tail = re.match(r'\S*', case.text[end:])
        assert url is not None and tail is not None
        assert urlsplit(url.group() + case.text[start:end] + tail.group()).password == case.text[start:end]
        assert kind == Kind.PASSWORD


def test_connection_string_passwords_with_a_semicolon_are_quoted(cases: list[Case]) -> None:
    quoted = 0
    for case in of(cases, 'connection-string'):
        ((start, end, _),) = case.secrets
        if 'Password=' in case.text[:start]:
            semicolon = ';' in case.text[start:end]
            assert (case.text[start - 1] == case.text[end] == '"') == semicolon, case.id
            quoted += semicolon
        else:
            assert case.text[:start].endswith(' password='), case.id
    assert quoted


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

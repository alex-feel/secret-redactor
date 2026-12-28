"""Tests of the built-in token-shape table: its conversion rules, its shape lint, its prefixes and kinds."""

import dataclasses
import random
import re
import warnings

import pytest

from benchmark import synth
from secret_redactor._types import Kind
from secret_redactor.stages import TokenShape
from secret_redactor.stages import _key_blocks
from secret_redactor.stages import builtin_token_shapes
from secret_redactor.stages._token_shapes_data import KIND_OVERRIDES
from secret_redactor.stages._token_shapes_data import STRUCTURAL_SHAPES
from secret_redactor.stages._token_shapes_data import shape_kind
from tests.stages.pattern_lint import conversion_violations
from tests.stages.pattern_lint import lint_violations

SHAPES = builtin_token_shapes()
SHAPE_IDS = [shape.id for shape in SHAPES]
SEED = 20261208
TOKENS_PER_SHAPE = 40


def made_tokens(shape: TokenShape, count: int = TOKENS_PER_SHAPE) -> list[str]:
    rng = random.Random(f'{SEED}-{shape.id}')
    return [synth.make_token(shape, rng) for _ in range(count)]


def test_shape_ids_are_unique() -> None:
    assert len(set(SHAPE_IDS)) == len(SHAPE_IDS)


def test_shape_fields_carry_no_entropy_threshold() -> None:
    assert [field.name for field in dataclasses.fields(TokenShape)] == ['id', 'pattern', 'kind', 'group', 'prefixes']


@pytest.mark.parametrize('shape', SHAPES, ids=SHAPE_IDS)
def test_pattern_follows_the_source_text_conversion_rules(shape: TokenShape) -> None:
    assert conversion_violations(shape.pattern) == set()


@pytest.mark.parametrize(
    ('pattern', 'rule'),
    [
        (r'ab(?i)cd', 1),
        (r'(x(?i)y)z', 1),
        (r'abc\z', 2),
        (r'abc$', 2),
        (r'ab[[:alnum:]]', 3),
        (r'x[[:digit:]_]', 3),
        (r'\babc', 4),
        (r'abc\b', 4),
    ],
)
def test_conversion_check_catches_a_pattern_that_breaks_a_rule(pattern: str, rule: int) -> None:
    assert conversion_violations(pattern) == {rule}


@pytest.mark.parametrize(
    ('pattern', 'rules'),
    [
        (r"""abc(?:[\x60'"\s;]|\\[nr]|$)""", {2, 5}),
        (r"""abc(?:[\x60'"\s;]|\\[nr]|\z)""", {2, 5}),
        (r"""abc(?=[\x60'"\s;]|\\[nr]|\Z)""", {5}),
        (r"""abc(?=[`'"\s;]|\\[nr]|\Z)""", {5}),
    ],
)
def test_conversion_check_catches_the_terminator_of_the_source(pattern: str, rules: set[int]) -> None:
    assert conversion_violations(pattern) == rules


@pytest.mark.parametrize(
    'pattern',
    [
        r'(?i)abc',
        r'ab(?i:cd)',
        r'abc\Z',
        r'ab[$]',
        r'ab\$',
        r'[\b]x',
        r'a[0-9A-Za-z]',
        r'abc(?![A-Za-z0-9_+/=-])',
        r'abc(?=[^a-zA-Z0-9+/]|\Z)',
        r"""abc(?=\Z|[\\'"\x60\s<),])""",
    ],
)
def test_conversion_check_accepts_the_converted_forms(pattern: str) -> None:
    assert conversion_violations(pattern) == set()


def test_every_pattern_compiles_under_ascii_with_warnings_as_errors() -> None:
    re.purge()
    with warnings.catch_warnings():
        warnings.simplefilter('error')
        for shape in SHAPES:
            re.compile(shape.pattern, re.ASCII)


def test_compiling_with_warnings_as_errors_rejects_a_pattern_that_warns() -> None:
    re.purge()
    with warnings.catch_warnings():
        warnings.simplefilter('error')
        with pytest.raises(FutureWarning):
            re.compile('[[a]', re.ASCII)


@pytest.mark.parametrize('shape', SHAPES, ids=SHAPE_IDS)
@pytest.mark.parametrize('after', [' ', '`', '"', "'", '\n', '\t'])
def test_the_character_after_a_token_never_enters_the_match(shape: TokenShape, after: str) -> None:
    for token in made_tokens(shape, 5):
        text = f'value {token}{after}more'
        match = re.compile(shape.pattern, re.ASCII).search(text)
        assert match is not None
        start = len('value ')
        assert match.span(shape.group) == (start, start + len(token))
        assert match.end() == start + len(token)


def test_a_consuming_terminator_is_caught_by_the_end_check() -> None:
    match = re.compile(r'(tok[0-9]+)(?:\s|\Z)').search('value tok123 more')
    assert match is not None
    assert match.end(1) != match.end()


@pytest.mark.parametrize('shape', SHAPES, ids=SHAPE_IDS)
def test_pattern_passes_the_shape_lint(shape: TokenShape) -> None:
    assert lint_violations(shape.pattern) == []


@pytest.mark.parametrize('name', ['_MARKER', '_BASE64_LINE', '_HEADER_LINE', '_GLUED_BODY'])
def test_private_key_patterns_pass_the_shape_lint(name: str) -> None:
    pattern: re.Pattern[str] = getattr(_key_blocks, name)
    assert lint_violations(pattern.pattern) == []


@pytest.mark.parametrize(
    'pattern',
    [
        r'a.*b',
        r'a.+b',
        r'ab*?c',
        r'ab+?c',
        r'ab{2,5}?c',
        r'(?:ab+)*',
        r'(?:ab+)+',
        r'(?:a[0-9]*){2,3}',
        r'(a{2,})+',
        r'x(?:(?:y+)z){4}',
    ],
)
def test_shape_lint_catches_a_super_linear_construct(pattern: str) -> None:
    assert lint_violations(pattern) != []


@pytest.mark.parametrize(
    'pattern',
    [
        r'a\.*b',
        r'a[.+]b',
        r'(?:-[0-9]{10,13}){3}',
        r'(?:[a-z0-9]{10,}={0,2})?',
        r'(?:ab+)',
        r'(?:ab+){1}',
        r'ab+c*d{3,}',
        r'(?i)xapp-\d-[A-Z0-9]+',
    ],
)
def test_shape_lint_accepts_linear_constructs(pattern: str) -> None:
    assert lint_violations(pattern) == []


def test_structural_shapes_are_the_reviewed_ones_and_declare_no_prefix() -> None:
    assert frozenset({'azure-ad-client-secret', 'hashicorp-tf-api-token', 'telegram-bot-token'}) == STRUCTURAL_SHAPES
    for shape in SHAPES:
        if shape.id in STRUCTURAL_SHAPES:
            assert shape.prefixes == ()
        else:
            assert shape.prefixes
            assert all(len(prefix) >= 2 for prefix in shape.prefixes)


@pytest.mark.parametrize('shape', SHAPES, ids=SHAPE_IDS)
def test_made_tokens_start_with_a_declared_prefix_and_use_every_one(shape: TokenShape) -> None:
    folds_case = shape.pattern.startswith('(?i)')
    tokens = made_tokens(shape)
    used: set[str] = set()
    for token in tokens:
        starting = [
            prefix
            for prefix in shape.prefixes
            if (token.lower().startswith(prefix.lower()) if folds_case else token.startswith(prefix))
        ]
        assert starting or not shape.prefixes
        used.update(starting)
    assert used == set(shape.prefixes)


@pytest.mark.parametrize('shape', SHAPES, ids=SHAPE_IDS)
def test_kind_follows_the_id_suffix_rule_and_the_override_table(shape: TokenShape) -> None:
    if shape.id in KIND_OVERRIDES:
        expected = KIND_OVERRIDES[shape.id]
    elif shape.id.endswith(('-api-key', '-key', '-access-key')):
        expected = Kind.API_KEY
    else:
        expected = Kind.TOKEN
    assert shape.kind == expected


def test_reviewed_overrides_and_sample_kinds() -> None:
    kinds = {shape.id: shape.kind for shape in SHAPES}
    assert kinds['mailgun-private-api-token'] == Kind.API_KEY
    assert kinds['age-secret-key'] == Kind.PRIVATE_KEY
    assert kinds['openai-api-key'] == Kind.API_KEY
    assert kinds['aws-access-token'] == Kind.TOKEN
    assert kinds['telegram-bot-token'] == Kind.TOKEN
    assert kinds['heroku-api-key-v2'] == Kind.API_KEY
    assert set(KIND_OVERRIDES) == {'mailgun-private-api-token', 'age-secret-key', 'heroku-api-key-v2'}


def test_the_vault_service_shape_keeps_only_its_prefixed_branch() -> None:
    vault = next(shape for shape in SHAPES if shape.id == 'vault-service-token')
    legacy = 's.' + 'a1' * 12
    assert re.compile(vault.pattern, re.ASCII).search(f'x {legacy} y') is None


def vault_body(length: int, seed: int) -> str:
    """Return a body of random letters, digits, `_` and `-` that ends in a digit."""
    return synth.random_string(random.Random(seed), synth.WORD_DASH, length - 1) + '5'


@pytest.mark.parametrize(('length', 'found'), [(23, False), (24, True), (89, True), (90, True), (120, True), (121, False)])
def test_the_vault_service_shape_takes_the_documented_short_body(length: int, found: bool) -> None:
    vault = re.compile(next(shape for shape in SHAPES if shape.id == 'vault-service-token').pattern, re.ASCII)
    token = 'hvs.' + vault_body(length, length)
    match = vault.search(f'vault login {token}')

    assert (match is not None and match.group(1) == token) is found
    assert match is None or match.group(1) == token


def test_the_short_vault_service_body_needs_a_digit_anywhere_in_it() -> None:
    vault = re.compile(next(shape for shape in SHAPES if shape.id == 'vault-service-token').pattern, re.ASCII)
    letters_only = 'hvs.' + synth.random_string(random.Random(1), synth.LETTERS, 24)
    digit_last = 'hvs.' + synth.random_string(random.Random(2), synth.LETTERS, 88) + '3'

    assert vault.search(f'vault login {letters_only}') is None
    match = vault.search(f'vault login {digit_last}')
    assert match is not None
    assert match.group(1) == digit_last


@pytest.mark.parametrize(
    ('shape_id', 'kind'),
    [
        ('example-api-key', Kind.API_KEY),
        ('example-key', Kind.API_KEY),
        ('example-access-key', Kind.API_KEY),
        ('example-api-token', Kind.TOKEN),
        ('example-keys', Kind.TOKEN),
        ('age-secret-key', Kind.PRIVATE_KEY),
    ],
)
def test_the_kind_rule_reads_the_id_suffix(shape_id: str, kind: str) -> None:
    assert shape_kind(shape_id) == kind


GUARDS = ('(?<![A-Za-z0-9_])', '(?<![A-Za-z0-9_-])')


def leading_literal(source: str) -> str:
    """Return the literal text a pattern fragment starts with, reading `\\.` as a dot."""
    literal = []
    at = 0
    while at < len(source):
        if source.startswith('\\.', at):
            literal.append('.')
            at += 2
        elif source[at].isalnum() or source[at] in '_-~:/':
            literal.append(source[at])
            at += 1
        else:
            break
    return ''.join(literal)


def leading_starts(pattern: str) -> list[str] | None:
    """Return the literal starts a pattern's matches can have, or None for a start this reading cannot see."""
    body = pattern.removeprefix('(?i)')
    for guard in GUARDS:
        body = body.removeprefix(guard)
    while body.startswith('(') and not body.startswith('(?'):
        body = body[1:]
    if not body.startswith('(?:'):
        return [leading_literal(body)]
    close = body.index(')')
    after = body[close + 1 :]
    if after.startswith('?'):
        return None
    alternatives = body[3:close].split('|')
    return [
        alternative + leading_literal(after) if leading_literal(alternative) == alternative else leading_literal(alternative)
        for alternative in alternatives
    ]


@pytest.mark.parametrize('shape', [shape for shape in SHAPES if shape.prefixes], ids=lambda shape: shape.id)
def test_declared_prefixes_cover_every_literal_start_of_the_pattern(shape: TokenShape) -> None:
    starts = leading_starts(shape.pattern)
    if starts is None:
        assert shape.id == 'slack-webhook-url'
        return
    assert all(starts)
    assert covered(starts, shape.prefixes)


def covered(starts: list[str], prefixes: tuple[str, ...]) -> bool:
    return all(any(start.startswith(prefix) or prefix.startswith(start) for prefix in prefixes) for start in starts)


def test_the_prefix_cover_check_catches_a_missing_alternative() -> None:
    starts = leading_starts(r'(?:ghu|ghs)_[0-9a-zA-Z]{36}')
    assert starts is not None
    assert starts == ['ghu_', 'ghs_']
    assert covered(starts, ('ghu_', 'ghs_'))
    assert not covered(starts, ('ghu_',))

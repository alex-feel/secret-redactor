"""Tests of the seeded makers in `benchmark.synth`."""

import random
import re
import string
from urllib.parse import unquote
from urllib.parse import urlsplit

import pytest

from benchmark import synth
from secret_redactor.stages import PrivateKeys
from secret_redactor.stages import TokenShape
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import builtin_token_shapes

SHAPES = builtin_token_shapes()
SEED = 20261208


def test_recipes_cover_exactly_the_built_in_shapes() -> None:
    assert set(synth.RECIPES) == {shape.id for shape in SHAPES}


def test_per_prefix_recipes_name_exactly_the_declared_prefixes() -> None:
    for shape in SHAPES:
        recipe = synth.RECIPES[shape.id]
        if isinstance(recipe, dict):
            assert set(recipe) == set(shape.prefixes)


@pytest.mark.parametrize('shape', SHAPES, ids=[shape.id for shape in SHAPES])
def test_every_made_token_matches_its_shape_in_full(shape: TokenShape) -> None:
    rng = random.Random(f'{SEED}-{shape.id}')
    pattern = re.compile(shape.pattern, re.ASCII)
    for _ in range(50):
        token = synth.make_token(shape, rng)
        match = pattern.search(token)
        assert match is not None
        assert match.group(shape.group) == token


def test_the_same_seed_makes_the_same_strings() -> None:
    def batch(seed: int) -> list[str]:
        rng = random.Random(seed)
        return [
            *(synth.make_token(shape, rng) for shape in SHAPES),
            synth.make_password(rng, 24),
            synth.make_human_password(rng),
            synth.make_hex(rng, 40),
            synth.make_pem_block(rng),
            synth.make_credential_url(rng, 'p').text,
            synth.make_query_url(rng, 'token', 'v').text,
            synth.make_package_url(rng),
            synth.make_signed_url(rng),
        ]

    assert batch(1) == batch(1)
    assert batch(1) != batch(2)


@pytest.mark.parametrize('length', [4, 8, 16, 32])
def test_a_password_holds_the_four_classes_and_no_token_breaking_character(length: int) -> None:
    rng = random.Random(SEED)
    for _ in range(200):
        password = synth.make_password(rng, length)
        assert len(password) == length
        assert any(c in string.ascii_lowercase for c in password)
        assert any(c in string.ascii_uppercase for c in password)
        assert any(c in string.digits for c in password)
        assert any(c in synth.COUNTED_SYMBOLS for c in password)
        assert not any(c.isspace() or c in '`"\'\\' for c in password)


def test_passwords_draw_inner_punctuation_from_the_whole_symbol_set() -> None:
    rng = random.Random(SEED)
    seen = set(''.join(synth.make_password(rng, 32) for _ in range(300)))
    assert set(synth.PASSWORD_SYMBOLS) <= seen
    assert set('<>=/:') <= seen


def test_a_password_alphabet_can_be_narrowed() -> None:
    password = synth.make_password(random.Random(SEED), 40, alphabet='z')
    assert password.count('z') >= 36


def test_a_password_shorter_than_four_characters_is_refused() -> None:
    with pytest.raises(ValueError, match='at least 4'):
        synth.make_password(random.Random(SEED), 3)


def test_a_human_password_is_a_word_a_year_and_a_symbol() -> None:
    rng = random.Random(SEED)
    for _ in range(50):
        assert re.fullmatch(r'[A-Z][a-z]+(?:19|20)[0-9]{2}[!?#$%&*@]', synth.make_human_password(rng))


@pytest.mark.parametrize('length', [40, 64])
def test_hex_strings_have_the_asked_length(length: int) -> None:
    assert re.fullmatch(f'[0-9a-f]{{{length}}}', synth.make_hex(random.Random(SEED), length))


@pytest.mark.parametrize('label', synth.PEM_LABELS)
def test_a_made_block_is_found_whole_by_the_private_key_stage(label: str) -> None:
    block = synth.make_pem_block(random.Random(SEED), label)
    spans = PrivateKeys().detect(block)
    assert [(span.start, span.end) for span in spans] == [(0, len(block))]
    width = 70 if label.startswith('OPENSSH') else 64
    body = block.split('\n')[1:-1]
    assert all(len(line) == width for line in body[:-1])
    assert 0 < len(body[-1]) <= width


def test_a_block_can_be_unterminated_sized_and_use_other_line_breaks() -> None:
    block = synth.make_pem_block(random.Random(SEED), 'EC PRIVATE KEY', size=48, terminated=False, newline='\r\n')
    lines = block.split('\r\n')
    assert len(lines) == 2
    assert lines[0].startswith('-' * 5 + 'BEGIN EC PRIVATE KEY')
    assert len(lines[1]) == 64


def test_a_credential_url_places_its_encoded_password() -> None:
    rng = random.Random(SEED)
    password = synth.make_password(rng, 20)
    url, start, end = synth.make_credential_url(rng, password)
    assert unquote(url[start:end]) == password
    parts = urlsplit(url)
    assert parts.password == url[start:end]
    assert parts.hostname is not None
    assert parts.hostname.split('.')[-2:][0] == 'example'


def test_a_credential_url_places_its_password_as_typed_on_request() -> None:
    password = 'Xy/7?Q#2@k'
    url, start, end = synth.make_credential_url(random.Random(SEED), password, percent_encode=False)
    encoded = synth.make_credential_url(random.Random(SEED), password)

    assert url[start:end] == password
    assert (url[:start], url[end:]) == (encoded.text[: encoded.start], encoded.text[encoded.end :])
    assert encoded.text[encoded.start : encoded.end] != password


def test_a_query_url_places_its_encoded_value() -> None:
    rng = random.Random(SEED)
    url, start, end = synth.make_query_url(rng, 'access_token', 'a b/c&d')
    assert url[start:end] == 'a%20b%2Fc%26d'
    assert url[:start].endswith('&access_token=')
    assert end == len(url)


def test_harmless_urls_hold_no_token_shape() -> None:
    rng = random.Random(SEED)
    for _ in range(50):
        package = synth.make_package_url(rng)
        signed = synth.make_signed_url(rng)
        assert re.search(r'#sha256=[0-9a-f]{64}$', package)
        assert TokenShapes().detect(f'{package} {signed}') == []


def four_classes(value: str) -> bool:
    return (
        any(c.islower() for c in value)
        and any(c.isupper() for c in value)
        and any(c.isdigit() for c in value)
        and any(c in '\\;,&+' for c in value)
    )


def test_link_targets_are_relative_and_end_in_a_long_anchor() -> None:
    rng = random.Random(SEED)
    for _ in range(200):
        for target, suffix in ((synth.make_document_target(rng), '.md'), (synth.make_image_target(rng), '')):
            path, anchor = target.split('#')
            assert '://' not in path and not path.startswith('/')
            assert path.endswith(suffix)
            assert re.fullmatch(r'[a-z]+(?:-[a-z]+){3,7}', anchor)


FILE_NAME = re.compile(
    r'[a-z]+-\d+\.\d+\.\d+-linux-x86_64\.tar\.gz|[a-z]+_\d+\.\d+\.\d+_amd64\.deb|release-notes-\d+\.\d+\.\d+-rc\d\.md'
)
BRANCH = re.compile(r'(?:feature|fix|bugfix|chore)/[a-z]+(?:-[a-z]+)+(?:-v\d)?|release/\d\.\d+')
SOURCE_PATH = re.compile(r'[a-z]+(?:/[a-z]+){1,3}/[a-z]+_[a-z]+(?:_v\d)?(?:\.py|\.go|\.ts|_test\.go|\.spec\.ts)')


def test_long_names_have_their_documented_forms() -> None:
    rng = random.Random(SEED)
    for _ in range(300):
        assert FILE_NAME.fullmatch(synth.make_versioned_file_name(rng))
        assert BRANCH.fullmatch(synth.make_branch_name(rng))
        assert SOURCE_PATH.fullmatch(synth.make_source_path(rng))
        constant = synth.make_constant_name(rng)
        assert re.fullmatch(r'[A-Z0-9_]+', constant)
        assert re.search(r'\d', constant)
        assert re.fullmatch(r'[A-Z]+-\d{2,4}', synth.make_tracker_key(rng))


def test_password_shaped_look_alikes_mix_the_four_character_classes() -> None:
    rng = random.Random(SEED)
    drives = shares = 0
    joins: set[str] = set()
    for _ in range(400):
        path = synth.make_windows_path(rng)
        settings = synth.make_joined_settings(rng)
        version = synth.make_build_version(rng)
        assert all(four_classes(value) and len(value) >= 8 for value in (path, settings, version))
        drives += bool(re.fullmatch(r'[C-G]:\\[A-Za-z0-9\\]+', path))
        shares += bool(re.fullmatch(r'\\\\[A-Za-z]+\\[A-Za-z0-9\\]+', path))
        match = re.fullmatch(r'[a-z]+=\d+([;,&+])[A-Z][A-Za-z]+=\d+', settings)
        assert match is not None
        joins.add(match.group(1))
        assert re.fullmatch(r'[A-Za-z]+=\d+\.\d+\.\d+\+[A-Z][a-z]+\d+', version)
    assert drives + shares == 400
    assert drives and shares
    assert joins == set(';,&+')


def test_template_values_are_the_common_template_forms() -> None:
    rng = random.Random(SEED)
    values = {synth.make_template_value(rng) for _ in range(300)}
    assert {'<password>', '${DB_PASSWORD}', '%DB_PASSWORD%', '{{ db_password }}'} <= values


def test_harmless_look_alikes_hold_no_token_shape() -> None:
    rng = random.Random(SEED)
    makers = (
        synth.make_document_target,
        synth.make_image_target,
        synth.make_versioned_file_name,
        synth.make_branch_name,
        synth.make_source_path,
        synth.make_constant_name,
        synth.make_tracker_key,
        synth.make_windows_path,
        synth.make_joined_settings,
        synth.make_build_version,
        synth.make_template_value,
    )
    text = ' '.join(make(rng) for _ in range(100) for make in makers)
    assert TokenShapes().detect(text) == []
    assert 'D:\\' in text or 'C:\\' in text

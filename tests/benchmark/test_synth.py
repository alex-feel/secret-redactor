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

"""Tests of the `[digests]` table of the naming-word data."""

from pathlib import Path

import pytest

from secret_redactor import ConfigurationError
from secret_redactor.stages import DigestWords
from secret_redactor.stages import NamingWords


def test_the_built_in_digest_words_are_the_lists_of_the_english_file() -> None:
    assert NamingWords.builtin().digests == DigestWords(
        words=frozenset({'checksum', 'commit', 'digest', 'rev', 'revision', 'sha', 'shasum', 'version'}),
        joined=frozenset({'etag', 'md5'}),
        hashed=frozenset({'block', 'commit', 'content', 'data', 'file', 'info', 'transaction', 'tx'}),
        material=frozenset(
            {
                'access',
                'cookie',
                'csrf',
                'email',
                'entropy',
                'hmac',
                'invite',
                'iv',
                'key',
                'login',
                'mnemonic',
                'nonce',
                'otp',
                'private',
                'remember',
                'reset',
                'salt',
                'salted',
                'seed',
                'sig',
                'signature',
                'signing',
                'user',
                'webhook',
            }
        ),
        proof=frozenset({'auth_date'}),
    )


def test_a_toml_file_holds_digest_arrays(tmp_path: Path) -> None:
    path = tmp_path / 'own.toml'
    path.write_text(
        "[digests]\nwords = ['Fingerprint']\njoined = ['crc32']\nhashed = ['tree']\nmaterial = ['pepper']\n"
        "proof = ['signed_at']\n",
        encoding='utf-8',
    )

    assert NamingWords.from_toml(path).digests == DigestWords(
        words=frozenset({'fingerprint'}),
        joined=frozenset({'crc32'}),
        hashed=frozenset({'tree'}),
        material=frozenset({'pepper'}),
        proof=frozenset({'signed_at'}),
    )


@pytest.mark.parametrize(
    'content',
    ["[digests]\nendings = ['sha']\n", "[digests]\nwords = 'sha'\n", '[digests]\nwords = [1]\n'],
    ids=['unknown array', 'not a list', 'not a word'],
)
def test_a_malformed_digest_table_is_a_configuration_error(tmp_path: Path, content: str) -> None:
    path = tmp_path / 'own.toml'
    path.write_text(content, encoding='utf-8')

    with pytest.raises(ConfigurationError):
        NamingWords.from_toml(path)


def test_merged_joins_each_digest_array() -> None:
    first = NamingWords(digests={'words': ['sha'], 'material': ['key']})
    second = NamingWords(digests={'words': ['Fingerprint'], 'proof': ['signed_at']})

    assert first.merged(second).digests == DigestWords(
        words=frozenset({'sha', 'fingerprint'}),
        material=frozenset({'key'}),
        proof=frozenset({'signed_at'}),
    )


def test_sets_with_other_digest_words_are_unequal_and_hash_apart() -> None:
    first = NamingWords(digests={'words': ['sha']})
    second = NamingWords(digests={'words': ['rev']})

    assert first != second
    assert hash(first) != hash(second)
    assert first == NamingWords(digests={'words': ['SHA']})


def test_naming_words_built_without_digests_have_none() -> None:
    assert NamingWords().digests == DigestWords()
    assert repr(NamingWords(digests={'words': ['sha'], 'joined': ['md5']})).endswith(', 2 digest words)')

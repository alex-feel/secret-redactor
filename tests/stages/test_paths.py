"""Tests of the path test that the built-in deterministic stages share."""

import unicodedata
from typing import Literal

import pytest

from secret_redactor.stages._paths import is_bracketed_path
from secret_redactor.stages._paths import is_drive_path_before_line_reference
from secret_redactor.stages._paths import is_path
from secret_redactor.stages._paths import is_relative_file_path
from secret_redactor.stages._paths import is_template_path
from secret_redactor.stages._text import TextView
from secret_redactor.stages._written_forms import builtin_written_forms
from tests.stages import russian

NGUYEN = 'nguy\u1ec5n'
"""A Vietnamese family name whose letter U+1EC5 decomposes into a base letter and two combining marks, written with escapes."""
SLASHED = '/aB3dE5' + 'fG7hJ9kL1mN'
"""A made-up value made only of path characters after `/`, built from parts."""
RANDOM_VALUE = 'Xk3vQ9' + 'pL2mZr8w'
"""A made-up value of letters and digits that is no path, built from parts."""
GEN = '7/K_x3m8' + 'qrtvw.Q'
"""A generated password of path shape: its pieces mix cases and digits, and its extension is one capital."""
GEN_LOW = '7/K_x3m8' + 'qrtvw.q'
"""The same password with a lowercase extension, which its piece of mixed letters and digits still keeps a value."""


@pytest.mark.parametrize(
    'path',
    [
        f'C:\\{russian.USERS}\\{russian.IVAN}\\Downloads\\sa.json',
        f'C:/{russian.USERS}/{russian.IVAN}/db_password.txt',
        f'/home/{russian.IVAN.lower()}/keys/sa.json',
        f'/srv/{russian.DATA}/app',
        f'~/{russian.DATA}-2024/sa.json',
        f'/{russian.PASSWORD.capitalize()}2024',
        '/opt/\u0628\u064a\u0627\u0646\u0627\u062a/\u0661\u0662',
    ],
)
def test_a_path_with_letters_and_digits_of_another_alphabet_fails(path: str) -> None:
    view = TextView(path)

    assert is_path(path, 0, len(path))
    assert not view.is_value_shaped(0, len(path), min_length=1, forms=builtin_written_forms())


@pytest.mark.parametrize('name', [russian.ANDREY, NGUYEN])
@pytest.mark.parametrize('form', ['NFD', 'NFC'])
def test_a_path_whose_letters_are_a_base_letter_and_combining_marks_fails(form: Literal['NFD', 'NFC'], name: str) -> None:
    path = unicodedata.normalize(form, f'/Users/{name}/keys/sa.json')

    assert is_path(path, 0, len(path))


@pytest.mark.parametrize(
    'value',
    [
        f'/home/{russian.IVAN}/my keys/sa.json',
        f'/home/{russian.IVAN}/#keys',
        f'/srv/{russian.DATA}%20app',
        f'/srv/{russian.DATA}\\app',
        f'C:\\{russian.IVAN}:x',
        f'\u0414:\\{russian.IVAN}\\sa.json',
        '/\u0306x',
        'C:\\\u0306x',
        '/x/1\u0306',
        f'{russian.DATA}/sa.json',
    ],
)
def test_a_value_with_another_mark_or_a_drive_letter_of_another_alphabet_is_no_path(value: str) -> None:
    assert not is_path(value, 0, len(value))


@pytest.mark.parametrize(
    'value',
    [
        'C:\\src\\App\\Auth.cs:line',
        f'C:\\src\\App\\Auth.cs:{russian.LINE}',
        'C:\\src\\app\\auth.js:57',
        'C:\\src\\app\\auth.js:57:12',
        'D:/proj/cache.py:88:5',
        f'C:\\{russian.USERS}\\{russian.IVAN}\\app.py:9',
    ],
)
def test_a_drive_path_that_a_line_reference_ends_is_one(value: str) -> None:
    assert not is_path(value, 0, len(value))
    assert is_drive_path_before_line_reference(value, 0, len(value))


def test_the_test_reads_only_the_value_between_its_offsets() -> None:
    text = 'at C:\\src\\app\\auth.js:57 then'
    end = text.index(' then')

    assert is_drive_path_before_line_reference(text, 3, end)
    assert not is_drive_path_before_line_reference(text, 3, end + 1)
    assert not is_drive_path_before_line_reference(text, 2, end)


@pytest.mark.parametrize(
    'value',
    [
        'C:\\src\\app\\auth.js',
        'C:\\app\\app.conf:12:password=abc',
        'C:\\x:y9Z:k2Q',
        'C:\\x\\y.cs:57:12:3',
        'C:\\x\\y.cs:57:',
        'C:\\x\\y.cs:',
        'C:\\x\\y.cs:line57',
        'C:\\x\\y.cs:57a',
        'C:\\x y\\z.cs:57',
        '/srv/app/auth.js:57',
        '\\\\server\\share\\a.cs:57',
        'keys\\a.cs:57',
        f'\u0414:\\{russian.IVAN}\\a.cs:57',
        'C:57',
    ],
)
def test_a_value_that_is_no_drive_path_before_one_line_reference_is_none(value: str) -> None:
    assert not is_drive_path_before_line_reference(value, 0, len(value))


@pytest.mark.parametrize(
    'value',
    [
        '(/home/me/.ssh/id_ed25519):',
        '[~/.ssh/id_rsa].',
        '(C:\\Users\\me\\token.txt)',
        '(C:\\src\\app\\auth.js:57)',
        '[C:\\src\\app\\auth.js:57:12]',
        f'(/home/{russian.IVAN.lower()}/.ssh/id_rsa)',
        '(' + SLASHED + ')',
        '(keys/dev.pem)',
        '[keys/sa.json]',
        '(config\\token.txt).',
        '[k8s/secrets/db-password.yaml]:',
    ],
)
def test_a_value_in_brackets_whose_inside_is_a_path_is_a_bracketed_path(value: str) -> None:
    text = f'the key {value} is read'

    assert is_bracketed_path(text, 8, 8 + len(value))


@pytest.mark.parametrize(
    'value',
    [
        '(\\\\server\\share\\key.txt)',
        '(dir/.env)',
        '[iOS/keys.json]',
        '(' + GEN + ')',
        '((keys/dev.pem))',
        '(keys/dev.pem)x',
        '(letmein)',
        '(' + RANDOM_VALUE + ')',
        '(/u/x9K2mQ+7pL4)',
        '(/etc/app/token.txt',
        '((/etc/app/token.txt))',
        '{/etc/app/token.txt}',
        '(C:\\src\\App\\Auth.cs:line',
    ],
)
def test_a_value_that_is_no_path_in_one_bracket_pair_is_no_bracketed_path(value: str) -> None:
    assert not is_bracketed_path(value, 0, len(value))


@pytest.mark.parametrize(
    'value',
    [
        'keys/sa.json',
        'config\\token.txt',
        'config/keys/server.pem',
        'k8s/secrets/db-password.yaml',
        'i18n/en.json',
        'src/.../app.ts',
        'a/../b.md',
        'config/.env.local',
        'config/secrets.json5',
        'model/weights.h5',
        'arch/x.c',
        'keys/sa.json1',
        'x-y/z_w.md',
        'app-v2/config.yaml',
        '2024/token.txt',
        '_private/key.pem',
        'HTTPServer/cfg.json',
        'AppSettings/Dev.json',
        'TLS/ca.pem',
        'x86_64/build/jwt.key',
        'keys/sa..json',
        'a/b.c.d',
        'keys/sa-1.2.json',
        'keys/...json',
        'a/./b.md',
    ],
)
def test_a_relative_path_to_a_file_whose_parts_are_written_as_words_is_one(value: str) -> None:
    assert is_relative_file_path(value, 0, len(value))


@pytest.mark.parametrize(
    'value', ['hunter2/abc.de', 'Pa55/w0rd.txt', 'q.w/e.rty', 'bluesky/ocean.cat', 'a1b2/c3d4.e5', 'abc123def456/x.md']
)
def test_a_password_built_from_words_around_a_slash_and_a_dotted_ending_reads_as_such_a_path(value: str) -> None:
    """A password of words, or of lowercase letters and digits, around a `/` and a dotted ending reads as a path.

    This is the cost on the secret side: the rules leave such a password to the model.
    """
    assert is_relative_file_path(value, 0, len(value))


def test_alternating_single_capitals_read_as_camel_case() -> None:
    """One capital between lowercase runs passes at any position but the last.

    So a value that alternates single capitals and lowercase letters reads as words.
    """
    value = 'QwErTy/AsDf.gh'

    assert is_relative_file_path(value, 0, len(value))


@pytest.mark.parametrize(
    'value',
    [
        GEN,
        GEN_LOW,
        'dir/.env',
        'iOS/keys.json',
        'macOS/x.json',
        'GraphQL/schema.json',
        'app/userID/key.json',
        'lib/Secrets.R',
        'src/main/resources/token.properties',
        f'{russian.KEY}/sa.json',
        'keys/\u0661.json',
        '.github/token.yml',
        'Xk3vQ9' + '/pL2mZr.qw',
        'keys//sa.json',
        'keys/sa.json/',
        'keys/sa.123',
        'keys/sa.jsonld',
        'keys/sa.JSON',
        'Keys/Sa.Json',
        'keys/sa.js\u00f6n',
        'keys/sa',
        'sa.json',
        '-x/y.md',
        'config/s3cr3ts.json',
        'AbC/x.md',
        'keys/sa json',
        'docs/3rdparty/keys.json',
        '2fa/backup-codes.txt',
        'K8s/Secrets/token.yaml',
        'E2E/tests.json',
        '_/b.md',
        'keys/sa.json.',
        'cl\u00e9s/sa.json',
    ],
)
def test_a_value_that_is_no_relative_path_written_as_words_is_none(value: str) -> None:
    assert not is_relative_file_path(value, 0, len(value))


def test_the_relative_path_test_reads_only_the_value_between_its_offsets() -> None:
    assert is_relative_file_path('see keys/sa.json now', 4, 16)
    assert not is_relative_file_path('x keys/sa.json!', 2, 15)


@pytest.mark.parametrize(
    ('freed', 'kept'),
    [
        pytest.param('_a/b.md', '-a/b.md', id='first character'),
        pytest.param('a/b.md', 'a//b.md', id='doubled separator'),
        pytest.param('keys/sa.json', 'keys/sa.json/', id='trailing separator'),
        pytest.param('arch/x.c', 'arch/x.R', id='one-letter extension'),
        pytest.param('keys/sa.json5', 'keys/sa.jsonld', id='extension length'),
        pytest.param('keys/sa.h5', 'keys/sa.123', id='extension with a letter'),
        pytest.param('TLS/ca.pem', 'iOS/ca.pem', id='capital run in the middle'),
        pytest.param('TLS/ca.pem', 'userID/ca.pem', id='capital run at the end'),
        pytest.param('AppSettings/x.md', 'AbC/x.md', id='single capital at the end'),
        pytest.param('k8s/x.md', 's3cr3ts/x.md', id='numeronym against two digit runs'),
        pytest.param('k8s/x.md', 'K8s/x.md', id='numeronym with a capital'),
        pytest.param('server2/x.md', 'server2X/x.md', id='final digit run'),
        pytest.param('ed25519/x.md', 'ed25519X/x.md', id='final digit run after a numeronym'),
        pytest.param('2024/x.md', '3rdparty/x.md', id='digits before letters'),
        pytest.param('src/.../app.ts', 'src/-.-/app.ts', id='dots-only part'),
        pytest.param('a/b.md', '_/b.md', id='part of marks alone'),
        pytest.param('keys/...json', 'dir/.env', id='stem of dots against an empty stem'),
        pytest.param('keys/sa.json', 'keys/sa.json.', id='ending period'),
        pytest.param('keys/sa.json', 'cl\u00e9s/sa.json', id='letter outside ASCII in a part'),
        pytest.param('keys/sa.json', 'keys/sa.js\u00f6n', id='letter outside ASCII in the extension'),
    ],
)
def test_each_bound_of_the_relative_path_test_holds_on_either_side(freed: str, kept: str) -> None:
    assert is_relative_file_path(freed, 0, len(freed))
    assert not is_relative_file_path(kept, 0, len(kept))


TEMPLATE_PATHS = [
    '/api/{tenantId}/tokens/{tokenId}',
    '/users/{id}/tokens',
    '/v1/{user_id}/keys/{key.id}',
    '/v1/{_x}/a-b',
    '/{id}',
    '/api/{id}/{id2}',
    '/api/{id-x}',
    f'/{russian.DATA}/{{id}}',
    '/api/{tenantId}/',
    '/api//{id}',
    '/api/v1/widgets',
]
"""POSIX paths whose segments are path segments or whole template parameters in braces."""


@pytest.mark.parametrize('path', TEMPLATE_PATHS)
def test_a_path_whose_segments_are_path_segments_or_templates_is_a_template_path(path: str) -> None:
    assert is_template_path(path, 0, len(path))


@pytest.mark.parametrize('path', TEMPLATE_PATHS)
def test_a_template_path_is_read_only_between_its_offsets(path: str) -> None:
    text = f'GET {path} now'

    assert is_template_path(text, 4, 4 + len(path))


@pytest.mark.parametrize(
    'value',
    [
        '/api/{}/x',
        '/api/{1id}/x',
        '/api/{id:int}/x',
        '/api/{*path}',
        '/api/{ id }/x',
        f'/api/{{{russian.DATA}}}/x',
        '/api/v{version}/x',
        '/api/{id}.json',
        '/api/{{id}}',
        '/api/{id}}',
        '/api/{id}?limit=10',
        '/api/{id}#frag',
        '/api/{id}/items?limit=10',
        '/api/{id}/%41',
        '/api/{id}/a:b',
        'C:/data/{id}',
        './api/{id}',
        '~/{id}',
        'api/{id}',
        '',
    ],
)
def test_a_value_that_is_no_template_path_is_none(value: str) -> None:
    assert not is_template_path(value, 0, len(value))


@pytest.mark.parametrize(
    ('taken', 'rejected'),
    [
        ('/api/{id}', '/api/{1d}'),
        ('/api/{_id}', '/api/{1id}'),
        ('/api/{a1_b.c-d}', '/api/{a1:b}'),
        ('/api/{a1_b.c-d}', '/api/{a1*b}'),
        ('/api/{ida}', f'/api/{{id{russian.DATA}}}'),
        ('/api/{id}', '/api/v{id}'),
        ('/api/{id}', '/api/{id}v'),
    ],
    ids=[
        'letter first against a digit first',
        'underscore first against a digit first',
        'later letters, digits and marks against a colon',
        'later letters, digits and marks against an asterisk',
        'ASCII letters against letters of another alphabet',
        'whole segment against a template after other characters',
        'whole segment against a template before other characters',
    ],
)
def test_each_bound_of_a_template_segment_takes_one_side_and_rejects_the_other(taken: str, rejected: str) -> None:
    assert is_template_path(taken, 0, len(taken))
    assert not is_template_path(rejected, 0, len(rejected))

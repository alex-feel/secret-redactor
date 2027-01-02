"""Tests of the entropy stage on a path that holds a content address or one odd lowercase part.

A path of plain parts and runs of lowercase hexadecimal digits is left where it names where it starts or what it is:
it opens with `/`, `\\`, `~`, `.` or a drive, ends in an extension, or is a reference pinned to a commit. A path
whose one odd part is lowercase letters and digits shorter than the stage's `min_length` is left too. Neither form
reaches a value read as a container image reference. Every hex run and odd part is made up at run time.
"""

import functools
import gc
import hashlib
import random
import time
from collections.abc import Callable

import pytest

from secret_redactor import Kind
from secret_redactor.stages import DEFAULT_ENDPOINT_SUFFIXES
from secret_redactor.stages import Entropy
from secret_redactor.stages._allowlist_regions import whole_values
from secret_redactor.stages._endpoint_suffixes import endpoint_pattern
from secret_redactor.stages._entropy_shapes import UuidJoinBounds
from secret_redactor.stages._text import TextView
from tests.stages.test_entropy_image_references import LETTERS_26

H32 = hashlib.md5(b'ep made-up 32').hexdigest()
H40 = hashlib.sha1(b'ep made-up 40').hexdigest()
H56 = hashlib.sha224(b'ep made-up 56').hexdigest()
H64 = hashlib.sha256(b'ep made-up 64').hexdigest()
H38 = hashlib.sha1(b'ep made-up 38').hexdigest()[:38]
H12 = H32[:12]
H8 = '0a' + hashlib.md5(b'ep made-up 8').hexdigest()[:6]
"""A hex run of eight digits that opens with a digit."""
K8S_QUIET = hashlib.md5(b'ep made-up quiet 32').hexdigest()
"""A hex run whose route piece `k8s/<run>` stays below the stage's floors."""
UUID = '7f8ab19d-d5b6-4c5b-9517-51c6a3c01d10'
L34 = LETTERS_26
"""A single identifier part of 26 letters and 8 digits."""


def odd_part(length: int) -> str:
    """Return a lowercase part of letters and digits that is no identifier part and no hex run.

    Returns:
        The part, `q7x` and a seeded run of letters past `f` and digits.
    """
    rng = random.Random(f'ep odd {length}')
    return 'q7x' + ''.join(rng.choice('ghjkmnpqrstuvwxyz0123456789') for _ in range(length - 3))


R8, R9, R19, R20, R31, R32 = (odd_part(length) for length in (8, 9, 19, 20, 31, 32))


def found(text: str, stage: Entropy | None = None) -> list[str]:
    spans = (stage or Entropy()).detect(text)
    assert all(span.kind == Kind.SECRET for span in spans)
    return [text[span.start : span.end] for span in spans]


LEFT = [
    f'cache C:\\Users\\runner\\AppData\\Local\\Temp\\{H32}\\out here',
    f'built ./dist/cache/{H56}/bundle today',
    f'rm -rf ~/.cache/bazel/_bazel_dev/{H32}/execroot/app',
    f'layer /srv/blobs/sha256/{H64}/data now',
    f'loaded caches/modules-2/files-2.1/com.example/{H40}/widget-core.jar ok',
    f'      - uses: actions/checkout@{H40}',
    f'    uses: octo-org/shared-flows/.github/workflows/build.yml@{H40}',
    f'see ./cache/{H32}/resourceGroups/out now',
    f'see /srv/{H32}/objects/{H40}/out now',
    'see config/crd/bases/payments.example.org_v1beta1_paymentrequests now',
    f'restore vault/backups/{R8}/payments-db.sql.gz now',
    f'restore vault/backups/{R9}/payments-db.sql.gz now',
    f'restore vault/backups/{R31}/payments-db.sql.gz now',
    f'restore vault/backups/{R31}/payments-db now',
    f'see ~/go/pkg/mod/github.com/{R9}/widget/internal now',
    f'Fetch https://cdn.example.com/static/blobs/{H64}/app.js first.',
    f'api_key=/srv/keys/{H40}/value',
    f'the token is /srv/cache/{H32}/out',
    f'cache_dir: /srv/cache/{H32}/out',
    f'[layer](/srv/blobs/{H64}/data)',
    f'[/srv/blobs/{H64}/data](/srv/blobs/{H64}/data)',
    f'See /srv/blobs/{H64}/data.',
    'see deploy/k8s-suites/smoke-run-nightly-release-builds now',
    'see deploy/e2e-suites/smoke-run-nightly-release-builds.yaml now',
    'see ./deploy/e2e-suites/smoke-run-nightly-release-builds now',
    f'see .git/objects/0a/{H38} now',
    f'call /api/keys/{H40}/revoke now',
    f'see /var/cache/app/{H40}/data.bin now',
    f'CACHE_DIR=/srv/cache/{H32}/out',
    f'uses:actions/checkout@{H40}',
    f'api_key: /srv/keys/{H40}/value',
    f'uses: "actions/checkout@{H40}"',
    f'Pin actions/checkout@{H40}.',
    f'see deploy/{R9}/worker-builds-to-preview.json:12:5 now',
    f'see deploy/{R9}/worker-builds-to-preview.json:12 now',
    f'see /srv/app/{H40}/x/{R9} now',
    f'see /srv/app/{H40}/x/{R20} now',
    f'see /srv/app/{H40}/x/{R31} now',
    f'see /srv/app/{H40}/x/{R32} now',
    f'see /Users/dev/Library/Caches/widget/{H40} now',
    f'see \\\\files01\\builds\\{H40}\\out now',
    f'see \\builds\\cache\\{H40}\\out now',
    f'see ~\\cache\\builds\\{H40}\\out now',
    f'uses: octo.org/shared_flows-2/build@{H40}',
    f'      - uses: actions/checkout@{H40} # v4.1.1',
    f'      - uses: "actions/checkout@{H40}" # v4.1.1',
    f'| actions/checkout@{H40} | v4.1.1 |',
    f'see vault/backups/{R31} now',
    f'see vault/backups/{H8}/qZxWvBnMkLpQ.sql.gz now',
    f'see vault/backups/{H8}/resourceGroups.sql.gz now',
    f'see /oauth/callback?code=vault/backups/{R20}/payments-db now',
    f'see /oauth/callback?code=vault/backups/{R31}/payments-db now',
    f'see /oauth/callback?state=vault/backups/{R20}/payments-db now',
    'see deploy/e2e-2fa-suites/smoke-run-nightly-release-builds.yaml now',
    'see deploy/k8s-e2e-suites/smoke-run-nightly-release-builds.yaml now',
    f'cache_dir: /srv/cache/{H32}/out is stale',
    f'cache_dir = /srv/cache/{H32}/out',
    f'"cacheDir": "/srv/cache/{H32}/out",',
    f'[notes]: vault/backups/{R20}/payments-db.sql.gz',
    f'backup: vault/backups/{R20}/payments-db.sql.gz',
    f'restore vault/backups/{R20}/payments-db.sql.gz now',
    f'see /srv/k8s/{K8S_QUIET}/out now',
]
"""Lines the rule stages leave as written: the content-addressed and short-part forms and their surroundings."""


@pytest.mark.parametrize('text', LEFT)
def test_a_path_of_the_content_address_or_short_part_forms_is_left(text: str) -> None:
    assert found(text) == []


REPORTED = [
    (f'pin octo-org/widget-action@{H40[:39]} now', f'octo-org/widget-action@{H40[:39]}'),
    (f'pin octo-org/widget-action@{H40}0 now', f'octo-org/widget-action@{H40}0'),
    (f'pin octo-org/widget-action@{H40.upper()} now', f'octo-org/widget-action@{H40.upper()}'),
    (f'pin widget-action@{H40} now', f'widget-action@{H40}'),
    (f'pin octo-org//widget-action@{H40} now', f'octo-org//widget-action@{H40}'),
    (f'See orders/objects/{H40} for the record.', f'orders/objects/{H40}'),
    (f'call api/keys/{H40}/revoke now', f'api/keys/{H40}/revoke'),
    (f'see ./cache/{H32}/qZxWvBnMkLpQ/out now', f'./cache/{H32}/qZxWvBnMkLpQ/out'),
    (f'see /srv/{UUID}/{H32}/out now', f'{UUID}/{H32}'),
    (f'see /srv/k8s/{H32}/out now', f'k8s/{H32}'),
    ('see deploy/k8s/overlays/v1beta1/payments-service now', 'deploy/k8s/overlays/v1beta1/payments-service'),
    (f'restore vault/backups/{R32}/payments-db.sql.gz now', f'vault/backups/{R32}/payments-db.sql.gz'),
    (f'restore vault/backups/{R32}/payments-db now', f'vault/backups/{R32}/payments-db'),
    ('see src/main/java/org/example/OAuth2Client/Handler now', 'src/main/java/org/example/OAuth2Client/Handler'),
    ('see deploy/e2e-suites/smoke-run-nightly-release-builds now', 'deploy/e2e-suites/smoke-run-nightly-release-builds'),
    ('see deploy/0a1b-suites/smoke-run-nightly-release-builds now', 'deploy/0a1b-suites/smoke-run-nightly-release-builds'),
    (f'see ./srv/{UUID}/{H32}/out now', f'./srv/{UUID}/{H32}/out'),
    (f'see C:\\srv\\{UUID}\\{H32}\\out now', f'\\srv\\{UUID}\\{H32}\\out'),
    (f'see <./dist/cache/{H32}/bundle> now', f'<./dist/cache/{H32}/bundle>'),
    (f'see {{./dist/cache/{H32}/bundle}} now', f'{{./dist/cache/{H32}/bundle}}'),
    (f'see backups/{R31} now', f'backups/{R31}'),
    (f'see ./vault/backups/{H8}/qZxWvBnMkLpQ/out now', f'./vault/backups/{H8}/qZxWvBnMkLpQ/out'),
    (
        'see deploy/k8s-i18n-suites/smoke-run-nightly-release-builds.yaml now',
        'deploy/k8s-i18n-suites/smoke-run-nightly-release-builds.yaml',
    ),
    (
        'see deploy/K8s-suites/smoke-run-nightly-release-builds-to-prod.yaml now',
        'deploy/K8s-suites/smoke-run-nightly-release-builds-to-prod.yaml',
    ),
]
"""Lines the entropy stage still reports, with what it reports: the bounds of both path forms."""


@pytest.mark.parametrize(('text', 'value'), REPORTED)
def test_a_path_outside_the_bounds_of_both_forms_is_still_reported(text: str, value: str) -> None:
    assert found(text) == [value]


def test_the_odd_part_is_bounded_by_the_stages_min_length() -> None:
    def backup(part: str) -> str:
        return f'restore vault/backups/{part}/payments-db.sql.gz now'

    assert found(backup(R20), Entropy(min_length=20)) == [f'vault/backups/{R20}/payments-db.sql.gz']
    assert found(backup(R19), Entropy(min_length=20)) == []
    assert found(backup(R31)) == []
    assert found(backup(R32)) == [f'vault/backups/{R32}/payments-db.sql.gz']


def test_the_word_test_uses_the_stages_settings() -> None:
    text = f'see ./cache/{H32}/qZxWvBnMkLpQ/out now'

    assert found(text) == [f'./cache/{H32}/qZxWvBnMkLpQ/out']
    assert found(text, Entropy(uuid_joined_min_mean_word_length=0)) == []


@pytest.mark.parametrize(
    'text',
    [
        f'pull registry.example.com/{R9}/{L34}/app:v1.beta now',
        f'pull registry.example.com/{H12}/{L34}/app:v1.beta now',
        f'pull registry.example.com/{R8}/{L34}/app:v1.beta now',
    ],
    ids=['odd part of 9', 'hex part of 12', 'odd part of 8'],
)
def test_an_image_reference_is_judged_by_the_image_reading_and_not_by_a_path_form(text: str) -> None:
    assert found(text) == [L34]


MEGABYTE = 1_000_000
SLOWDOWN = 5
"""How many times longer a megabyte of these values may take than a megabyte of plain identifier paths."""


def megabyte_of_lines(template: Callable[[random.Random], str]) -> str:
    rng = random.Random('content address megabyte')
    lines: list[str] = []
    size = 0
    while size < MEGABYTE:
        line = template(rng)
        lines.append(line)
        size += len(line) + 1
    return '\n'.join(lines)


def hex_run(rng: random.Random, length: int) -> str:
    return hashlib.sha256(rng.randbytes(16)).hexdigest()[:length]


def odd_run(rng: random.Random, length: int) -> str:
    return 'q7x' + ''.join(rng.choice('ghjkmnpqrstuvwxyz0123456789') for _ in range(length - 3))


INPUTS: dict[str, Callable[[], str]] = {
    'plain identifier paths': lambda: megabyte_of_lines(
        lambda rng: f'built ./dist/cache/build{rng.randrange(10**6)}/bundle and rm ~/.cache/bazel/out/execroot/app'
    ),
    'opened hex paths': lambda: megabyte_of_lines(
        lambda rng: (
            f'built ./dist/cache/{hex_run(rng, 56)}/bundle and rm ~/.cache/bazel/_bazel_dev/{hex_run(rng, 32)}/execroot/app'
        )
    ),
    'pinned references': lambda: megabyte_of_lines(lambda rng: f'      - uses: actions/checkout@{hex_run(rng, 40)}'),
    'home paths': lambda: megabyte_of_lines(
        lambda rng: f'see ~/go/pkg/mod/github.com/q7x{hex_run(rng, 6)}k/widget/internal/{hex_run(rng, 32)}/x.go'
    ),
    'hex parts in one token': lambda: 'x/0a1b2c3d4e5f6a7b8c9d/' * (MEGABYTE // 23),
    'paths with a glued line reference': lambda: megabyte_of_lines(
        lambda rng: (
            f'    at render (static/js/main.{hex_run(rng, 16)}.chunk.js:1:{rng.randrange(10**5)}) and'
            f' dist/cache/{hex_run(rng, 40)}/bundle.js:{rng.randrange(100)}-{rng.randrange(100, 200)}'
        )
    ),
    'image references with a random tag': lambda: megabyte_of_lines(
        lambda rng: f'pull registry.example.com/team/worker-api:{odd_run(rng, 20)} now'
    ),
    'image references with a short odd part': lambda: megabyte_of_lines(
        lambda rng: f'pull registry.example.com/team/{odd_run(rng, 8)}/worker-api:v1.beta now'
    ),
    'one reference with many parts': lambda: 'q7x4k2/' + 'alpha/' * (MEGABYTE // 6) + 'app:latest',
    'long part of 100,001 characters': lambda: './srv/' + '0a' * 50_000 + 'g/out',
    'long part of a megabyte': lambda: './srv/' + '0a' * (MEGABYTE // 2) + 'g/out',
}


@functools.cache
def text_of(name: str) -> str:
    return INPUTS[name]()


def fewest_seconds(read: Callable[[str], object], text: str) -> float:
    """Return the fewest seconds of three readings of a text, each right after a collection, so a pause does not count."""
    timings = []
    for _ in range(3):
        gc.collect()
        started = time.perf_counter()
        read(text)
        timings.append(time.perf_counter() - started)
    return min(timings)


ENTROPY = Entropy()


@pytest.mark.parametrize(
    'name',
    [
        'opened hex paths',
        'pinned references',
        'home paths',
        'hex parts in one token',
        'paths with a glued line reference',
        'image references with a random tag',
        'image references with a short odd part',
        'one reference with many parts',
        'long part of 100,001 characters',
        'long part of a megabyte',
    ],
)
def test_the_entropy_stage_reads_a_megabyte_of_these_values_about_as_fast_as_plain_paths(name: str) -> None:
    plain = fewest_seconds(ENTROPY.detect, text_of('plain identifier paths'))

    assert fewest_seconds(ENTROPY.detect, text_of(name)) < SLOWDOWN * plain


def read_whole_values(text: str) -> object:
    return list(
        whole_values(TextView(text), UuidJoinBounds(), endpoint_pattern(DEFAULT_ENDPOINT_SUFFIXES), Entropy().min_length)
    )


@pytest.mark.parametrize('name', ['long part of 100,001 characters', 'long part of a megabyte'])
def test_the_allowlist_reads_a_long_part_of_a_hashed_path_about_as_fast_as_plain_paths(name: str) -> None:
    plain = fewest_seconds(read_whole_values, text_of('plain identifier paths'))

    assert fewest_seconds(read_whole_values, text_of(name)) < SLOWDOWN * plain

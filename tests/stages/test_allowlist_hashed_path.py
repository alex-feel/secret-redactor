"""Tests of the allowlist mark on a path that the entropy rule leaves because of a content address it holds."""

import functools
import random
import time
import uuid
from collections.abc import Callable

import pytest

from secret_redactor.stages import DEFAULT_ENDPOINT_SUFFIXES
from secret_redactor.stages import Entropy
from secret_redactor.stages._allowlist_regions import whole_values
from secret_redactor.stages._endpoint_suffixes import endpoint_pattern
from secret_redactor.stages._entropy_shapes import UuidJoinBounds
from secret_redactor.stages._text import TextView
from tests.stages.allowlist_marks import marked
from tests.stages.test_entropy_content_addresses import H8
from tests.stages.test_entropy_content_addresses import H12
from tests.stages.test_entropy_content_addresses import H32
from tests.stages.test_entropy_content_addresses import H38
from tests.stages.test_entropy_content_addresses import H40
from tests.stages.test_entropy_content_addresses import H56
from tests.stages.test_entropy_content_addresses import H64
from tests.stages.test_entropy_content_addresses import K8S_QUIET
from tests.stages.test_entropy_content_addresses import R8
from tests.stages.test_entropy_content_addresses import R9
from tests.stages.test_entropy_content_addresses import R20
from tests.stages.test_entropy_content_addresses import R31
from tests.stages.test_entropy_content_addresses import R32
from tests.stages.test_entropy_content_addresses import UUID
from tests.stages.test_entropy_line_references import H16

KIND = 'hashed path'

MARKS = [
    (
        f'cache C:\\Users\\runner\\AppData\\Local\\Temp\\{H32}\\out here',
        [f'C:\\Users\\runner\\AppData\\Local\\Temp\\{H32}\\out'],
    ),
    (f'built ./dist/cache/{H56}/bundle today', [f'./dist/cache/{H56}/bundle']),
    (f'rm -rf ~/.cache/bazel/_bazel_dev/{H32}/execroot/app', [f'~/.cache/bazel/_bazel_dev/{H32}/execroot/app']),
    (f'layer /srv/blobs/sha256/{H64}/data now', [f'/srv/blobs/sha256/{H64}/data']),
    (
        f'loaded caches/modules-2/files-2.1/com.example/{H40}/widget-core.jar ok',
        [f'caches/modules-2/files-2.1/com.example/{H40}/widget-core.jar'],
    ),
    (f'      - uses: actions/checkout@{H40}', [f'actions/checkout@{H40}']),
    (
        f'    uses: octo-org/shared-flows/.github/workflows/build.yml@{H40}',
        [f'octo-org/shared-flows/.github/workflows/build.yml@{H40}'],
    ),
    (f'pin octo-org/widget-action@{H40[:39]} now', []),
    (f'pin octo-org/widget-action@{H40}0 now', []),
    (f'pin octo-org/widget-action@{H40.upper()} now', []),
    (f'pin widget-action@{H40} now', []),
    (f'See orders/objects/{H40} for the record.', []),
    (f'call api/keys/{H40}/revoke now', []),
    (f'see ./cache/{H32}/qZxWvBnMkLpQ/out now', []),
    (f'see ./cache/{H32}/resourceGroups/out now', [f'./cache/{H32}/resourceGroups/out']),
    (f'see /srv/{UUID}/{H32}/out now', []),
    (f'see /srv/{H32}/objects/{H40}/out now', [f'/srv/{H32}/objects/{H40}/out']),
    (f'see /srv/k8s/{H32}/out now', ['/srv/', '/out']),
    (f'see /srv/k8s/{K8S_QUIET}/out now', [f'/srv/k8s/{K8S_QUIET}/out']),
    ('see config/crd/bases/payments.example.org_v1beta1_paymentrequests now', []),
    ('see deploy/k8s/overlays/v1beta1/payments-service now', []),
    (f'restore vault/backups/{R8}/payments-db.sql.gz now', []),
    (f'restore vault/backups/{R9}/payments-db.sql.gz now', []),
    (f'restore vault/backups/{R31}/payments-db.sql.gz now', []),
    (f'restore vault/backups/{R31}/payments-db now', []),
    (f'restore vault/backups/{R32}/payments-db now', []),
    (f'see ~/go/pkg/mod/github.com/{R9}/widget/internal now', []),
    ('see src/main/java/org/example/OAuth2Client/Handler now', []),
    (f'Fetch https://cdn.example.com/static/blobs/{H64}/app.js first.', []),
    (f'api_key=/srv/keys/{H40}/value', []),
    (f'the token is /srv/cache/{H32}/out', [f'/srv/cache/{H32}/out']),
    (f'cache_dir: /srv/cache/{H32}/out', [f'/srv/cache/{H32}/out']),
    (f'[layer](/srv/blobs/{H64}/data)', []),
    (f'[/srv/blobs/{H64}/data](/srv/blobs/{H64}/data)', [f'/srv/blobs/{H64}/data']),
    (f'See /srv/blobs/{H64}/data.', [f'/srv/blobs/{H64}/data']),
    ('see deploy/e2e-suites/smoke-run-nightly-release-builds now', []),
    ('see deploy/k8s-suites/smoke-run-nightly-release-builds now', []),
    (
        'see deploy/e2e-suites/smoke-run-nightly-release-builds.yaml now',
        ['deploy/e2e-suites/smoke-run-nightly-release-builds.yaml'],
    ),
    ('see ./deploy/e2e-suites/smoke-run-nightly-release-builds now', ['./deploy/e2e-suites/smoke-run-nightly-release-builds']),
    (f'see .git/objects/0a/{H38} now', [f'.git/objects/0a/{H38}']),
    (f'call /api/keys/{H40}/revoke now', [f'/api/keys/{H40}/revoke']),
    (f'see /var/cache/app/{H40}/data.bin now', [f'/var/cache/app/{H40}/data.bin']),
    (f'CACHE_DIR=/srv/cache/{H32}/out', []),
    (f'uses:actions/checkout@{H40}', []),
    (f'path:/srv/cache/{H32}/out', []),
    (f'path:/srv/cache/{H32}/data.json', [f'path:/srv/cache/{H32}/data.json']),
    (f'path=/srv/cache/{H32}/data.json', []),
    (f'api_key: /srv/keys/{H40}/value', []),
    (f'uses: "actions/checkout@{H40}"', [f'actions/checkout@{H40}']),
    (f'Pin actions/checkout@{H40}.', [f'actions/checkout@{H40}']),
    (f'see ./srv/{UUID}/{H32}/out now', []),
    (f'see C:\\srv\\{UUID}\\{H32}\\out now', []),
    (f'pin octo-org//widget-action@{H40} now', []),
    (f'see <./dist/cache/{H32}/bundle> now', []),
    (f'see deploy/{R9}/worker-builds-to-preview.json:12:5 now', []),
    (f'see deploy/{R9}/worker-builds-to-preview.json:12 now', []),
    (f'see /srv/app/{H40}/x/{R9} now', [f'/srv/app/{H40}/x/{R9}']),
    (f'see /srv/app/{H40}/x/{R20} now', [f'/srv/app/{H40}/x/{R20}']),
    (f'see /srv/app/{H40}/x/{R31} now', [f'/srv/app/{H40}/x/{R31}']),
    (f'see /srv/app/{H40}/x/{R32} now', []),
    (f'see /Users/dev/Library/Caches/widget/{H40} now', [f'/Users/dev/Library/Caches/widget/{H40}']),
    (f'see \\\\files01\\builds\\{H40}\\out now', [f'\\\\files01\\builds\\{H40}\\out']),
    (f'see \\builds\\cache\\{H40}\\out now', [f'\\builds\\cache\\{H40}\\out']),
    (f'see ~\\cache\\builds\\{H40}\\out now', [f'~\\cache\\builds\\{H40}\\out']),
    (f'uses: octo.org/shared_flows-2/build@{H40}', [f'octo.org/shared_flows-2/build@{H40}']),
    (f'      - uses: actions/checkout@{H40} # v4.1.1', [f'actions/checkout@{H40}']),
    (f'      - uses: "actions/checkout@{H40}" # v4.1.1', [f'actions/checkout@{H40}']),
    (f'| actions/checkout@{H40} | v4.1.1 |', [f'actions/checkout@{H40}']),
    (f'see backups/{R31} now', []),
    (f'see vault/backups/{R31} now', []),
    (f'see vault/backups/{H8}/qZxWvBnMkLpQ.sql.gz now', []),
    (f'see vault/backups/{H8}/resourceGroups.sql.gz now', [f'vault/backups/{H8}/resourceGroups.sql.gz']),
    (f'see ./vault/backups/{H8}/qZxWvBnMkLpQ/out now', []),
    (f'see /oauth/callback?code=vault/backups/{R20}/payments-db now', []),
    (
        'see deploy/e2e-2fa-suites/smoke-run-nightly-release-builds.yaml now',
        ['deploy/e2e-2fa-suites/smoke-run-nightly-release-builds.yaml'],
    ),
    (
        'see deploy/k8s-e2e-suites/smoke-run-nightly-release-builds.yaml now',
        ['deploy/k8s-e2e-suites/smoke-run-nightly-release-builds.yaml'],
    ),
    ('see deploy/k8s-i18n-suites/smoke-run-nightly-release-builds.yaml now', []),
    ('see deploy/K8s-suites/smoke-run-nightly-release-builds-to-prod.yaml now', []),
    (f'cache_dir: /srv/cache/{H32}/out is stale', [f'/srv/cache/{H32}/out']),
    (f'cache_dir = /srv/cache/{H32}/out', [f'/srv/cache/{H32}/out']),
    (f'"cacheDir": "/srv/cache/{H32}/out",', [f'/srv/cache/{H32}/out']),
    (f'[layer]: /srv/blobs/{H64}/data', []),
    (f'[notes]: vault/backups/{R20}/payments-db.sql.gz', []),
    (f'backup: vault/backups/{R20}/payments-db.sql.gz', []),
    (f'restore vault/backups/{R20}/payments-db.sql.gz now', []),
    (f'pull registry.example.com/team/{H12}/app:v1.beta now', []),
    (f'pull c:5000/team/{H12}/app:v1.2.3 now', []),
    (f'see static/js/main.{H16}.chunk.js now', [f'static/js/main.{H16}.chunk.js']),
    (f'see static/js/main.{H16}.chunk.js:1:20345 now', []),
    (f'see ./static/js/main.{H16}.chunk.js:1:20345 now', [f'./static/js/main.{H16}.chunk.js:1:20345']),
    (f'see dist/cache/{H40}/bundle.js now', [f'dist/cache/{H40}/bundle.js']),
    (f'see dist/cache/{H40}/bundle.js:58-67 now', []),
    (f'see vault/backups/{H8}/qZxWvBnMkLpQ.sql.gz:12:5 now', []),
]


@pytest.mark.parametrize(('text', 'expected'), MARKS)
def test_a_path_of_the_hex_forms_is_marked_where_it_is_a_token_piece_of_its_own(text: str, expected: list[str]) -> None:
    assert [value for value, kind in marked(text) if kind == KIND] == expected


@pytest.mark.parametrize(
    ('text', 'target'),
    [
        (f'[layer]: /srv/blobs/{H64}/data', f'/srv/blobs/{H64}/data'),
        (f'[notes]: vault/backups/{R20}/payments-db.sql.gz', f'vault/backups/{R20}/payments-db.sql.gz'),
        (f'[layer](/srv/blobs/{H64}/data)', f'/srv/blobs/{H64}/data'),
    ],
    ids=['definition target, hex form', 'definition target, short-part form', 'inline link target'],
)
def test_a_link_target_keeps_its_own_mark(text: str, target: str) -> None:
    assert marked(text) == [(target, 'link target')]


def test_a_hex_path_in_a_url_keeps_the_url_reading() -> None:
    text = f'Fetch https://cdn.example.com/static/blobs/{H64}/app.js first.'

    assert {kind for _, kind in marked(text)} == {'url part'}


def test_a_piece_that_ends_in_a_url_is_left_to_the_url_reading() -> None:
    text = f'see x/https://cdn.example.com/blobs/{H64}/app.js now'

    assert [value for value, kind in marked(text) if kind == KIND] == []


MEGABYTE = 1_000_000
SLOWDOWN = 5
"""How many times longer the reading of hashed-path lines may take than the reading of uuid-path lines."""


@functools.cache
def megabyte(name: str) -> TextView:
    rng = random.Random(f'hashed path megabyte:{name}')
    lines: list[str] = []
    size = 0
    while size < MEGABYTE:
        if name == 'uuid paths':
            line = f'saved to uploads/{uuid.UUID(int=rng.getrandbits(128))}.png'
        else:
            layer, commit = rng.getrandbits(256), rng.getrandbits(160)
            line = f'layer /var/lib/docker/overlay2/{layer:064x}/merged and actions/checkout@{commit:040x}'
        lines.append(line)
        size += len(line) + 1
    return TextView('\n'.join(lines))


def fewest_seconds(read: Callable[[TextView], object], view: TextView) -> float:
    """Return the fewest seconds of three readings of a view, so a pause of the machine does not count."""
    timings = []
    for _ in range(3):
        started = time.perf_counter()
        read(view)
        timings.append(time.perf_counter() - started)
    return min(timings)


def read_whole_values(view: TextView) -> object:
    return list(whole_values(view, UuidJoinBounds(), endpoint_pattern(DEFAULT_ENDPOINT_SUFFIXES), Entropy().min_length))


def test_the_reading_of_hashed_path_lines_takes_about_as_long_as_of_uuid_path_lines() -> None:
    plain = fewest_seconds(read_whole_values, megabyte('uuid paths'))

    assert fewest_seconds(read_whole_values, megabyte('hashed paths')) < SLOWDOWN * plain

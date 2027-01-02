"""Acceptance tests of content-addressed paths and commit-pinned references, through the public API.

A build log writes a Docker layer path, a Bazel output base, a Gradle cache file, a Windows temporary folder, a
workflow step pinned to a commit and a path with one odd version part: the rules leave each as written, and a model
finding on the hex run of such a path is cut by the allowlist. A stack trace writes bundled files with a line
reference glued to them: the rules leave those as written too. A bare hex path, a random word part beside a hex run, a
pinned form of 39 digits, a bare path with a short hex part and a path with two odd parts stay replaced. Every hex run
is made up at run time.
"""

import hashlib
from pathlib import Path

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage

H32 = hashlib.md5(b'ep acceptance 32').hexdigest()
H40 = hashlib.sha1(b'ep acceptance 40').hexdigest()
H64 = hashlib.sha256(b'ep acceptance 64').hexdigest()
H16 = hashlib.md5(b'ep acceptance 16').hexdigest()[:16]
H16_VENDORS = hashlib.md5(b'ep acceptance vendors 16').hexdigest()[:16]

EXCERPT = '\n'.join(
    [
        f'Step 4/9 : layer /var/lib/docker/overlay2/{H64}/merged is reused',
        f'INFO: output base ~/.cache/bazel/_bazel_dev/{H32}/execroot/app',
        f'Loaded caches/modules-2/files-2.1/com.example/{H40}/widget-core.jar from the cache.',
        f'Cleaning C:\\Users\\runner\\AppData\\Local\\Temp\\{H32}\\out before the run',
        f'      - uses: actions/checkout@{H40}',
        f'    uses: octo-org/shared-flows/.github/workflows/build.yml@{H40}',
        'see config/crd/bases/payments.example.org_v1beta1_paymentrequests for the schema',
    ]
)
"""A made-up build log excerpt of content-addressed paths, pinned references and a path with one odd version part."""


STACK_TRACE = '\n'.join(
    [
        "TypeError: Cannot read properties of undefined (reading 'map')",
        f'    at render (static/js/main.{H16}.chunk.js:1:20345)',
        f'    at commitRoot (static/js/vendors.{H16_VENDORS}.chunk.js:2:118044)',
        f'    at flush (src\\Components\\main.{H16}.chunk.js:12)',
        'ERROR in deploy/e2e-suites/smoke-run-nightly-release-builds.yaml:1:20345',
        f'Cached dist/cache/{H40}/bundle.js:58-67 from the last build.',
    ]
)
"""A made-up stack trace and build log of bundled and cached files with a line reference glued to each."""


def redact(redactor: Redactor, text: str) -> str:
    """Return the redacted text, after asserting that a second call gives it back unchanged."""
    redacted = redactor.redact(text)
    assert redactor.redact(redacted) == redacted
    return redacted


def test_the_rules_leave_a_build_log_of_content_addressed_paths_as_written() -> None:
    assert Redactor(default_rules()).redact_with_findings(EXCERPT).findings == ()
    assert redact(Redactor(default_rules()), EXCERPT) == EXCERPT


def test_the_rules_leave_a_stack_trace_of_bundled_files_with_line_references_as_written() -> None:
    assert Redactor(default_rules()).redact_with_findings(STACK_TRACE).findings == ()
    assert redact(Redactor(default_rules()), STACK_TRACE) == STACK_TRACE


@pytest.mark.parametrize(
    ('text', 'expected'),
    [
        (f'See orders/objects/{H40} for the record.', 'See [redacted secret 1] for the record.'),
        (f'call api/keys/{H40}/revoke now', 'call [redacted secret 1] now'),
        (f'see ./cache/{H32}/qZxWvBnMkLpQ/out now', 'see [redacted secret 1] now'),
        (f'pin octo-org/widget-action@{H40[:39]} now', 'pin [redacted secret 1] now'),
        ('see deploy/e2e-suites/smoke-run-nightly-release-builds now', 'see [redacted secret 1] now'),
        ('see deploy/k8s/overlays/v1beta1/payments-service now', 'see [redacted secret 1] now'),
    ],
    ids=['bare hex path', 'bare hex segment', 'random word part', '39 digits', 'short hex part', 'two odd parts'],
)
def test_the_rules_still_replace_paths_outside_the_forms(text: str, expected: str) -> None:
    assert redact(Redactor(default_rules()), text) == expected


def test_a_hex_path_after_a_secret_name_is_left_where_it_opens_as_a_path_and_replaced_where_it_is_relative() -> None:
    rules = Redactor(default_rules())
    opened = f'api_key=/srv/keys/{H40}/value'

    assert redact(rules, opened) == opened
    assert redact(rules, f'TOKEN_FILE=keys/{H40}.json') == 'TOKEN_FILE=[redacted token 1]'


def model_over(value: str) -> Redactor:
    return Redactor([veto(widen(FakeStage('model', values={value: Kind.SECRET})), by=Allowlist())])


@pytest.mark.parametrize(
    ('text', 'value'),
    [
        (f'rm -rf ~/.cache/bazel/_bazel_dev/{H32}/execroot/app', H32),
        (f'      - uses: actions/checkout@{H40}', H40),
        (f'      - uses: actions/checkout@{H40} # v4.1.1', H40),
        (f'cache_dir: /srv/cache/{H32}/out', H32),
        (f'see ./static/js/main.{H16}.chunk.js:1:20345 now', H16),
    ],
    ids=['home path', 'pinned step', 'pinned step with a comment', 'plain-named value', 'opened path, line reference'],
)
def test_a_model_finding_on_the_hex_run_of_a_marked_path_is_cut(text: str, value: str) -> None:
    assert model_over(value).redact(text) == text


@pytest.mark.parametrize(
    ('text', 'value', 'expected'),
    [
        (f'api_key: /srv/keys/{H40}/value', H40, 'api_key: [redacted secret 1]'),
        (f'CACHE_DIR=/srv/cache/{H32}/out', H32, 'CACHE_DIR=[redacted secret 1]'),
        (f'See orders/objects/{H40} for the record.', H40, 'See [redacted secret 1] for the record.'),
        (f'see static/js/main.{H16}.chunk.js:1:20345 now', H16, 'see [redacted secret 1] now'),
    ],
    ids=['secret name', 'glued to its name', 'bare hex path', 'relative path, line reference'],
)
def test_a_model_finding_on_an_unmarked_hex_run_stands(text: str, value: str, expected: str) -> None:
    assert model_over(value).redact(text) == expected


@pytest.mark.model
def test_the_default_pipeline_leaves_a_build_log_of_content_addressed_paths(model_dir: Path) -> None:
    with Redactor.default(model_dir) as redactor:
        assert redact(redactor, EXCERPT) == EXCERPT

"""The built wheel carries the license files and declares only the core dependency outside the extras.

The tests build the wheel from the source tree with `uv build`, the way a release builds it, and read
what an installer reads: the metadata and the files of the wheel.
"""

import email
import email.message
import os
import re
import shutil
import subprocess
import sys
import zipfile
from collections.abc import Iterator
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
EXTRA_PACKAGES = ('torch', 'onnxruntime', 'transformers')
_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]*')
_EXTRA = re.compile(r"""extra\s*==\s*['"]([^'"]+)['"]""")


@pytest.fixture(scope='module')
def wheel(tmp_path_factory: pytest.TempPathFactory) -> Iterator[zipfile.ZipFile]:
    """Build the wheel once for the module.

    Yields:
        The built wheel, open for reading.
    """
    uv = os.environ.get('UV') or shutil.which('uv')
    if uv is None:
        pytest.fail('uv is needed to build the wheel; install it and run the tests through `uv run`')
    out = tmp_path_factory.mktemp('dist')
    result = subprocess.run(
        [uv, 'build', '--wheel', '--no-build-logs', '--out-dir', str(out), str(ROOT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    [built] = out.glob('secret_redactor-*-py3-none-any.whl')
    with zipfile.ZipFile(built) as archive:
        assert 'secret_redactor/__init__.py' in archive.namelist()
        assert 'secret_redactor/stages/newmean.py' in archive.namelist()
        yield archive


def metadata(wheel: zipfile.ZipFile) -> email.message.Message:
    [name] = [name for name in wheel.namelist() if name.endswith('.dist-info/METADATA')]
    return email.message_from_bytes(wheel.read(name))


def requirements(wheel: zipfile.ZipFile, extra: str | None) -> list[str]:
    """Return the projects an install pulls in for one extra, or with no extra.

    Args:
        wheel: The built wheel.
        extra: The extra, or None for the requirements every install pulls in.

    Returns:
        The lowercased project names of the matching `Requires-Dist` lines, in metadata order.
    """
    names = []
    for line in metadata(wheel).get_all('Requires-Dist', []):
        requirement, _, marker = line.partition(';')
        found = _EXTRA.search(marker)
        if (found.group(1) if found else None) == extra:
            match = _NAME.match(requirement.strip())
            assert match is not None, line
            names.append(match.group().lower())
    return names


def test_wheel_carries_mit_license_and_notices(wheel: zipfile.ZipFile) -> None:
    info = metadata(wheel)
    licenses = {name.rsplit('/', 1)[-1]: name for name in wheel.namelist() if '.dist-info/licenses/' in name}

    assert info['License-Expression'] == 'MIT'
    assert sorted(info.get_all('License-File', [])) == ['LICENSE', 'THIRD_PARTY_NOTICES.md']
    assert sorted(licenses) == ['LICENSE', 'THIRD_PARTY_NOTICES.md']
    assert wheel.read(licenses['LICENSE']) == (ROOT / 'LICENSE').read_bytes()
    assert wheel.read(licenses['THIRD_PARTY_NOTICES.md']) == (ROOT / 'THIRD_PARTY_NOTICES.md').read_bytes()
    assert b'MIT License' in wheel.read(licenses['LICENSE'])


def test_core_install_pulls_no_torch(wheel: zipfile.ZipFile) -> None:
    result = subprocess.run(
        [
            sys.executable,
            '-c',
            'import sys\n'
            'import secret_redactor\n'
            'import secret_redactor.stages\n'
            f'print(sorted(name for name in {EXTRA_PACKAGES!r} if name in sys.modules))',
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == '[]'
    assert requirements(wheel, None) == ['newmean-pii']
    assert {'torch', 'transformers'} <= set(requirements(wheel, 'transformers'))
    assert 'onnxruntime' in requirements(wheel, 'onnx')

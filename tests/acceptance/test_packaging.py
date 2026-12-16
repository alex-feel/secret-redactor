"""The built distributions carry the license files, the core dependency alone outside the extras, and a
description that links this repository at the release tag.

The tests build the distributions from the source tree with `uv build`, the way a release builds them:
the source distribution first, then the wheel from the source distribution. They read what an installer
and the package index read: the metadata and the files of each distribution.
"""

import email
import email.message
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from collections.abc import Iterator
from pathlib import Path

import pytest
from packaging.requirements import Requirement

ROOT = Path(__file__).resolve().parents[2]
README = ROOT / 'README.md'
VERSION: str = tomllib.loads((ROOT / 'pyproject.toml').read_text(encoding='utf-8'))['project']['version']
BRANCH_LINK = 'https://github.com/alex-feel/secret-redactor/blob/main/'
BRANCH_FILE = 'https://raw.githubusercontent.com/alex-feel/secret-redactor/main/'
TAG_LINK = f'https://github.com/alex-feel/secret-redactor/blob/v{VERSION}/'
TAG_FILE = f'https://raw.githubusercontent.com/alex-feel/secret-redactor/v{VERSION}/'
EXTRA_PACKAGES = ('torch', 'onnxruntime', 'transformers')
TOKENIZERS_WITHOUT_OFFSETS = ('1.0.0', '1.0.1', '1.9.0', '2.0.0')
"""Releases from 1.0.0 on, whose `Encoding` has no character offsets.

The ONNX Runtime stage and the PyTorch stage both need those offsets to place findings.
"""
_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]*')
_EXTRA = re.compile(r"""extra\s*==\s*['"]([^'"]+)['"]""")


@pytest.fixture(scope='module')
def dist(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Build the source distribution from the source tree, then the wheel from the source distribution, once for the module.

    Returns:
        The directory that holds both distributions.
    """
    uv = os.environ.get('UV') or shutil.which('uv')
    if uv is None:
        pytest.fail('uv is needed to build the distributions; install it and run the tests through `uv run`')
    out = tmp_path_factory.mktemp('dist')

    def build(*args: str) -> None:
        command = [uv, 'build', '--no-build-logs', '--out-dir', str(out), *args]
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        assert result.returncode == 0, result.stderr

    build('--sdist', str(ROOT))
    [built] = out.glob('secret_redactor-*.tar.gz')
    build('--wheel', str(built))
    return out


@pytest.fixture(scope='module')
def wheel(dist: Path) -> Iterator[zipfile.ZipFile]:
    """Open the wheel that `uv build` built from the source distribution.

    Yields:
        The built wheel, open for reading.
    """
    [built] = dist.glob('secret_redactor-*-py3-none-any.whl')
    with zipfile.ZipFile(built) as archive:
        assert 'secret_redactor/__init__.py' in archive.namelist()
        assert 'secret_redactor/stages/newmean.py' in archive.namelist()
        yield archive


@pytest.fixture(scope='module')
def sdist(dist: Path) -> Iterator[tarfile.TarFile]:
    """Open the source distribution.

    Yields:
        The built source distribution, open for reading.
    """
    [built] = dist.glob('secret_redactor-*.tar.gz')
    with tarfile.open(built) as archive:
        yield archive


def metadata(wheel: zipfile.ZipFile) -> email.message.Message:
    [name] = [name for name in wheel.namelist() if name.endswith('.dist-info/METADATA')]
    return email.message_from_bytes(wheel.read(name))


def sdist_file(sdist: tarfile.TarFile, path: str) -> bytes:
    """Read a file of the source distribution by its path below the top directory.

    Args:
        sdist: The built source distribution.
        path: The path of the file inside the project, with `/` separators.

    Returns:
        The content of the file.
    """
    [top] = {name.split('/', 1)[0] for name in sdist.getnames()}
    member = sdist.extractfile(f'{top}/{path}')
    assert member is not None, path
    return member.read()


def core_metadata(distribution: str, wheel: zipfile.ZipFile, sdist: tarfile.TarFile) -> str:
    """Return the core metadata file of a distribution as text.

    Args:
        distribution: `wheel` for the METADATA of the wheel, `sdist` for the PKG-INFO of the source distribution.
        wheel: The built wheel.
        sdist: The built source distribution.

    Returns:
        The file decoded as UTF-8, with its line endings as written.
    """
    if distribution == 'wheel':
        [name] = [name for name in wheel.namelist() if name.endswith('.dist-info/METADATA')]
        return wheel.read(name).decode('utf-8')
    return sdist_file(sdist, 'PKG-INFO').decode('utf-8')


def split_metadata(text: str) -> tuple[email.message.Message, str]:
    """Split a core metadata file into its header fields and the description that follows them.

    Args:
        text: The core metadata file as text.

    Returns:
        The parsed header fields and the description, exactly as the file holds it.
    """
    head, separator, description = text.partition('\n\n')
    assert separator, 'the metadata holds no description'
    return email.message_from_string(head), description


def release_description() -> str:
    """Return README.md as the description of a release should hold it.

    Returns:
        The README read as text, with each address of this repository on the default branch naming the release tag.
    """
    return README.read_text(encoding='utf-8').replace(BRANCH_LINK, TAG_LINK).replace(BRANCH_FILE, TAG_FILE)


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
    notice = wheel.read(licenses['THIRD_PARTY_NOTICES.md']).decode('utf-8')
    adapted = (ROOT / 'src' / 'secret_redactor' / 'stages' / '_token_shapes_data.py').read_text(encoding='utf-8')
    for credit in ('https://github.com/gitleaks/gitleaks', 'MIT License', 'Copyright (c) 2019 Zachary Rice'):
        assert credit in notice
    assert 'Permission is hereby granted, free of charge,' in notice
    assert 'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND' in notice
    [notice_tag] = re.findall(r'gitleaks\]\(https://github\.com/gitleaks/gitleaks\) at tag (v\d+\.\d+\.\d+)', notice)
    [adapted_tag] = re.findall(r'gitleaks/gitleaks\)\s+at tag (v\d+\.\d+\.\d+)', adapted)
    assert notice_tag == adapted_tag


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


def test_both_tokenizer_extras_admit_only_tokenizers_releases_before_1_0(wheel: zipfile.ZipFile) -> None:
    lock = tomllib.loads((ROOT / 'uv.lock').read_text(encoding='utf-8'))
    [locked] = [package['version'] for package in lock['package'] if package['name'] == 'tokenizers']
    admitted = {}
    for line in metadata(wheel).get_all('Requires-Dist', []):
        requirement = Requirement(line)
        found = _EXTRA.search(str(requirement.marker))
        if requirement.name == 'tokenizers' and found:
            admitted[found.group(1)] = requirement.specifier

    assert sorted(admitted) == ['onnx', 'transformers']
    for extra, specifier in admitted.items():
        assert specifier.contains(locked), extra
        for release in TOKENIZERS_WITHOUT_OFFSETS:
            assert not specifier.contains(release), (extra, release)


@pytest.mark.parametrize('distribution', ['wheel', 'sdist'])
def test_built_description_links_this_repository_at_the_release_tag(
    distribution: str, wheel: zipfile.ZipFile, sdist: tarfile.TarFile
) -> None:
    """The page of a release links the files of that release, while README.md keeps the default branch."""
    fields, description = split_metadata(core_metadata(distribution, wheel, sdist))
    readme = README.read_text(encoding='utf-8')

    assert fields['Description-Content-Type'] == 'text/markdown'
    assert fields.get_all('Dynamic') is None
    assert description == release_description()
    assert BRANCH_LINK not in description
    assert BRANCH_FILE not in description
    assert description.count(TAG_LINK) == readme.count(BRANCH_LINK) > 0
    assert description.count(TAG_FILE) == readme.count(BRANCH_FILE) > 0


def test_wheel_built_from_the_sdist_carries_the_sdist_description(wheel: zipfile.ZipFile, sdist: tarfile.TarFile) -> None:
    """The source distribution holds what a build from it needs, so both distributions describe the release alike."""
    names = {name.split('/', 1)[1] for name in sdist.getnames() if '/' in name}

    assert {'hatch_build.py', 'README.md', 'pyproject.toml'} <= names
    hook = io.TextIOWrapper(io.BytesIO(sdist_file(sdist, 'hatch_build.py')), encoding='utf-8').read()
    assert hook == (ROOT / 'hatch_build.py').read_text(encoding='utf-8')
    assert split_metadata(core_metadata('wheel', wheel, sdist))[1] == split_metadata(core_metadata('sdist', wheel, sdist))[1]

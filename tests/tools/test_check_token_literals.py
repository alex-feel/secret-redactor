"""Tests of `tools/check_token_literals.py`, run as the pre-commit hook runs it: a script given file names."""

import random
import subprocess
import sys
from pathlib import Path

from benchmark import synth
from secret_redactor.stages import builtin_token_shapes

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / 'tools' / 'check_token_literals.py'
SEED = 20261208


def run_tool(*paths: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(TOOL), *map(str, paths)],
        capture_output=True,
        text=True,
        encoding='utf-8',
        cwd=ROOT,
        check=False,
    )


def write(directory: Path, name: str, text: str) -> Path:
    path = directory / name
    path.write_text(text, encoding='utf-8', newline='')
    return path


def test_a_made_token_is_reported_by_place_and_never_echoed(tmp_path: Path) -> None:
    shape = next(shape for shape in builtin_token_shapes() if shape.id == 'github-pat')
    token = synth.make_token(shape, random.Random(SEED))
    path = write(tmp_path, 'notes.md', f'first line\nthe value is {token} here\n')
    result = run_tool(path)
    assert result.returncode == 1
    assert f'{path}:2:14: token (token-shapes)' in result.stdout
    assert token not in result.stdout + result.stderr


def test_every_built_in_shape_is_reported(tmp_path: Path) -> None:
    rng = random.Random(SEED)
    paths = [
        write(tmp_path, f'{index}.txt', f'value {synth.make_token(shape, rng)} end\n')
        for index, shape in enumerate(builtin_token_shapes())
    ]
    result = run_tool(*paths)
    assert result.returncode == 1
    lines = result.stdout.splitlines()
    for path, shape in zip(paths, builtin_token_shapes(), strict=True):
        assert f'{path}:1:7: {shape.kind} (token-shapes)' in lines


def test_a_made_private_key_block_is_reported(tmp_path: Path) -> None:
    block = synth.make_pem_block(random.Random(SEED), 'RSA PRIVATE KEY')
    path = write(tmp_path, 'key.txt', f'key:\n{block}\n')
    result = run_tool(path)
    assert result.returncode == 1
    assert f'{path}:2:1: private key (private-keys)' in result.stdout
    assert block.splitlines()[1] not in result.stdout


def test_digests_commit_ids_and_lock_hashes_are_not_reported(tmp_path: Path) -> None:
    rng = random.Random(SEED)
    lines = [
        f"    'model.onnx': '{synth.make_hex(rng, 64)}',",
        f"REVISION = '{synth.make_hex(rng, 40)}'",
        '{ url = "https://files.example.org/packages/demo-1.0-py3-none-any.whl", '
        f'hash = "sha256:{synth.make_hex(rng, 64)}", size = 12345 }}',
        f'commit {synth.make_hex(rng, 40)} on main',
        synth.make_package_url(rng),
    ]
    path = write(tmp_path, 'pins.txt', '\n'.join(lines) + '\n')
    result = run_tool(path)
    assert result.returncode == 0
    assert result.stdout == ''


def test_clean_files_and_no_files_pass_silently(tmp_path: Path) -> None:
    path = write(tmp_path, 'clean.md', 'the password is `...` and the host is db.example.com\n')
    assert run_tool(path).returncode == 0
    assert run_tool().returncode == 0


def test_binary_and_undecodable_files_do_not_stop_the_check(tmp_path: Path) -> None:
    shape = next(shape for shape in builtin_token_shapes() if shape.id == 'gitlab-pat')
    token = synth.make_token(shape, random.Random(SEED))
    binary = tmp_path / 'image.bin'
    binary.write_bytes(b'\x89PNG\x00\x01 ' + token.encode('ascii') + b' \x02')
    latin = tmp_path / 'latin.txt'
    latin.write_bytes(b'caf\xe9 ' + token.encode('ascii') + b'\n')
    result = run_tool(binary, latin)
    assert result.returncode == 1
    assert f'{latin}:1:6: token (token-shapes)' in result.stdout
    assert str(binary) not in result.stdout


def test_findings_in_several_files_are_all_reported(tmp_path: Path) -> None:
    rng = random.Random(SEED)
    shapes = {shape.id: shape for shape in builtin_token_shapes()}
    first = write(tmp_path, 'a.txt', synth.make_token(shapes['npm-access-token'], rng) + '\n')
    clean = write(tmp_path, 'b.txt', 'nothing here\n')
    second = write(tmp_path, 'c.txt', 'x\r\ny = ' + synth.make_token(shapes['openai-api-key'], rng) + '\r\n')
    result = run_tool(first, clean, second)
    assert result.returncode == 1
    assert result.stdout.splitlines() == [
        f'{first}:1:1: token (token-shapes)',
        f'{second}:2:5: api key (token-shapes)',
    ]

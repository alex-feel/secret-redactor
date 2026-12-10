"""Tests of `tools/check_install.py`, run the way CI runs it: a script in an isolated interpreter.

The tests that need no model files replace `Redactor.default` before the script runs, with a stand-in
built from a source text, so they can show each way the check fails.
"""

import os
import subprocess
import sys
from importlib import metadata
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / 'tools' / 'check_install.py'
CLOSED_PROXY = 'http://127.0.0.1:9'
PROXY_VARIABLES = frozenset({'HTTP_PROXY', 'HTTPS_PROXY'})

STAND_IN = """
import os
import re
import socket

from secret_redactor import Redactor
from secret_redactor import Span


class StandIn:
    name = {name!r}

    def detect(self, text, /):
        if os.environ.get('HTTP_PROXY') != {proxy!r} or os.environ.get('HTTPS_PROXY') != {proxy!r}:
            return []
        if {connect!r}:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
                connection.connect(('127.0.0.1', 9))
        match = re.search(r'is (\\S+) ', text)
        return [Span(match.start(1), match.end(1), 'password')] if {report!r} and match else []

    def close(self):
        pass


Redactor.default = classmethod(lambda cls, model_dir: Redactor([StandIn()]))
"""


def stand_in(*, name: str = 'newmean', connect: bool = False, report: bool = True) -> str:
    """Return source that replaces `Redactor.default` with a pipeline of one stand-in stage.

    The stand-in reports the word after `is ` as a password, but only while both proxy variables point
    at the closed port, so a check that leaves them unset fails.

    Args:
        name: The stage name the stand-in reports its findings under.
        connect: Whether the stand-in opens a connection before it reports.
        report: Whether it reports anything at all.

    Returns:
        The source text.
    """
    return STAND_IN.format(name=name, proxy=CLOSED_PROXY, connect=connect, report=report)


def run_check(*arguments: str, preload: str = '') -> subprocess.CompletedProcess[str]:
    """Run the script in an isolated interpreter, after `preload` when one is given.

    Args:
        arguments: The command-line arguments of the script.
        preload: Source to run in the same interpreter before the script.

    Returns:
        The finished process.
    """
    run = f'import runpy, sys\nsys.argv = {[str(TOOL), *arguments]!r}\nrunpy.run_path({str(TOOL)!r}, run_name="__main__")\n'
    return subprocess.run(
        [sys.executable, '-I', '-c', f'{preload}\n{run}'],
        capture_output=True,
        text=True,
        encoding='utf-8',
        cwd=ROOT,
        env={name: value for name, value in os.environ.items() if name.upper() not in PROXY_VARIABLES},
        check=False,
    )


def assert_check_failed(completed: subprocess.CompletedProcess[str], message: str) -> None:
    """Assert that the check reported one failure holding `message`, rather than ending in a traceback.

    Args:
        completed: The finished process of the check.
        message: Text the failure message has to hold.
    """
    assert completed.returncode == 1
    assert completed.stderr.startswith('check failed: '), completed.stderr
    assert 'Traceback' not in completed.stderr, completed.stderr
    assert message in completed.stderr


@pytest.mark.model
def test_check_passes_on_the_pinned_model_files(model_dir: Path) -> None:
    completed = subprocess.run(
        [sys.executable, '-I', str(TOOL), '--model-dir', str(model_dir), '--version', metadata.version('secret-redactor')],
        capture_output=True,
        text=True,
        encoding='utf-8',
        cwd=ROOT,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    assert 'imports without torch or onnxruntime' in completed.stdout
    assert 'replaced 3 generated passwords with no network' in completed.stdout


def test_check_passes_when_the_model_stage_replaces_every_password(tmp_path: Path) -> None:
    completed = run_check('--model-dir', str(tmp_path), preload=stand_in())

    assert completed.returncode == 0, completed.stderr
    assert 'replaced 3 generated passwords with no network' in completed.stdout


def test_check_fails_for_another_version(tmp_path: Path) -> None:
    completed = run_check('--model-dir', str(tmp_path), '--version', '0.0.0', preload=stand_in())

    assert_check_failed(completed, f'the installed version is {metadata.version("secret-redactor")}, expected 0.0.0')


@pytest.mark.parametrize('optional_module', ['torch', 'onnxruntime'])
def test_check_fails_when_importing_the_package_imported_an_optional_dependency(tmp_path: Path, optional_module: str) -> None:
    preload = f'import sys, types\nsys.modules[{optional_module!r}] = types.ModuleType({optional_module!r})\n'

    completed = run_check('--model-dir', str(tmp_path), preload=preload + stand_in())

    assert_check_failed(completed, f'imported {optional_module}')


def test_check_fails_when_a_password_is_not_replaced(tmp_path: Path) -> None:
    completed = run_check('--model-dir', str(tmp_path), preload=stand_in(report=False))

    assert_check_failed(completed, 'a generated password was not replaced by [redacted password 1]')


def test_check_fails_when_only_another_stage_found_the_password(tmp_path: Path) -> None:
    completed = run_check('--model-dir', str(tmp_path), preload=stand_in(name='keywords'))

    assert_check_failed(completed, "the model stage found no password; the finding came from ['keywords']")


def test_check_fails_when_the_pipeline_opens_a_connection(tmp_path: Path) -> None:
    completed = run_check('--model-dir', str(tmp_path), preload=stand_in(connect=True))

    assert_check_failed(
        completed, "stage 'newmean' failed: it raised NetworkUsedError: a connection to ('127.0.0.1', 9) was attempted"
    )


def test_check_fails_when_the_model_directory_holds_no_model_files(tmp_path: Path) -> None:
    completed = run_check('--model-dir', str(tmp_path))

    assert_check_failed(completed, 'not found')


def test_check_restores_the_network_settings_it_replaced(tmp_path: Path) -> None:
    after = (
        '\nimport atexit, os, socket\n'
        'connect = socket.socket.connect\n'
        "atexit.register(lambda: print('restored', socket.socket.connect is connect, os.environ.get('HTTPS_PROXY')))\n"
    )

    completed = run_check('--model-dir', str(tmp_path), preload=stand_in() + after)

    assert completed.returncode == 0, completed.stderr
    assert 'restored True None' in completed.stdout

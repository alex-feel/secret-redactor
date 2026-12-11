"""Acceptance tests of Windows paths made of plain parts in text, driven through the public API."""

import random

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import default_rules

SEED = 20261208
"""The fixed seed of every generated secret in these tests."""

WINDOWS_TEXTS = (
    r'the build is in D:\work\release-2024-05-01\artifacts\app-1.4.2-win-amd64.zip',
    r'see C:\Users\me\AppData\Roaming\uv\python\cpython-3.12-windows-x86_64-none\python.exe for the interpreter',
    r'installed to C:\Program Files\Python312\Lib\site-packages\secret_redactor\__init__.py',
    r'лог сборки лежит в C:\Users\administrator\AppData\Local\Temp\build-2024\run-17\output.log, посмотри',
    r'File "C:\Users\me\Projects\app\venv312\Lib\site-packages\requests\adapters.py", line 486, in send',
    r'cd C:\Users\me\source\repos\Project2024\src\Module1\bin\Debug\net8.0',
    r'the share is at \\fs01\projects2024\team-a\release-1.2.3\notes.txt',
)

POSIX_TWINS = (
    'the build is in /work/release-2024-05-01/artifacts/app-1.4.2-win-amd64.zip',
    'see /home/me/.local/share/uv/python/cpython-3.12-linux-x86_64-gnu/bin/python3 for the interpreter',
    'installed to /usr/lib/python312/site-packages/secret_redactor/__init__.py',
    'лог сборки лежит в /home/administrator/.cache/tmp/build-2024/run-17/output.log, посмотри',
    'File "/home/me/Projects/app/venv312/lib/site-packages/requests/adapters.py", line 486, in send',
    'cd /home/me/source/repos/Project2024/src/Module1/bin/Debug/net8.0',
    'the share is at //fs01/projects2024/team-a/release-1.2.3/notes.txt',
)


@pytest.mark.parametrize('text', WINDOWS_TEXTS + POSIX_TWINS)
def test_a_path_made_of_plain_parts_stays_as_written(text: str) -> None:
    assert Redactor(default_rules()).redact(text) == text


def test_a_random_secret_that_holds_backslashes_between_random_runs_is_still_replaced() -> None:
    rng = random.Random(SEED)
    redactor = Redactor(default_rules())
    for _ in range(20):
        runs = [synth.random_string(rng, synth.ALNUM, rng.randint(6, 10)) for _ in range(rng.randint(4, 6))]
        secret = '\\'.join(runs)
        text = f'use {secret} here'

        redaction = redactor.redact_with_findings(text)

        assert [text[f.start : f.end] for f in redaction.findings] == [secret], secret
        assert redactor.redact(redaction.text) == redaction.text, secret


def test_a_list_of_windows_paths_joined_by_semicolons_is_still_replaced() -> None:
    text = r'set PATH=C:\Python312\Scripts;C:\Python312;C:\Windows\System32'

    assert Redactor(default_rules()).redact(text) == 'set PATH=[redacted secret 1]'


def test_a_value_made_only_of_plain_parts_joined_by_backslashes_is_left_to_the_model() -> None:
    redactor = Redactor(default_rules())
    joined = r'qzx7\wvk42\plm9\jrt5\ybn83\hgf2\cds61'
    twin = joined.replace('\\', '|')

    assert redactor.redact(f'see {joined} now') == f'see {joined} now'
    assert redactor.redact(f'see {twin} now') == 'see [redacted secret 1] now'


@pytest.mark.parametrize(
    'text',
    [
        *WINDOWS_TEXTS,
        r'set PATH=C:\Python312\Scripts;C:\Python312;C:\Windows\System32',
        r'log in as CONTOSO\svc_backup on the jump host',
    ],
)
def test_a_second_pass_changes_nothing(text: str) -> None:
    redactor = Redactor(default_rules())
    once = redactor.redact(text)

    assert redactor.redact(once) == once

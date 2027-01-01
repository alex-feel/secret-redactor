"""A stand-in redactor for the tests of `python -m benchmark external`, and the calls those tests make.

The stand-in, a script written under `tmp_path` at run time, plays the command: it replaces every
private key block and every value after `password: ` with the text of its `--mark=` argument, numbered
per distinct value, or with `[X]` without that argument; given `--path=FILE` with a name ending in
`.cfg`, it also replaces every value after `key: `. Given `--exit=N`, it exits with status N after
writing its output. Given `--log=DIR`, it records its arguments and its input in a file of its own
under DIR, which it creates, so calls that run at the same time never write to one file.
"""

import io
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from benchmark import cli

SEED = 20261208
FOUND = re.compile(r'-----BEGIN[^\n]*\n.*?-----END[^\r\n]*|(?<=password: )[^\r\n]+', re.DOTALL)

STAND_IN = f"""
import json
import os
import re
import sys
import tempfile
import time

FOUND = re.compile({FOUND.pattern!r}, re.DOTALL)
WITH_KEY = re.compile({FOUND.pattern!r} + '|(?<=key: )[^\\r\\n]+', re.DOTALL)
options = dict(argument.partition('=')[::2] for argument in sys.argv[1:])
data = sys.stdin.buffer.read()
if '--log' in options:
    os.makedirs(options['--log'], exist_ok=True)
    handle, _ = tempfile.mkstemp(dir=options['--log'], suffix='.json')
    with os.fdopen(handle, 'w', encoding='utf-8') as record:
        json.dump({{'arguments': sys.argv[1:], 'input': data.decode('utf-8', 'replace')}}, record)
plan = {{}}
if '--plan' in options:
    with open(options['--plan'], encoding='utf-8') as file:
        plan = json.load(file)
text = data.decode('utf-8')
if text in plan.get('status', []):
    sys.exit(3)
if text in plan.get('status-without-path', []) and '--path' not in options:
    sys.exit(3)
if text in plan.get('hang', []):
    time.sleep(60)
if text in plan.get('bad', []):
    sys.stdout.buffer.write(b'\\xff\\xfe')
    sys.exit(0)
if text in plan.get('stderr', []):
    sys.stderr.write('something went wrong\\n')
if text in plan.get('alter', []):
    text = text[:-1] + ('Q' if text[-1] != 'Q' else 'R')
if '--noop' in options:
    sys.stdout.buffer.write(data)
    sys.exit(0)
mark = options.get('--mark', '[Y]' if '--plain-differs' in options else '[X]')
numbers = {{}}


def replace(match):
    number = numbers.setdefault(match.group(0), len(numbers) + 1)
    return mark.replace('{{n}}', str(number))


output = (WITH_KEY if options.get('--path', '').endswith('.cfg') else FOUND).sub(replace, text)
if '--crlf-to-lf' in options:
    output = output.replace('\\r\\n', '\\n')
sys.stdout.buffer.write(output.encode('utf-8'))
sys.exit(int(options.get('--exit', '0')))
"""

TOOL = [
    '--tool',
    'stand-in',
    '--tool-version',
    '1',
    '--tool-source',
    'https://example.org/stand-in',
    '--tool-tag',
    'v1',
    '--tool-commit',
    'c' * 40,
    '--tool-license',
    'MIT',
    '--tool-install',
    'stand-in==1',
    '--tool-binary-digest',
    '0' * 64,
]
MARK = ['--marker-arg=--mark=ZQXJ{n}JXQZ', '--plain-replacement', '[X]']
LIBRARY = ['--library-commit', 'a' * 40]


def stand_in(tmp_path: Path, *options: str) -> list[str]:
    script = tmp_path / 'stand_in.py'
    script.write_text(STAND_IN, encoding='utf-8')
    return ['--', sys.executable, str(script), *options]


def call(argv: Sequence[str], results: Path) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(argv, results_dir=results, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def spans(text: str) -> tuple[tuple[int, int], ...]:
    return tuple((match.start(), match.end()) for match in FOUND.finditer(text))


def stored(results: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((results / 'comparison.json').read_text(encoding='utf-8'))
    return data


def total(row: dict[str, Any], field: str) -> int:
    return sum(int(group[field]) for group in row['groups'])

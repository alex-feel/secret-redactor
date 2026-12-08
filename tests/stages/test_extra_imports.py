"""Tests that the core package stays free of the extras' packages and that a missing extra is named.

These run in every environment, with or without the extras installed, so each check runs in a fresh
interpreter where nothing earlier in the test session has imported the extras' packages already.
"""

import subprocess
import sys

EXTRA_PACKAGES = ('numpy', 'onnxruntime', 'tokenizers', 'torch', 'transformers')


def run_python(code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, '-c', code], capture_output=True, text=True, check=False)


def test_importing_the_core_package_and_its_stages_imports_no_extra_package() -> None:
    result = run_python(
        'import sys\n'
        'import secret_redactor\n'
        'import secret_redactor.stages\n'
        f'print(sorted(name for name in {EXTRA_PACKAGES!r} if name in sys.modules))\n'
        "print('secret_redactor.stages.newmean' in sys.modules)"
    )

    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ['[]', 'True']


def test_importing_the_onnx_stage_without_its_extra_names_the_extra() -> None:
    for blocked in ('onnxruntime', 'tokenizers', 'numpy'):
        result = run_python(f'import sys\nsys.modules[{blocked!r}] = None\nimport secret_redactor.stages.onnx')

        assert result.returncode != 0
        assert "ImportError: OnnxTokenClassifier needs the onnx extra: pip install 'secret-redactor[onnx]'" in result.stderr


def test_importing_the_transformers_stage_without_its_extra_names_the_extra() -> None:
    for blocked in ('transformers', 'torch', 'tokenizers', 'numpy'):
        result = run_python(f'import sys\nsys.modules[{blocked!r}] = None\nimport secret_redactor.stages.transformers')

        assert result.returncode != 0
        assert (
            'ImportError: TransformersTokenClassifier needs the transformers extra: '
            "pip install 'secret-redactor[transformers]'"
        ) in result.stderr

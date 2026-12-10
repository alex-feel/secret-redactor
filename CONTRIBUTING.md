# Contributing

## Setting up

The project uses [uv](https://docs.astral.sh/uv/). Install the package with every extra and the development tools:

```bash
uv sync --all-extras --all-groups
uv run pre-commit install
```

The second command installs the hooks for both stages the configuration names: the checks that run before a commit and the commit-message check.

The `transformers` extra pulls torch. For development and CI, uv takes torch from the CPU-only PyTorch wheel index, which `pyproject.toml` declares as an explicit index used for torch alone. The published package metadata names no index, so users install torch from wherever their own setup points.

## Commit messages

Commits follow [Conventional Commits](https://www.conventionalcommits.org/): a type such as `feat`, `fix`, `docs`, `test`, `ci` or `chore`, a colon, and a subject in the imperative mood with no trailing period. A body, when present, says why the change was made. The release automation reads these types to choose the next version and to write `CHANGELOG.md`, so a `feat` or `fix` commit shows up in the release notes and the other types stay out of them. Mark a breaking change with `!` after the type and a `BREAKING CHANGE:` footer.

## The quality gate

Every change passes the same gate CI runs:

```bash
git add -A
uv run pre-commit run --all-files
```

Stage your files first: pre-commit only sees files that git tracks. The first pass may fix formatting and import order on its own. Stage those fixes and run the gate again until a pass changes nothing and reports nothing. The gate runs file hygiene checks (TOML, YAML and JSON syntax, exactly one newline at the end of each file, trailing whitespace), Ruff, mypy, pyright, ty, a check for token-shaped strings, markdownlint and a lock-file check; the commit-message check runs when you commit. A warning counts as a failure, and the code carries no comment that silences a checker.

The type checkers find their files by discovery from the repository root, so a new top-level directory is checked without a configuration change. Their hooks run with every extra installed, so the modules that import an optional dependency are checked against it on any machine.

## Tests

Run the suite with:

```bash
uv run pytest -n 4 -m "not network and not benchmark"
```

Write the test before the code that makes it pass. Coverage is measured with branch coverage and an 80 percent floor; it counts only for a run of the whole suite with every extra installed and the model files present, so pass `--cov` on such a run:

```bash
uv run pytest -n 4 -m "not network and not benchmark" --cov
```

CI enforces the floor once, in the job of `.github/workflows/test.yml` that runs this selection. The other test jobs run parts of the suite: the core tests on every supported Python version and operating system, the model and ONNX tests on further platforms, and the installed wheel without extras. The benchmark check runs in `.github/workflows/benchmark.yml`.

### Markers

Each marker below is registered in `pyproject.toml`, and pytest rejects an unknown one.

| Marker | What the test needs |
| --- | --- |
| `model` | the pinned model files |
| `onnx` | the `onnx` extra |
| `transformers` | the `transformers` extra |
| `network` | network access to the Hugging Face Hub |
| `benchmark` | nothing extra; it checks that the benchmark reproduces its committed results table |

A `model` test reads the model directory from the `SECRET_REDACTOR_TEST_MODEL_DIR` environment variable. Fetch the files once with `python -m secret_redactor fetch-model DIR` and set the variable to `DIR`. When the variable is missing or empty, the test fails and its message names the fetch command; model tests never skip.

The suite holds no skipped or expected-failure tests: a failing test is fixed, never marked to make a run pass.

### Property tests

The property tests run on [Hypothesis](https://hypothesis.readthedocs.io/). `tests/conftest.py` loads a profile that extends the active one and suppresses the `too_slow` health check, nothing else. Hypothesis looks for constants in the modules a test imports, inside the first draw of a later property. After a test that loads a model through `transformers` that draw can take over a second, and the check would fail a property for slow data generation it did not cause. In CI Hypothesis suppresses the same check by itself.

### Token-shaped strings

The repository never contains a real secret or a string shaped like a real provider token, not even a fake one. Tests build such strings at run time with the seeded makers in `benchmark/synth.py`, which assemble every token from the prefix its shape declares and a random body. Documentation examples write `...` in place of every secret value and use the reserved hosts `example.com`, `example.net` and `example.org`.

`tools/check_token_literals.py FILE...` runs the package's own token-shape and private-key stages over the given files and prints where it finds something, never the found text. The gate runs it over the staged files as the `no-token-literals` hook, and the test suite runs it over every tracked file.

## Building the package

`uv build` builds the source distribution and then the wheel from it. README.md links every file of the repository by its address on the default branch, because that is the page GitHub shows; the description inside both distributions names the release tag instead, `v` followed by the version in `pyproject.toml`, so the package index page of a release links the files of that release. `hatch_build.py`, a hatchling metadata hook that `pyproject.toml` switches on, makes that change at build time, and the publish workflow builds a release only from a tag of that form.

The release automation keeps a release pull request open that writes the next version into `pyproject.toml`, into the project's own entry of `uv.lock` and into `CHANGELOG.md`, so the release commit and its tag hold a lock file that matches the project. That pull request runs the same tests and quality gate as any other; only the results-table check in `.github/workflows/benchmark.yml` skips it, because it changes versions only. Merging it tags the release, and the published release starts the publish workflow.

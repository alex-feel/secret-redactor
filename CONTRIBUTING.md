# Contributing

Contributions are welcome. The rules below are short, and workflows enforce most of them automatically, so you know where you stand before anyone reads your change.

## Reporting a problem

Open issues through the [issue forms](https://github.com/alex-feel/secret-redactor/issues/new/choose) only. Each form asks for what is needed to act on a report. A workflow closes an issue opened any other way and leaves a comment that links the forms.

Use the detection form for a secret the library missed, part of a secret left in the text, harmless text it replaced, or a placeholder with the wrong kind or number. Use the bug form for an error, a crash or any other wrong result.

Never paste a real secret into an issue, a pull request or a comment. Replace it with a made-up value of the same length, character kinds and prefix, and use `example.com`, `example.net` or `example.org` for any host. A made-up value of the same shape shows the problem just as well.

Report a vulnerability privately, as [SECURITY.md](SECURITY.md) describes, never in a public issue.

## Pull requests

Start from an issue. Comment on it with the change you have in mind and wait until the maintainer assigns it to you; the assignment confirms the change fits the project before you spend time on it. A pull request covers one issue.

The description starts from the template. It names the issue on the line `Fixes #N` and has every box of the checklist ticked. The [pull request gate](.github/workflows/pr-gate.yml) checks both; its code, like that of the issue gate, lives in the shared repository [alex-feel/contribution-gate](https://github.com/alex-feel/contribution-gate). It closes a pull request when the description names no open issue assigned to its author, or when a box is unticked, and its comment says exactly what is missing. Fix the description, or get the issue assigned to you, and the pull request reopens by itself. The maintainer can exempt a pull request from the gate.

Do not force-push the branch of a pull request while the gate has it closed: GitHub cannot reopen a pull request whose branch was force-pushed or recreated while it was closed. If that happens, the gate says so in its comment, and you open a new pull request for the same issue.

The title follows Conventional Commits, because it becomes the commit that reaches the default branch, as [Commit messages and pull request titles](#commit-messages-and-pull-request-titles) explains.

## CI

The tests and the quality gate run on a pull request from a contributor outside the project only after the maintainer approves the run, and each new push needs a new approval. The checks are:

- [`.github/workflows/test.yml`](.github/workflows/test.yml) runs the quality gate described below, the tests on every supported Python version and operating system, the model tests on further platforms, the coverage floor, the tests that read the project version, the lock file or the build hook, and an install of the built wheel without extras. Its job `CI passed` is a required check and stands for all of them: it succeeds only when each of them succeeded, or was skipped on the release pull request as [Building the package](#building-the-package) describes.
- [`.github/workflows/pr-title.yml`](.github/workflows/pr-title.yml) checks the title against Conventional Commits.
- [`.github/workflows/benchmark.yml`](.github/workflows/benchmark.yml) checks that the benchmark still reproduces its results table when a change touches the code it measures.

## AI-assisted contributions

AI-assisted contributions are welcome. Their author answers for every line all the same: you have read all of it, you can explain it in your own words when asked, you ran the tests and the quality gate, you wrote the test first for a behavior change, you kept the change to the one assigned issue, and you answer review comments yourself. A pull request of output nobody reviewed is closed, and so is an issue or review comment that describes something its author did not observe.

## Review and merge

The maintainer reviews and merges every pull request. No second approval is required.

## Setting up

The project uses [uv](https://docs.astral.sh/uv/). Install the package with every extra and the development tools:

```bash
uv sync --all-extras --all-groups
uv run pre-commit install
```

The second command installs the hooks for both stages the configuration names: the checks that run before a commit and the commit-message check.

The `transformers` extra pulls torch. For development and CI, uv takes torch from the CPU-only PyTorch wheel index, which `pyproject.toml` declares as an explicit index used for torch alone. The published package metadata names no index, so users install torch from wherever their own setup points.

## Commit messages and pull request titles

Every pull request lands as one squashed commit whose subject is the pull request title, so the title is the message that reaches the default branch. It follows [Conventional Commits](https://www.conventionalcommits.org/): a type such as `feat`, `fix`, `docs`, `test`, `ci` or `chore`, a colon, and a subject in the imperative mood with no trailing period, such as `fix: keep a password that ends in a period whole`. Mark a breaking change with `!` after the type. The release automation reads these subjects to choose the next version and to write `CHANGELOG.md`: a `feat` or `fix` title shows up in the release notes, and so does any title marked as breaking, whatever its type, which is also listed under the breaking changes. The other titles stay out of them. Before 1.0.0 a breaking change releases the next minor version, such as 0.2.0 after 0.1.3; 1.0.0 is released by a commit whose message carries a `Release-As: 1.0.0` footer. The [title check](.github/workflows/pr-title.yml) runs the same commit-message hook on the title that checks your commits, so a title it accepts is one the release automation can read. The exception is a title that opens with a prefix the hook exempts from its check, such as `Merge` or `Revert`: it passes unread, and the release automation leaves that pull request out of the version and the changelog.

The commits on your branch do not reach the default branch, but the hook installed above still checks each of their messages when you commit, so write them the same way.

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

The tests of the workflows run their bash steps. On Windows they run them with the bash of [Git for Windows](https://gitforwindows.org/), found from the `git` on PATH, so a `bash` that PATH finds first, such as the launcher of WSL, does not take its place.

Write the test before the code that makes it pass. Coverage is measured with branch coverage and an 80 percent floor; it counts only for a run of the whole suite with every extra installed and the model files present, so pass `--cov` on such a run:

```bash
uv run pytest -n 4 -m "not network and not benchmark" --cov
```

CI enforces the floor once, in the job of `.github/workflows/test.yml` that runs this selection, on every pull request but the release pull request. The other test jobs run parts of the suite: the core tests on every supported Python version and operating system, the model and ONNX tests on further platforms, the tests that read the project version, the lock file or the build hook, and the installed wheel without extras. The benchmark check runs in `.github/workflows/benchmark.yml`.

### Markers

Each marker below is registered in `pyproject.toml`, and pytest rejects an unknown one.

| Marker | What the test needs |
| --- | --- |
| `model` | the pinned model files |
| `onnx` | the `onnx` extra |
| `transformers` | the `transformers` extra |
| `network` | network access to the Hugging Face Hub |
| `benchmark` | nothing extra for the results table, which it checks the benchmark still reproduces; the reproduction of the comparison data also needs the other tool's binary and its rule-test dump, named by `SECRET_REDACTOR_TEST_BETTERLEAKS` and `SECRET_REDACTOR_TEST_RULE_TESTS`, fails naming them when either is missing, and runs in no CI job |

A `model` test reads the model directory from the `SECRET_REDACTOR_TEST_MODEL_DIR` environment variable. Fetch the files once with `python -m secret_redactor fetch-model DIR` and set the variable to `DIR`. When the variable is missing or empty, the test fails and its message names the fetch command; model tests never skip.

The suite holds no skipped or expected-failure tests: a failing test is fixed, never marked to make a run pass.

### Token-shaped strings

The repository never contains a real secret or a string shaped like a real provider token, not even a fake one. Tests build such strings at run time with the seeded makers in `benchmark/synth.py`, which assemble every token from the prefix its shape declares and a random body. Documentation examples write `...` in place of every secret value and use the reserved hosts `example.com`, `example.net` and `example.org`.

`tools/check_token_literals.py FILE...` runs the package's own token-shape and private-key stages over the given files and prints where it finds something, never the found text. The gate runs it over the staged files as the `no-token-literals` hook, and the test suite runs it over every tracked file. The token-shape stage takes a declared prefix followed by filler, sixteen or more of one letter or digit or a run of `x`, by a value masked in part or by a placeholder name, for a stand-in and reports none, so the check passes such a string; the rule above holds for it all the same. It takes a webhook URL whose generated part is a stand-in the same way, such as the sample URL of Slack's documentation, so the check passes that URL too, and the rule holds for it as well.

## Building the package

`uv build` builds the source distribution and then the wheel from it. README.md links every file of the repository by its address on the default branch, because that is the page GitHub shows; the description inside both distributions names the release tag instead, `v` followed by the version in `pyproject.toml`, so the package index page of a release links the files of that release. `hatch_build.py`, a hatchling metadata hook that `pyproject.toml` switches on, makes that change at build time, and the publish workflow builds a release only from a tag of that form.

The release automation keeps a release pull request open that writes the next version into `pyproject.toml`, into the project's own entry of `uv.lock` and into `CHANGELOG.md`, so the release commit and its tag hold a lock file that matches the project. Because it changes versions only, that pull request skips the core tests, the model tests and the whole suite with coverage, and the results-table check in `.github/workflows/benchmark.yml` skips it too. It still runs the quality gate with its lock-file check, the title check, the tests that read the project version, the lock file or the build hook, and the install of the built wheel, so a wrong lock entry or a broken build hook shows before the release is tagged. Merging it tags the release, and the published release starts the publish workflow.

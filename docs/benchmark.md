# Benchmark

The `benchmark/` directory at the repository root measures how well a pipeline finds secrets in chat and tracker text, and how much harmless text it flags. It is part of the repository, not of the installed package, and it uses only the standard library and `secret_redactor`. No generated case is committed: the generator builds every case at run time from a seed, so the same seed gives the same cases on the same Python version. Python keeps its `random` sequences stable only for `random()` under a given seed, so the methods that build the cases may change between versions; the results table names the Python version it was produced on.

## The generated cases

`benchmark.generate.generate(seed, size)` returns a list of `Case` objects. The default seed and size are the defaults of that function. Each case has these fields:

| Field | Meaning |
| --- | --- |
| `id` | a name unique within the set |
| `language` | `ru`, `en` or `mixed` |
| `category` | what the case tests, from the tables below |
| `text` | the text a pipeline receives |
| `secrets` | the labeled secrets as `(start, end, kind)`, with code-point offsets into `text`; empty for a negative case |

The cases take the categories in turn, and the language changes after each full round. `password-look-alike` has no turn of its own: the rounds form blocks of one round per language, and in each block it takes the `identifier` turn of one round, in a language that moves on from block to block. It gets a third of those turns, and every other category keeps its share. A set holds every category in every language once it has at least nine rounds of cases. Each case seeds its own random generator from the seed and its index. A smaller set is therefore the start of a larger one with the same seed, and the cases do not depend on the process's hash seed or on the order you generate them in. The provider-token cases take the built-in token shapes in turn, one shape per round of categories, so the default set holds a token of every shape.

The sentences come from `benchmark/vocab_en.py` and `benchmark/vocab_ru.py`. Both modules were written for this benchmark: ordinary chat and tracker sentences on generic topics such as releases, builds, latency and versions. A `ru` case writes Russian sentences and an `en` case English ones. A `mixed` case writes the sentence of its category in one of the two languages, picked at random, and adds an ordinary chat sentence in the other, before or after it. A mixed `long-message` case is the exception: each of its chat sentences takes one of the two languages at random, and its last sentence, the one with the secret, takes the language picked first. Service names, hosts, commands and other technical values stay in Latin script in Russian sentences, as they do in real chats.

Every secret comes from the seeded makers in `benchmark/synth.py`, the same makers the test suite uses. A provider token follows the recipe of one built-in token shape, a private key block wraps random base64 of key length, and a password draws from letters, digits and punctuation. None of them is a real credential. The generator records each secret's offsets while it fills the template, so the labels are exact.

### Positive categories

| Category | What the text holds |
| --- | --- |
| `named-password` | a password of 8 to 32 characters after a naming word, in colon form, in a sentence, in backticks or unquoted |
| `unnamed-password` | a password with no naming word |
| `login-password` | a login and a password together |
| `human-password` | a password people choose: a word, a year and a symbol |
| `provider-token` | a token of a built-in provider shape, often directly before a comma, a period, a closing bracket or a colon |
| `query-token` | a token as a URL query value, followed by `&` and another parameter |
| `url-userinfo` | a password in the userinfo of a URL: about half percent-encoded as URLs require, the rest pasted as typed with at least one `/`, `?`, `#` or `@` in it |
| `connection-string` | a password or account key in a connection string of a documented vendor form: parameters separated by `;` (`Server=...;Password=...`, `Host=...;Username=...`, `Uid=...;Pwd=...`, the spaced names `Data Source` and `User ID`, `User Password=...;Pooling=true`, and the ODBC form with a `Driver={...}` parameter), with or without a final `;` except in the ODBC form, which always ends with one; parameters separated by `,` after a `host:port`; parameters separated by spaces (`host=... password=...`); a storage account form with `AccountKey=`; a form whose first value is a URL, with `SharedAccessKey=`; and JDBC URLs with the parameters after the host (`jdbc:sqlserver://...:1433;databaseName=...;user=...;password=...`) or in the query (`jdbc:postgresql://.../orders?user=...&password=...`), alone or before a later parameter |
| `env-block` | a `.env` block with a quoted password and a token, a settings file that writes the same with blanks around each `=`, as in `db_password = "..."`, or a token and a password under a setting name glued from words that ends in `password`, in a command line such as `PGPASSWORD=... psql -h db.example.com -U app orders` or in a `.env` line such as `DBPASSWORD=...` |
| `authorization-header` | the value of an `Authorization` or API key header |
| `curl-user` | the password in `curl -u 'user:password'` |
| `curl-header` | a header value in `curl -H` |
| `private-key` | a private key block |
| `long-message` | about 4,000 characters of ordinary chat with a password in the last sentence |

The label covers the secret value only: never the naming word, the header name, the parameter name, the quotes or braces around the value or the rest of the URL. A connection-string password that holds a `;` is quoted the way its form documents, in double quotes or, in the ODBC form, in braces; a form that has no quoting never gets a password holding its separator. A JDBC password holds no character its URL could not carry unescaped: no `;` or braces after the host, and no `&`, `#`, `%`, `+` or `;` in the query. Where a URL percent-encodes a password, the label covers the encoded form, because that form is what the text holds.

### Negative categories

| Category | What the text holds |
| --- | --- |
| `chat` | ordinary sentences |
| `identifier` | commit ids, short commit ids, digests, UUIDs, wheel file names, Markdown links with anchors, header names, version numbers, addresses with ports, e-mail addresses with and without digits, long file paths and their Windows twins with lowercase parts (`D:\srv\app\logs\workers\textflow-7.log`), container image references with a tag, setting lines such as `LONG_SETTING_NAME=10`, the working directory of a pasted environment dump (`PWD=/srv/app/releases/current`), a Windows drive path to a key or credentials file under a secret-naming name (`GOOGLE_APPLICATION_CREDENTIALS=C:\Users\deploy\keys\sa.json`, `PASSWORD_FILE=D:/Users/app/secrets/db_password.txt`, `credentials: C:\Users\app\.aws\credentials`), settings and code lines with blanks around the `=` (`timeout = 30`, a hex id in `commit = ...`, `sha = ...` or `build_id = ...`, a store path under a secret-naming name in `secret_name = "prod/db/main"` and a call under such a name, as in `auth_token = get_token()`, which the rules leave as written ([Rules](rules.md#keyvalues))), file names with a version, branch names, source paths, and constant names with a digit |
| `naming-word` | a naming word with no secret, such as `password: see the vault entry` or `api_key: <your key here>`; a naming word followed by an ordinary word and a comma (`token revoked, please ...`), by a word in brackets or emphasis marks (`password (required)`, `secret *rotated*`) or by an issue key such as `OPS-1234`; connection strings whose password is a template value before a final `;`, such as `Password=<password>;` or `Pwd=${DB_PASSWORD};`; and settings whose name ends in `password` with a plain value, such as `nopassword=true`, `showpassword: false` and `changepassword=required`. The rules flag one kind of line in this row by design, and the row counts it as flagged. A template value written as a single-braced name such as `{password}` is inert unless it is the value of a connection-string parameter whose name it neither holds nor sits in ([Rules](rules.md#what-every-rule-shares)), so of the generator's connection strings `Password={password};` and `Password={db_password};` are left, while `Pwd=` before either and `User Password={db_password};` are replaced: the flagged lines of this row may include connection strings with such a template password, while one written as `%NAME%` or as a placeholder name such as `YOUR_PASSWORD` is inert and left. |
| `documentation` | documentation text with Markdown links, backticked identifiers, command-line flags, and the words `passes` and `token` before identifiers; relative Markdown links whose label has several words and whose target ends in a long anchor, bare, as images, with a title and inside parentheses |
| `must-stay` | package-index URLs with a `#sha256=` fragment, download links with a long random path segment, bare provider prefixes, and placeholders with small numbers |
| `password-look-alike` | harmless strings that mix lowercase and uppercase letters, a digit and a punctuation mark the way a password does, in a build log, a note or a release message: Windows paths with a numbered folder (`D:\Builds\App2\out`), two settings in one token (`width=100;Height=200`, joined by `;`, `,`, `&` or `+`) and versions with build data (`Version=1.2.3+Build5`) |

`password-look-alike` stands apart because the opt-in `PasswordShapes` stage reports such strings by design ([Rules](rules.md#passwordshapes)). It leaves one kind alone: two settings joined by `;` whose second name a client library documents as a connection-string parameter, as in `retries=3;Timeout=30`. The rules read that token as two parameters, and neither value mixes the four classes ([Rules](rules.md#what-every-rule-shares)). No other category holds such strings, so the row of this category under `default-password-shapes` shows what that stage costs on harmless text.

## The metrics

`benchmark/score.py` scores what a configuration predicts against the labels. A prediction for a case is its predicted spans, as start and end offsets into the text, plus whether a second redaction of the redacted text changed it.

- The covered fraction of a secret is the number of its characters inside the union of the predicted spans, divided by its length.
- A positive case is caught when every secret's covered fraction is at least the caught fraction, 0.8 by default. The bar is a setting, kept at that default so the figures compare with common practice. The case is fully masked when every secret's covered fraction is 1, and a fully masked case also counts as caught. It is partial when it is not caught but some secret is covered above 0, and missed otherwise.
- A negative case is flagged when it gets any predicted span. Three spans in one case still count as one flagged case.
- Leak % is the share of secret characters outside every predicted span. Over-masking % is the share of characters outside secrets that a predicted span covers. Both sum characters over the cases before dividing, and both read 0 when nothing could be counted.
- Second-pass changes counts the cases where redacting the redacted text changed it. For a pipeline of the built-in rule stages the library guarantees no change by construction, apart from the three exceptions [Placeholders](placeholders.md#a-second-pass) states: no rule reports anything in a token that a placeholder borders or whose `;` could start a parameter name that runs into one, `Entropy` and `PasswordShapes` test no token that would hold the `=` of such a name running on behind the placeholder, every value ends before a `;` at which a parameter name of several words starts, the redactor runs its steps again within the call when a replacement removes the `;` such a name started at, a bracket without its pair that the brackets open before a later value counted, or a stretch that starts in the name, the sign or a blank past the first of the next assignment after a list comma, and a private key block counts as one line where a shell command starts ([Placeholders](placeholders.md#a-second-pass)). For a pipeline with a model stage this column is the measurement.
- Placeholders reported counts the predicted spans that touch a placeholder already present in the text, in the configured placeholder form. It must be 0.

`score(cases, predictions)` keeps every count per category and language. `Score.total()`, `Score.by_category()` and `Score.by_language()` sum them, and `Counts.leak_percent` and `Counts.over_masking_percent` give the two percentages. Both `score` and `score_case` take `caught_fraction` and `placeholder` settings. With a `Redactor` named `redactor`, scoring its findings looks like this:

```python
from benchmark.generate import generate
from benchmark.score import Prediction, score

cases = generate()
predictions = [Prediction(tuple((f.start, f.end) for f in redactor.find(case.text))) for case in cases]
result = score(cases, predictions)
print(result.total().caught, result.total().leak_percent)
```

The example passes no second-pass result, so its second-pass column reads 0. To measure it, redact each redacted text again and pass `second_pass_changed` for each case, as the runner below does.

## The results table

[`benchmark/results.md`](../benchmark/results.md) holds the counts of the five shipped configurations on the default generated set: the totals, then each configuration by category, by language and by the stages that flagged negative cases. It is rendered from `benchmark/results.json`, which holds the same counts per category and language. Only counts are stored; the time a run takes is printed and never stored.

The canonical platform of the table is Linux on x86-64 with CPython 3.14, and the table header names it. The model stages run numeric kernels whose results can differ between processors and operating systems, so a model configuration can count differently elsewhere, and the generator's cases are fixed only for one Python version, as the first section explains. To reproduce the table on that platform, fetch the model files as [Running the benchmark](#running-the-benchmark) shows, then run every configuration with `--check`; the command exits with status 0 when every count matches:

```shell
uv run --python 3.14 --extra onnx python -m benchmark run --config rules --config model --config default --config default-onnx --config default-password-shapes --model-dir models/pii-large --check
```

Keep `--python 3.14`: `.python-version` names the lowest supported version, and uv runs that one unless you name another. With the option, uv rebuilds the project environment on 3.14, and the next uv command without it rebuilds the environment on the lowest version again. The `default-onnx` configuration needs the `onnx` extra. The test `test_benchmark_reproduces_results_table`, marked `benchmark`, runs the same check, and `.github/workflows/benchmark.yml` runs that test on the canonical platform for each pull request that changes the package, the benchmark or the locked dependencies, and for each such push to the default branch. After a change that moves a count, run the same command with `--write` instead of `--check` on the canonical platform and commit both files.

## Running the benchmark

`python -m benchmark run` runs configurations over the generated cases, scores them and prints the tables of the counts it measured, under a heading that names the run as their source and what can store them: only `--write` stores the counts of the generated cases in `results.json`, and only `--record` stores rows in `comparison.json`, for the generated cases and for the two sets of [Comparing another redactor](#comparing-another-redactor). Run it from the repository root. A model configuration reads the model files from `--model-dir`, so fetch them there first; the examples on this page use `models/pii-large`:

```shell
uv run python -m secret_redactor fetch-model models/pii-large
uv run python -m benchmark run --config default --model-dir models/pii-large
```

For each case the runner calls `redact_with_findings` once, takes the findings as the predicted spans, and redacts the redacted text again to fill the second-pass column. It also counts, for each negative category, how many cases each stage flagged, from the `stages` of the findings. The time taken is printed and never stored.

| Option | Meaning |
| --- | --- |
| `--config NAME` | the configuration to run; repeat it to run several in one call |
| `--model-dir DIR` | the model directory, for every configuration but `rules` |
| `--seed N`, `--size N` | the seed and the number of generated cases; the defaults of `generate` when omitted |
| `--cases PATH` | score a labeled file instead of the generated cases |
| `--label LABEL=KIND` | map a model label to a kind, for the `transformers` configuration; repeat it for each label |
| `--write` | store the counts in `benchmark/results.json`, keeping the configurations stored there, and render `benchmark/results.md` from it; it takes the configurations of the results table only |
| `--check` | compare the counts with `benchmark/results.json` and exit with status 1, listing every differing count, when any differs; it takes the configurations of the results table only |
| `--variant like-for-like` | score the generated cases with reserved `.test` hosts and `eyJ` JWT values, as [Comparing another redactor](#comparing-another-redactor) describes |
| `--rule-tests DUMP` | score another tool's own rule tests, read from the dump `benchmark/dumpruletests/main.go` prints |
| `--library-commit SHA` | the commit of Secret Redactor the rows are measured at, which `--record` stores and `--check-record` compares |
| `--library-version VERSION` | the version of Secret Redactor that `--record` stores and `--check-record` compares, in place of the installed package's version; the installed version when omitted |
| `--record` | store each configuration as the row `CONFIG@SET` of `benchmark/comparison.json`, keeping the other rows; it never reads or writes `results.json` |
| `--check-record` | compare each configuration with its row in `benchmark/comparison.json` and exit with status 1, listing every difference, when any differs |

A usage error, such as a model configuration without `--model-dir`, exits with status 2. So does a configuration that cannot be built: its extra is not installed, its model directory does not hold the model files, as before `python -m secret_redactor fetch-model` has filled it, or the model there is one a model stage cannot be built from, such as a `transformers` model whose tokenizer is not a fast tokenizer. `--write` refuses to add counts measured with another seed, size, caught fraction, platform or Python version to the stored ones, and `--check` refuses to compare counts of another seed or size.

The configurations live in `benchmark/configs.py`:

| Configuration | Pipeline |
| --- | --- |
| `rules` | `default_rules()` alone |
| `model` | `NewmeanStage` alone |
| `default` | `default_steps` around `NewmeanStage`, the pipeline of `Redactor.default` |
| `default-onnx` | `default_steps` around `OnnxTokenClassifier.newmean`; it needs the `onnx` extra |
| `default-password-shapes` | `default_steps` around `NewmeanStage`, followed by `PasswordShapes()` |
| `transformers` | `default_steps` around a `TransformersTokenClassifier` loaded from `--model-dir` with the `--label` mapping; it needs the `transformers` extra |

The ONNX route has a row of its own, and no check asserts that its counts equal those of `default`: it runs the model through other kernels, so the two rows can differ, and the table shows whether they do. The `transformers` configuration is for your own model and is not part of the results table.

## Scoring a labeled file

`--cases PATH` scores a JSON Lines file of your own instead of the generated cases. Each line holds one case as a JSON object with the fields of `Case`:

```json
{"id": "1", "language": "en", "category": "chat", "text": "the password is ...", "secrets": [[16, 19, "password"]]}
```

`id`, `language`, `category` and `text` are strings, and `secrets` lists `[start, end, kind]` with code-point offsets into `text`; a case with no secret has an empty list. The runner checks every case before it scores any: each secret lies inside the text, starts before its end, and starts at or after the end of the secret before it. A line that breaks a rule, is not a JSON object or is not UTF-8 stops the run with a message that names the file and the line number and never quotes the text, so the error output never shows a secret. Blank lines are skipped. The tables then break the counts down by your categories and languages. `--write` and `--check` apply to the generated cases only.

## Comparing another redactor

`python -m benchmark external` scores another redactor with the metrics of this page. The redactor is a command that reads a text on standard input and writes it back with each secret it finds replaced. Give the command and its own arguments after `--`:

```shell
uv run python -m benchmark external --tool NAME --tool-version VERSION \
  --marker-arg=--replacement=ZQXJ{n}JXQZ --plain-replacement '[REDACTED]' -- COMMAND ARG
```

The benchmark runs the command once per case, with no shell, the case text as UTF-8 on standard input, the caller's environment, and a new empty temporary directory as its working directory, so that a configuration file in your own directory cannot reach it. It reads the replaced spans back by aligning the output with the input, and scores those spans as `run` scores the findings of a configuration. The command prints the same tables as `run`, then the number of calls.

| Option | Meaning |
| --- | --- |
| `--tool NAME`, `--tool-version VERSION` | the name and the version of the program the command runs, as you state them; the version is not probed |
| `--marker-arg ARG` | an argument that makes the command write `ZQXJ`, a number or nothing, and `JXQZ` in place of each replaced value; repeat it for each argument; each one must hold both halves of the marker |
| `--plain-replacement TEXT` | the text the command writes in place of a value when it gets no marker argument; give it, `--marker-arg`, or both |
| `--ok-status N` | an exit status that means success; repeat it for several; 0 when omitted |
| `--timeout SECONDS`, `--workers N` | the time one call may take, 60 seconds when omitted, and the calls run at once, 4 when omitted |
| `--union-with CONFIG`, `--model-dir DIR` | unite the spans of each case with those a configuration of `benchmark/configs.py` finds on the same text; such a row has no second-pass figure |
| `--seed N`, `--size N`, `--cases PATH` | the generated cases or a labeled file, as for `run` |
| `--variant like-for-like`, `--rule-tests DUMP` | the two sets below |
| `--path-arg ARG` | one argument that holds `{path}` once, given with each rule test's file path, as below |
| `--record ROW`, `--check-record ROW` | store the row under this id in `benchmark/comparison.json`, or compare it with the stored row |
| `--library-commit SHA` | the commit of Secret Redactor the rows are measured at, for `--record` and `--check-record` |
| `--library-version VERSION` | the version of Secret Redactor, for `--record` and `--check-record`, in place of the installed package's version; the installed version when omitted |
| `--tool-source URL`, `--tool-tag TAG`, `--tool-commit SHA`, `--tool-license ID`, `--tool-install TEXT`, `--tool-binary-digest SHA256` | the program's source repository, its tag and commit, its license, how it was installed and the SHA-256 of its binary; `--record` needs all of them |

Before the first case, the command must give back a made-up text without a secret, with Cyrillic letters and CRLF line ends, byte for byte, and must replace something in the private key block of the first `private-key` case. A case set that holds the marker or the plain replacement text is refused before any call. Each of these failures is a usage error and exits with status 2. In every case the output must read as the text with the replaced spans: its pieces outside the markers must stand in the input in order, a number the command repeats must stand for one value, and an output without a marker must equal the input. With both `--marker-arg` and `--plain-replacement`, every case with a span is run again without the marker arguments, and that output must equal the text with the plain replacement at the same spans. Every case with a span then goes through the command once more, to show whether a second pass changes it.

A call that exits with a status outside `--ok-status`, takes longer than `--timeout`, writes to standard error, writes output that is not UTF-8, or cannot be aligned, is an error of its case, never a miss. A run with an error prints no table and stores nothing: it prints the number of calls, the number of errors and every error as `case id: reason`, and exits with status 1.

### The like-for-like cases

`--variant like-for-like`, on `run` and on `external`, scores the generated cases without two things some redactors skip by design. Every host under `example.com`, `example.net` or `example.org` gets the same labels under `ex-com.test`, `ex-net.test` or `ex-org.test`, which has the same length, and every secret of the built-in `jwt` token shape whose third character is not `J` gets `J` there, so that it starts `eyJ` as a real token does. Nothing else changes, and no offset moves: the variant checks this and stops with a usage error when a check fails. It counts the cases it changed, the hosts it renamed and the values it changed, and `--record` stores those counts with the set.

### Another tool's rule tests

`--rule-tests DUMP`, on `run` and on `external`, scores the tests that another tool ships with its rules. `benchmark/dumpruletests/main.go` prints them: copy it into the `cmd/dumpruletests` directory of a checkout of the tool's source, and run it there with `go run -buildvcs=true ./cmd/dumpruletests`. It prints the commit of the checkout, the number of rules the tool's default configuration registers, and for every test of those rules its rule id, its kind, its input, the secrets it expects and the file path it sets, if any. A test that a rule must match becomes a case whose labeled secrets are every occurrence of an expected secret; a test that a rule must not match becomes a case without a secret. A test whose expected secrets are all empty is left out and counted. A rule test that sets a file path stays in, and the path travels beside its case; Secret Redactor takes no path, so its rows do not use it. With `--record` or `--check-record`, a dump of another commit than the tool's own is refused: on `external` the commit is `--tool-commit` when it is given, and otherwise, as on `run`, the commit stored with the tool in `comparison.json`, so without `--tool-commit` a row of the tool is recorded first. Without them any dump is read, and its commit is printed.

`--path-arg ARG` gives the command the path of each rule test that sets one. The argument holds `{path}` once, as in `--path-arg=--set-attr=path={path}`. It is filled with the path of the case and added after the command's own arguments and the marker arguments, on every call of that case. Each such case is also run once more without the path argument, and the row stores the outcome of that call as the case's letter without the path. A failed call without the path is an error of the run like any other. The option is a usage error with any other set.

A row on the rule tests also stores, per line, a class of what is replaced in a line that a rule must not match and a class of where the expected secret of a line stands when nothing covers it, by stated rules on the shape of the value (`benchmark/comparison.py`). No line text, path or offset is stored.

### The comparison data and its page

`--record` stores rows in `benchmark/comparison.json`. On `external`, `--record ROW` stores the command's row under that id. On `run`, `--record` stores each configuration as the row `CONFIG@SET`, such as `rules@generated` or `default@rule-tests`, on every set, the generated one included. `--check-record` measures the same rows again, compares them with the stored ones, and exits with status 1, listing every difference. Both need `--library-commit`, and both read `--library-version` when it is given. The file stores no case text: per row what ran, with the command's program named by its file name alone, so that a check with the binary at another path compares equal, the counts by category and language, an outcome letter per case and the second-pass changes; beside them the settings, the version of Secret Redactor given with `--library-version`, or else the installed one, with the commit given, the other tool's version, source and digest, the category and language of each generated case, and the date of the latest `--record`, which `--check-record` does not compare. A `--record` replaces the row it names and keeps the others. It refuses rows whose settings, library version or commit, tool fields or set differ from the stored ones, so measuring anew starts from no `comparison.json`.

Once `comparison.json` holds every row of the comparison page, the `--record` that stores the last of them also writes [`benchmark/comparison.md`](../benchmark/comparison.md), rendered from `comparison.json` alone; every earlier `--record` names the rows still missing, the library's rows by their ids and the other tool's rows by what they measure, as in "the other tool's row on the rule tests". Each comparative sentence of the page rests on a relation between stored rows, and the page is not written when one of them does not hold, or when the other tool's row on the rule tests holds no letters without the path because it was recorded without `--path-arg`: the row stays stored, the command says why, naming the relation when one fails, and it exits with status 1. `CLAIMS` in `benchmark/comparison_page.py` lists each relation with the sentence it supports. `python -m benchmark render-comparison` writes the page again from the stored data and measures nothing; use it after a change to the wording of the page. It exits with status 2 when `comparison.json` is missing or unreadable, and with status 1, leaving the page as it is, when a row is missing, the other tool's row on the rule tests holds no letters without the path, or a relation fails.

`comparison.json` holds every row the page shows, the rows of Secret Redactor included, as measured at the commit the page names. The page is a dated record: nothing updates it, and no CI job measures its rows again, while `benchmark/results.md` follows the main branch.

To reproduce the page, check out the commit that last changed the data, which holds these commands together with the library of the commit the page names:

```shell
git checkout "$(git log -1 --format=%H -- benchmark/comparison.json)"
```

Take Betterleaks at the version and the commit the page names, print its rule tests in a container from a clone at that commit, and run every row again with `--check-record` and the commit and the version of Secret Redactor the page names. `$EXPORT` is an export of the repository, `$SCRATCH` an empty directory, `$BL` the Betterleaks binary, `$MODEL_DIR` the model directory, `$LIBRARY_COMMIT` and `$LIBRARY_VERSION` the commit and the version of Secret Redactor the page names, and `$TOOL_TAG` and `$TOOL_VERSION` the tag and the version of Betterleaks it names:

```shell
docker run --rm -e TOOL_TAG="$TOOL_TAG" -v "$EXPORT/benchmark/dumpruletests:/in:ro" -v "$SCRATCH/out:/out" golang:1.26.0 sh -ec '
  git clone --quiet --depth 1 --branch "$TOOL_TAG" https://github.com/betterleaks/betterleaks /src
  cd /src
  mkdir -p cmd/dumpruletests
  cp /in/main.go cmd/dumpruletests/main.go
  go run -buildvcs=true ./cmd/dumpruletests > /out/rule-tests.json'
TOOL="--tool Betterleaks --tool-version $TOOL_VERSION"
MARK="--marker-arg=--replacement=ZQXJ{n}JXQZ --plain-replacement [REDACTED]"
LIB="--library-commit $LIBRARY_COMMIT --library-version $LIBRARY_VERSION"
python -m benchmark external $TOOL $MARK $LIB --check-record betterleaks -- "$BL" redact
python -m benchmark run --config rules --config model --config default --model-dir "$MODEL_DIR" $LIB --check-record
python -m benchmark external $TOOL $MARK $LIB --union-with model --model-dir "$MODEL_DIR" --check-record betterleaks+model -- "$BL" redact
python -m benchmark external $TOOL $MARK $LIB --variant like-for-like --check-record betterleaks@like-for-like -- "$BL" redact
python -m benchmark run --config rules --config model --config default --variant like-for-like --model-dir "$MODEL_DIR" $LIB --check-record
python -m benchmark external $TOOL $MARK $LIB --rule-tests "$SCRATCH/out/rule-tests.json" --path-arg=--set-attr=path={path} --check-record betterleaks@rule-tests -- "$BL" redact
python -m benchmark run --config rules --config default --rule-tests "$SCRATCH/out/rule-tests.json" --model-dir "$MODEL_DIR" $LIB --check-record
```

Run them with `set -f`, so that the shell does not read `[REDACTED]` as a file pattern, and without `BETTERLEAKS_CONFIG` and `BETTERLEAKS_CONFIG_TOML`, the two variables that replace the tool's built-in configuration. The test `tests/acceptance/test_comparison_results.py` runs the same commands when `SECRET_REDACTOR_TEST_BETTERLEAKS` names the binary, `SECRET_REDACTOR_TEST_RULE_TESTS` names the dump and the model directory is set as for any `model` test; without the two variables it fails and names them. On a later tree, whose rules differ, the commands list what has changed since the page was measured.

To measure the page anew, work on a branch that stands on the commit of Secret Redactor to measure, remove `benchmark/comparison.json` and `benchmark/comparison.md`, and run the same commands with `--record` in place of `--check-record`, `--library-commit` naming that commit, the version of the other tool, and the `--tool-*` arguments that name the other tool's source, license, installation and binary digest. The commit to measure is a release commit, whose version the installed package reads, so the commands pass no `--library-version`, or the commit of the main branch a release is about to be made from, for which `--library-version` names that release, because the installed package still reads the version of the release before it. Either way the page names a version a reader can install. Commit the two files the last `--record` writes.

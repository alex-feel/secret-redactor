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
| `naming-word` | a naming word with no secret, such as `password: see the vault entry` or `api_key: <your key here>`; a naming word followed by an ordinary word and a comma (`token revoked, please ...`), by a word in brackets or emphasis marks (`password (required)`, `secret *rotated*`) or by an issue key such as `OPS-1234`; connection strings whose password is a template value before a final `;`, such as `Password=<password>;` or `Pwd=${DB_PASSWORD};`; and settings whose name ends in `password` with a plain value, such as `nopassword=true`, `showpassword: false` and `changepassword=required`. The rules flag two kinds of line in this row by design, and the row counts them as flagged. A template value written as a single-braced name such as `{password}` is inert unless it is the value of a connection-string parameter whose name it neither holds nor sits in ([Rules](rules.md#what-every-rule-shares)), so of the generator's connection strings `Password={password};` and `Password={db_password};` are left, while `Pwd=` before either and `User Password={db_password};` are replaced: the flagged lines of this row may include connection strings with such a template password, while one written as `%NAME%` or as a placeholder name such as `YOUR_PASSWORD` is inert and left. A line that ends its sentence with `showpassword: false.` loses `false.`, because the rules replace a plain value together with a glued sentence mark under a secret-naming name ([Rules](rules.md#keyvalues)) |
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
- Second-pass changes counts the cases where redacting the redacted text changed it. For a pipeline of the built-in rule stages the library guarantees no change by construction, apart from the three exceptions [Placeholders](placeholders.md#a-second-pass) states: no rule reports anything in a token that a placeholder borders or whose `;` could start a parameter name that runs into one, `Entropy` and `PasswordShapes` test no token that would hold the `=` of such a name running on behind the placeholder, every value ends before a `;` at which a parameter name of several words starts, the redactor runs its steps again within the call when a replacement removes the `;` such a name started at, and a private key block counts as one line where a shell command starts ([Placeholders](placeholders.md#a-second-pass)). For a pipeline with a model stage this column is the measurement.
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

`python -m benchmark run` runs configurations over the generated cases, scores them and prints the tables of the counts it measured, under a heading that names the run as their source; only `--write` stores them. Run it from the repository root. A model configuration reads the model files from `--model-dir`, so fetch them there first; the examples on this page use `models/pii-large`:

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

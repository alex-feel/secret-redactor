# Getting started

This page takes you from installing the package to redacting your first text with the default pipeline: the default model followed by the built-in rules.

## Install

```text
pip install secret-redactor
```

or, in a project managed with uv:

```text
uv add secret-redactor
```

The core install brings the default model stage and the rule stages, and no machine-learning framework. Two extras add stages that run a model of your own choice: `onnx` adds the ONNX Runtime stage and `transformers` adds the PyTorch one ([Models](models.md)). Install them only when you use those stages:

```text
pip install 'secret-redactor[onnx]'
```

## Fetch the model

The package does not ship the default model's files. Download them once into a directory of your choice:

```text
python -m secret_redactor fetch-model models/pii-large
```

The command downloads the pinned files, checks the size and SHA-256 of each, and keeps a file already in the directory that passes the check. When a connection stops sending data for longer than the download timeout, the fetch fails instead of hanging; set the timeout with `--timeout SECONDS`, as [the download timeout](models.md#the-download-timeout) describes. In Python, `fetch_model('models/pii-large')` does the same.

The download is the only network access in the library. Redacting reads the files from the directory you name and opens no connection, so a machine without network access runs the default pipeline once you copy the fetched directory onto it. Point every redactor at that directory: the library reads no environment variable to find it.

## Redact a text

```python
from secret_redactor import Redactor

redactor = Redactor.default('models/pii-large')
clean = redactor.redact('the staging password is ..., rotate it')
```

`redact` returns the text with each secret replaced by a placeholder such as `[redacted password 1]`. The number counts secrets of one kind in one text, and a value that occurs twice gets the same placeholder both times ([Placeholders](placeholders.md)).

To see what would be replaced without changing the text, call `find`:

```python
for finding in redactor.find(text):
    print(finding.kind, finding.start, finding.end, finding.stages, finding.placeholder)
```

Each finding carries its kind, its offsets into the text, the stages that found it and the placeholder `redact` writes for it, and never the secret itself. `redact_with_findings` returns the redacted text and the findings from one run of the pipeline.

Building the redactor loads the model and checks its files, so a missing or damaged file raises `ModelFilesError` here, with the fetch command in the message, rather than on the first call. Build one redactor and reuse it for every text.

`Redactor.default` takes fourteen settings. `placeholder` sets the form of the placeholders ([Placeholders](placeholders.md#the-form)). `sensitivity` is passed to the model unchanged: a value above 0 makes the model flag more text, a value below 0 less ([Models](models.md#the-default-model-stage)). `naming_words` sets the words that name a secret, such as `password`, the label words whose quoted value is no secret, such as `username`, and the endings of the names of public verification records, such as `site verification`, the endings that make a setting name name no secret, such as `next page token`, and the words that say a hex value assigned under a name is a digest, such as `sha` in `head_sha`, for the rule stages that read them, for the allowlist and for `drop_prose`, which keeps a model finding of ordinary words near one of them; leave it out for the built-in English and Russian words, or pass merged words to add a language ([Rules](rules.md#adding-a-language)). `client_ports` sets the values glued to the `-p` of a MySQL or MariaDB client that are a port, not a password ([Rules](rules.md#urlcredentials)). `mark_kind_words` sets the words a kind in another redaction tool's mark may be made of, so a mark such as `[REDACTED:password]` is left as written, except as the password of a URL, where the model still reports it; leave it out for the built-in words of the rule ids and entity labels such tools write ([Rules](rules.md#what-every-rule-shares)). `min_field_name_letters` sets the fewest ASCII letters a field name holds for its plain field to be cut out of a finding over a run of fields joined by `&`, 2 when left out ([Rules](rules.md#what-every-rule-shares)). `password_option_clients` sets the clients whose password is read as the word after one of their options, each entry a client and that option, as in `'sqlcmd -P'`; leave it out for the built-in table ([Rules](rules.md#urlcredentials)). `endpoint_suffixes` sets the endings of the host names that cloud services give endpoints which admit no caller by the host alone, such as `.rds.amazonaws.com`, so a host under one of them is left as written by the entropy rule; leave it out for the built-in list of fourteen, or add to it with `DEFAULT_ENDPOINT_SUFFIXES | {...}` ([Rules](rules.md#entropy)). `url_example_words`, `url_template_users` and `url_template_passwords` set the example passwords in a URL that come back as written: a word of `url_example_words`, or the user name repeated in lowercase, as the password of a URL to a local or documentation host, as in `postgres://app:password@localhost/app`, and a user of `url_template_users` with a password of `url_template_passwords` at any host; leave them out for the built-in lists, or add to one with `DEFAULT_URL_EXAMPLE_WORDS | {...}` ([Rules](rules.md#urlcredentials)). `resource_words` sets the words after which a storage bucket name is left as written, as in `the key for the bucket nw7-metrics-archive`; leave it out for `bucket`, `buckets` and the Russian forms of `бакет`, or add to it with `DEFAULT_RESOURCE_WORDS | {...}` ([Rules](rules.md#allowlist)). `link_phrases` sets the link phrases after which an issue key is left as written, as in `relates to PROJ-12`; leave it out for the built-in phrases, or add to it with `DEFAULT_LINK_PHRASES | {...}` ([Rules](rules.md#allowlist)). `keep_prose_findings=True` keeps the model's findings of ordinary words of a sentence, which the default steps drop ([The pipeline](pipeline.md#drop_prosestep-naming_words)).

## Close the redactor

The redactor holds the loaded model until you close it. Call `close()`, or use the redactor as a context manager:

```python
with Redactor.default('models/pii-large') as redactor:
    clean = redactor.redact(text)
```

Closing twice does nothing. After the redactor is closed, every call raises `RedactorClosedError`.

## Share one redactor

One redactor serves any number of threads at once: it keeps the state of each call local, and the default model stage releases the GIL while the model runs. In asyncio code, await `aredact`, `afind` or `aredact_with_findings`, which run the pipeline in a worker thread, so a slow call never blocks the event loop ([Using the redactor from asyncio](async.md)). The library sets no time limit on a call; wrap the call in `asyncio.timeout` when your service needs one.

## What the default pipeline runs

`Redactor.default(model_dir)` builds a `NewmeanStage` from the directory and runs `default_steps` around it:

1. the model, which reads a text that holds placeholders as written and with a stand-in word in their place ([Placeholders](placeholders.md#a-second-pass)), widened to the token components it shares a character with, cleared of ordinary words of a sentence with no naming word near, and vetoed by the `Allowlist`;
2. the rule stages of `default_rules()` in their default order ([Rules](rules.md#using-the-rules)).

The widening closes the gaps of a few characters that the model leaves at punctuation inside or at the edge of a password ([Models](models.md#the-default-model-through-onnx-runtime)). The veto cuts harmless shapes out of the model's findings, such as the host of a URL, a link target or a commit id, and never a value a rule reads as a secret ([Rules](rules.md#allowlist)). The findings of all steps are united ([The pipeline](pipeline.md)).

The redactor builds the model stage, so it closes it too. To add a stage of your own, build the model stage yourself and list the default steps before your stage; the model stays yours to close:

```python
from secret_redactor import Redactor, default_steps
from secret_redactor.stages import NewmeanStage

with NewmeanStage('models/pii-large') as model:
    redactor = Redactor([*default_steps(model), AcmeKeys()])
    clean = redactor.redact(text)
```

`AcmeKeys` stands for any stage you write ([Writing a stage](stages.md)). `default_steps(model, placeholder=form)` builds its stages with a placeholder form of your choice; give the redactor the same one. `default_steps(model, min_repeat_length=n)` builds its `Keywords` stage with a repeat length of your choice; give the redactor the same one, as in `Redactor(..., min_repeat_length=n)`. `default_steps(model, client_ports=ports)` gives the client ports, a collection of digit strings, to the allowlist and to the rule stages that read the password glued to the `-p` of a MySQL or MariaDB client; give the redactor the same value, as in `Redactor(..., client_ports=ports)`. `default_steps(model, mark_kind_words=words)` gives the mark kind words to the allowlist and to the rule stages that read the inert test; give the redactor the same value, as in `Redactor(..., mark_kind_words=words)`. `default_steps(model, min_field_name_letters=n)` gives the fewest letters of a field name whose plain field is cut to the rule stages that cut such fields; give the redactor the same value, as in `Redactor(..., min_field_name_letters=n)`. `default_steps(model, password_option_clients=table)` gives the client table of the password options to the allowlist and to the rule stages that read it; give the redactor the same value, as in `Redactor(..., password_option_clients=table)`. `default_steps(model, endpoint_suffixes=endings)` gives the endings of the endpoint host names to the allowlist and to the `Entropy` stage; give the redactor the same value, as in `Redactor(..., endpoint_suffixes=endings)`. `default_steps(model, url_example_words=words, url_template_users=users, url_template_passwords=passwords)` gives the lists of the example passwords in a URL to the allowlist and to `UrlCredentials`; give the redactor the same values, as in `Redactor(..., url_example_words=words, url_template_users=users, url_template_passwords=passwords)`. `default_steps(model, resource_words=words)` gives the words after which a bucket name is left as written to the allowlist alone; the redactor takes no such setting. `default_steps(model, link_phrases=phrases)` gives the link phrases to the allowlist alone; the redactor takes no such setting. `default_steps(model, keep_prose_findings=True)` keeps the model's findings of ordinary words of a sentence; the redactor takes no such setting. `default_steps(model, naming_words=words)` gives your naming words to the allowlist, to the rule stages that read them and to `drop_prose`, as `Redactor.default` does.

The opt-in `PasswordShapes` stage, which finds passwords with no naming word by the character classes they mix, is not among the default steps. The default rules hold `LonePasswords`, which reports the same shape only where a password stands alone on its line or in a code span beside an account ([Rules](rules.md#lonepasswords)). Add `PasswordShapes` the same way, `Redactor([*default_steps(model), PasswordShapes()])`, after reading why it is opt-in ([Rules](rules.md#passwordshapes)).

To change any other setting of a rule, to use a second model or to set your own order, vetoes and confirmations, build the steps yourself ([A pipeline under full control](pipeline.md#a-pipeline-under-full-control)).

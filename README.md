<h1 align="center">
  <img alt="Secret Redactor" src="https://raw.githubusercontent.com/alex-feel/secret-redactor/main/.github/images/banner.svg" width="600">
</h1>

Secret Redactor removes secrets from text people wrote, such as chat messages, tickets and notes, and replaces each one with a placeholder that names its kind and a number, such as `[redacted password 1]`. Run it on a text before you store it, log it or pass it to a language model.

It looks for passwords, tokens, API keys, private keys, and credentials inside URLs and connection strings, and for nothing else. It is not a tool for personal data in general: it does not look for names, email addresses or phone numbers.

A redactor runs a pipeline of stages. The default pipeline runs a token-classification model and a set of deterministic rules, and you can add stages of your own, use a second model, or set the order, vetoes and confirmations yourself.

## Install

```text
pip install secret-redactor
```

or, in a project managed with uv:

```text
uv add secret-redactor
```

The core install brings the default model stage and the rule stages. Two extras add stages that run a model of your own choice through ONNX Runtime or PyTorch; install them only when you use those stages:

```text
pip install 'secret-redactor[onnx]'
pip install 'secret-redactor[transformers]'
```

`pyproject.toml` lists the Python versions and dependency versions the package supports, and [Platforms](https://github.com/alex-feel/secret-redactor/blob/main/docs/models.md#platforms) lists where each extra installs.

## Fetch the model

The package does not ship the default model's files. Download them once into a directory of your choice:

```text
python -m secret_redactor fetch-model models/pii-large
```

The command checks the size and SHA-256 of every file against the manifest the package pins. A connection that stops sending data for longer than [the download timeout](https://github.com/alex-feel/secret-redactor/blob/main/docs/models.md#the-download-timeout) fails the fetch instead of hanging it. Redacting never opens a connection, so a machine without network access runs the default pipeline once you copy the directory onto it.

## Redact a text

```python
from secret_redactor import Redactor

redactor = Redactor.default('models/pii-large')
clean = redactor.redact('the staging password is `...`, rotate it')
```

With a password of letters and digits such as a generator makes in place of `...`, `clean` reads ``the staging password is `[redacted password 1]`, rotate it``. A password shorter than eight characters or made only of letters is [left to the model](https://github.com/alex-feel/secret-redactor/blob/main/docs/rules.md#what-is-left-to-the-model), which replaces what it finds as `[redacted secret 1]` and can miss it. Building the redactor loads and checks the model, so build one and reuse it for every text; it serves any number of threads at once.

## Look before you replace

`find` reports what `redact` would replace, without changing the text:

```python
for finding in redactor.find('the staging password is `...`, rotate it'):
    print(finding.kind, finding.start, finding.end, finding.stages, finding.placeholder)
```

Each finding carries its kind, its offsets into the text, the stages that found it and its placeholder, and never the secret itself. `redact_with_findings` returns the redacted text and the findings from one run of the pipeline.

## Use it from asyncio

`aredact`, `afind` and `aredact_with_findings` run the pipeline in a worker thread, so a slow call never blocks the event loop. The library sets no time limit on a call; put your own bound around it when your service needs one:

```python
import asyncio


async def redact_in_time(text: str) -> str:
    async with asyncio.timeout(5):
        return await redactor.aredact(text)


clean = asyncio.run(redact_in_time('the staging password is `...`, rotate it'))
```

## Choose the placeholder form

Placeholders follow the template `[redacted {kind} {n}]` unless you pass a form of your own. The number counts the secrets of one kind in one text, and a value that occurs more than once gets the same placeholder each time.

```python
from secret_redactor import PlaceholderFormat

form = PlaceholderFormat('<<{kind} #{n}>>')
with Redactor.default('models/pii-large', placeholder=form) as custom:
    clean = custom.redact('the staging password is `...`, rotate it')
```

The redactor never reports a placeholder of its own form as a secret. [Placeholders](https://github.com/alex-feel/secret-redactor/blob/main/docs/placeholders.md) gives the rules a template follows and what a second pass over redacted text does.

## Close the redactor

The redactor holds the loaded model until you close it:

```python
redactor.close()
```

A redactor used as a context manager, as in the previous example, closes when its `with` block ends. After closing, every call raises `RedactorClosedError`.

## Documentation

- [Getting started](https://github.com/alex-feel/secret-redactor/blob/main/docs/getting-started.md): install, fetch the model, work offline, and what the default pipeline runs, including the `naming_words` setting for the words that name a secret in other languages and the names of public verification records.
- [The pipeline](https://github.com/alex-feel/secret-redactor/blob/main/docs/pipeline.md): steps and their order, `veto`, `confirm`, `widen`, `drop_prose` and `StandIn`, how findings merge, and a pipeline under full control.
- [Rules](https://github.com/alex-feel/secret-redactor/blob/main/docs/rules.md): each built-in rule stage with its settings, the naming-word data, the token shapes, the allowlist, and the opt-in `PasswordShapes` stage.
- [Models](https://github.com/alex-feel/secret-redactor/blob/main/docs/models.md): the default model stage, its files and their checks, the ONNX Runtime and transformers stages, and platform notes.
- [Placeholders](https://github.com/alex-feel/secret-redactor/blob/main/docs/placeholders.md): the form, kind words, numbering, repeated values, and a second pass over redacted text.
- [Writing a stage](https://github.com/alex-feel/secret-redactor/blob/main/docs/stages.md): the stage protocol and its contract.
- [Using the redactor from asyncio](https://github.com/alex-feel/secret-redactor/blob/main/docs/async.md): the worker thread, errors, cancellation and your own timeout.
- [Benchmark](https://github.com/alex-feel/secret-redactor/blob/main/docs/benchmark.md): the generated cases, the metrics, and how to reproduce [the results table](https://github.com/alex-feel/secret-redactor/blob/main/benchmark/results.md) and [a comparison with Betterleaks](https://github.com/alex-feel/secret-redactor/blob/main/benchmark/comparison.md).

No detector finds every secret. [SECURITY.md](https://github.com/alex-feel/secret-redactor/blob/main/SECURITY.md) says what the library does not promise and how to report a problem privately. [CONTRIBUTING.md](https://github.com/alex-feel/secret-redactor/blob/main/CONTRIBUTING.md) covers the development setup, the quality gate and the tests.

## The default model

The default model stage runs [newmean-ai/pii-large](https://huggingface.co/newmean-ai/pii-large), published by newmean.ai under the Apache License 2.0, through the [newmean-pii](https://pypi.org/project/newmean-pii/) package. [Model licenses and attribution](https://github.com/alex-feel/secret-redactor/blob/main/docs/models.md#model-licenses-and-attribution) covers its terms and the mention the publisher asks for when you use the model in a product.

## License

Secret Redactor is released under the MIT License; see [LICENSE](https://github.com/alex-feel/secret-redactor/blob/main/LICENSE). [THIRD_PARTY_NOTICES.md](https://github.com/alex-feel/secret-redactor/blob/main/THIRD_PARTY_NOTICES.md) lists the third-party material it adapts or uses.

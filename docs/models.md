# Models

Secret Redactor finds secrets with rule stages and with model stages. This page covers the default model stage, how you get its files, what checks them, the ONNX Runtime stage that runs the same model or one of your own, the transformers stage that runs a token-classification model on PyTorch, how both of those stages read a model's output, and the license terms that come with the model files.

## The default model stage

`NewmeanStage` runs the [newmean-ai/pii-large](https://huggingface.co/newmean-ai/pii-large) token-classification model through the [newmean-pii](https://pypi.org/project/newmean-pii/) package, a core dependency of this library. The model knows many kinds of personal data, and the stage asks it for one label only, `SECRET`. It checks the label again on every span the package returns, so a name, an email address or a phone number never becomes a finding. Each span the stage reports has the fallback kind `secret`, which a rule stage can refine when it flags the same characters with a more specific kind.

```python
from secret_redactor.stages import NewmeanStage

with NewmeanStage('models/pii-large') as model:
    spans = model.detect('the staging password is ..., rotate it')
```

The package has a regular-expression layer of its own; the stage leaves it off, because this library's rule stages own deterministic detection.

`sensitivity` is the package's own threshold setting, passed through unchanged. A value above 0 makes the model flag more text, with fewer misses and more harmless text flagged; a value below 0 makes it flag less. Useful values lie between about -1 and 1, and the default is 0. A value that is not a finite number raises `ConfigurationError`.

The stage loads and verifies the model files when you build it, so a bad directory fails there, before the first request. It holds the loaded model until you call `close()` or leave its `with` block; after that, `detect` raises `RedactorClosedError`. A stage you build yourself stays yours to close, even after you pass it to a `Redactor`.

One stage can serve any number of threads at once. The newmean-pii package documents its redactor as safe to share and releases the GIL while the model runs, so threads detect in parallel.

### One package version, one model version

Each newmean-pii release loads exactly one model version and compiles the size and SHA-256 of the files it loads into its native core. A newer release can therefore reject files that an older one accepts. For that reason `pyproject.toml` pins newmean-pii to one exact version, and `src/secret_redactor/_manifest.py` pins the model files that version loads. Moving to a new model takes a library release that moves both together. When the installed package loads a model version other than the one the manifest names, building the stage raises `ModelFilesError`.

## Getting the model files

The package does not ship the model files. Download them once into a directory of your choice:

```text
python -m secret_redactor fetch-model models/pii-large
```

or from Python:

```python
from secret_redactor import fetch_model

model_dir = fetch_model('models/pii-large')
```

Both download every file the manifest pins, from the pinned commit of the model repository on Hugging Face. They create the directory when it is missing. They keep a file already in the directory that matches its pin, with no download, and delete and download again a file that does not match. The command prints one line per file to standard error and exits with status 1 when a file cannot be fetched. The function prints nothing and raises `FetchError` naming the file. Downloads honor the `HTTP_PROXY` and `HTTPS_PROXY` environment variables.

The download writes each file to a `.part` file next to its final name, hashes it as it arrives, and moves it into place only once its size and SHA-256 match the pin. A failed or corrupt download therefore leaves neither a `.part` file nor an unverified file under a final name, and files fetched before the failure stay in place.

The download is the only network access in the library. `NewmeanStage` and `Redactor.default` read the files from the directory you pass and never download anything, so a machine without network access runs them once you copy the fetched directory onto it.

### The download timeout

When a connection stops sending data, the fetch fails instead of hanging. The timeout is the number of seconds a connection may go without data, and it applies to connecting and to every read. It does not bound the whole download, so a large file on a slow link completes as long as data keeps arriving. The default is 10 seconds, the same default the model host's own Hugging Face Hub client uses for a file download: enough room for a slow network, short enough to notice a connection that went quiet. Set it with `--timeout SECONDS` on the command line or `timeout=` in Python. A value of `0` on the command line, or `0` or `None` in Python, waits without limit:

```text
python -m secret_redactor fetch-model models/pii-large --timeout 60
```

```python
model_dir = fetch_model('models/pii-large', timeout=None)
```

A connection that goes longer than the timeout without data fails with `FetchError` naming the file and the seconds it waited. When the operating system gives up on a connection first, which it can do well before the timeout runs out, the error carries the operating system's own message and claims no wait. Like any other failed download, it leaves no `.part` file and no unverified file behind. A negative or non-finite timeout raises `ConfigurationError` in Python, and the command rejects it with status 2, before anything is downloaded.

## The manifest

`src/secret_redactor/_manifest.py` lists the model repository, the commit the model version's tag names, the model version, and the files below with their sizes and SHA-256:

- `onnx/model_q4e.onnx`, the model weights;
- `tokenizer.web.json`, the tokenizer the newmean-pii package loads;
- `tokenizer.json` and `config.json`, which describe the same model in the standard tokenizer and configuration formats;
- `LICENSE` and `NOTICE`, the model's license terms, written beside the weights.

The manifest names a commit rather than a tag, so a tag moved later cannot change the bytes you download.

## What is verified, and by whom

| Check | Files | When |
| --- | --- | --- |
| The newmean-pii native core checks size and SHA-256 | `onnx/model_q4e.onnx` and `tokenizer.web.json` | every time `NewmeanStage` loads the model |
| `fetch_model` checks size and SHA-256 | every file the manifest lists | when it writes or keeps each file |
| `OnnxTokenClassifier.newmean` checks size and SHA-256 | `onnx/model_q4e.onnx`, `tokenizer.json` and `config.json` | every time it builds the stage |
| The library's test suite compares the manifest with the package's own pins | the two files the package loads, and the model version | on every test run, with no model files present |

When the package rejects a file, `NewmeanStage` raises `ModelFilesError` with the package's message, which names the file, followed by the line `run: python -m secret_redactor fetch-model <dir>`. Running that command replaces the damaged or missing file. `OnnxTokenClassifier.newmean` ends its `ModelFilesError` with the same line.

## The ONNX Runtime route

The `onnx` extra adds `OnnxTokenClassifier`, a stage that runs a token-classification model exported to ONNX through [ONNX Runtime](https://onnxruntime.ai/). The extra installs onnxruntime, tokenizers and numpy, and no torch:

```text
pip install 'secret-redactor[onnx]'
```

Import the stage from its own module. Importing `secret_redactor` or `secret_redactor.stages` never imports onnxruntime, tokenizers or numpy, and importing `secret_redactor.stages.onnx` without the extra raises `ImportError` with the install command.

### The default model through ONNX Runtime

`OnnxTokenClassifier.newmean(model_dir)` runs the default model's weights from the directory `fetch_model` fills, without the newmean-pii package:

```python
from secret_redactor.stages.onnx import OnnxTokenClassifier

with OnnxTokenClassifier.newmean('models/pii-large') as model:
    spans = model.detect('the staging password is ..., rotate it')
```

Like `NewmeanStage`, it reports only the model's `SECRET` label, with the fallback kind `secret`, and its name is `newmean-onnx`. Before it loads anything, it checks `onnx/model_q4e.onnx`, `tokenizer.json` and `config.json` against the sizes and SHA-256 in the manifest.

The two routes run the same weights, and on texts built by the benchmark's generator they find the same secrets: a secret counts as found when a span shares at least one character with it. The test suite compares the two routes this way on every run that has the model files and the `onnx` extra, over generated texts as they come and over generated passwords set in the three shapes listed below. The model sometimes tags only part of a secret. The two routes then cover the same characters in most cases, but in a few the default route covers more of the secret, or all of it, because the package's whole-word widening fills in characters the ONNX route leaves out.

The edges of a span can still differ, because newmean-pii adjusts spans in its native code before it returns them, and the ONNX route decodes the model's tags as they come:

- newmean-pii widens a span to the whole word around it. When the model tags a secret glued to a word, such as a password right before or after a word with no space between them, and the tagged part stops short of the word's edge, the default route can return more of that word than the ONNX route. URLs and long tokens show the same effect when the model tags only part of them: the default route returns the whole token.
- newmean-pii leaves emoji out of spans by default. When an emoji and its skin-tone modifier sit right after a secret, the ONNX route can include them in the span, or include the emoji and stop before the modifier.
- newmean-pii widens a span to whole grapheme clusters. When a combining mark follows the last letter of a secret, the default route includes the mark and the ONNX route stops before it.

With the package's whole-word widening and emoji exclusion turned off, the two routes returned identical spans on every generated text compared. In the emoji and combining-mark texts that still differed, the ONNX span ended inside a grapheme cluster, before a combining mark or between an emoji and its modifier, and the package's span ran on to the end of that cluster. The comparison ran on one platform with the CPU execution provider, and every text in it fit in one window, so it says nothing about how the routes join the windows of a long text. Read the list above as the kinds of difference to expect, not as an exact list.

In this comparison, [`widen`](pipeline.md#widenstep) removed these differences. It grows each finding to the token components it shares a character with, and wrapped in it the two routes reported the same findings on every text compared, the three shapes above included. The test suite checks this on the same runs.

### Your own ONNX model

`OnnxTokenClassifier` runs any token-classification model whose directory holds an ONNX file, a `tokenizer.json` that the [tokenizers](https://pypi.org/project/tokenizers/) package reads, and a `config.json` whose `id2label` names the model's tags in BIO form, such as `O`, `B-PASSWORD` and `I-PASSWORD`:

```python
from secret_redactor import Kind
from secret_redactor.stages.onnx import OnnxTokenClassifier

labels = {'PASSWORD': Kind.PASSWORD, 'AUTH_TOKEN': Kind.TOKEN, 'SECRET_KEY': Kind.API_KEY}
with OnnxTokenClassifier('models/second-model', labels, model_file='onnx/model.onnx') as model:
    spans = model.detect('the staging password is ..., rotate it')
```

`labels` maps each model label, the tag without its `B-` or `I-` prefix, to the kind its spans get. The stage drops every label the mapping leaves out, so the mapping is also the filter that keeps personal-data labels out of your findings. The label names above are the kind a third-party model may carry; use the names your model's `config.json` lists.

The other settings:

- `model_file` is the path of the ONNX file inside the directory, `model.onnx` by default.
- `window` and `stride` set how the stage cuts long texts, as [the decoding section](#how-the-onnx-and-transformers-stages-read-a-models-output) describes. When you leave them out, the stage reads `window` and `stride` from `config.json`, and falls back to 256 and 64, the values of the publisher's reference decoder.
- `special_tokens` names the tokens that open, close and pad each window, as `(bos, eos, pad)`. When you leave it out, the stage takes the first and last special tokens of the single-sequence template in the tokenizer's post-processor, and the padding token from the tokenizer's padding settings. When the tokenizer has no such template or no padding token, building the stage raises `ConfigurationError`, and so does a given token the tokenizer does not know. `OnnxTokenClassifier.newmean` passes `('<s>', '</s>', '<pad>')`, because the default model's `tokenizer.json` names no padding token.
- `providers` lists the ONNX Runtime execution providers in order of preference, `('CPUExecutionProvider',)` by default.
- `verify` maps file paths inside the directory to their size in bytes and SHA-256, and the stage checks each before it loads anything. ONNX Runtime checks nothing itself.
- `name` is the stage name, `onnx` by default.

The stage feeds the model `input_ids` and `attention_mask` as 64-bit integers, and a `token_type_ids` input of zeros when the model declares one. It ignores any truncation or padding that `tokenizer.json` sets, so it never cuts a text short. Building the stage raises `ModelFilesError` for a missing file, a `config.json` that is not a JSON object or has no `id2label` numbering its tags from 0, a `tokenizer.json` the tokenizers package cannot read, a model file ONNX Runtime cannot load, or a model without the `input_ids` and `attention_mask` inputs. When tokenizers or ONNX Runtime reported the problem, its error is the cause of the `ModelFilesError` and its message is quoted.

One stage can serve any number of threads at once. ONNX Runtime lets several threads run one inference session at the same time, the tokenizers package encodes under a read lock, and the stage changes neither after you build it. `close()` releases the session; after that, `detect` raises `RedactorClosedError`.

## The transformers stage

The `transformers` extra adds `TransformersTokenClassifier`, a stage that runs a token-classification model through the [transformers](https://pypi.org/project/transformers/) library on [PyTorch](https://pytorch.org/). The extra installs transformers, torch, tokenizers and numpy:

```text
pip install 'secret-redactor[transformers]'
```

Import the stage from its own module. Importing `secret_redactor` or `secret_redactor.stages` never imports torch or transformers, and importing `secret_redactor.stages.transformers` without the extra raises `ImportError` with the install command.

The stage loads a model from a directory that holds it the way transformers saves one: `config.json`, whose `id2label` names the model's tags in BIO form, the weights, and the tokenizer files. Give it a label mapping, as for the ONNX stage:

```python
from secret_redactor import Kind
from secret_redactor.stages.transformers import TransformersTokenClassifier

labels = {'PASSWORD': Kind.PASSWORD, 'AUTH_TOKEN': Kind.TOKEN, 'SECRET_KEY': Kind.API_KEY}
with TransformersTokenClassifier('models/second-model', labels) as model:
    spans = model.detect('the staging password is ..., rotate it')
```

`labels` maps each model label, the tag without its `B-` or `I-` prefix, to the kind its spans get, and the stage drops every label the mapping leaves out. A model trained to find personal data as well as secrets therefore reports only the secret labels you map. The label names above are examples; use the names in your model's `config.json`.

The other settings:

- `window` is the most tokens the model reads at once, the opening and closing tokens included. When you leave it out, the stage takes the smaller of the tokenizer's `model_max_length` and the number of positions the model can address. For a BERT-style model that number is the configuration's `max_position_embeddings`. A RoBERTa-family model numbers its tokens from one past its padding index and never uses the positions up to it, so the stage subtracts them: such a model with 514 position embeddings and padding index 1 reads 512 tokens at once.
- `stride` is the number of tokens consecutive windows share, a quarter of the window by default, rounded down.
- `device` is the PyTorch device the model runs on, `cpu` by default. A device PyTorch cannot use, such as an unknown device type or `cuda` with the CPU-only wheels described below, raises `ConfigurationError` with the PyTorch error as its cause.
- `name` is the stage name, `transformers` by default.

The stage reads only the directory you give it. It never downloads anything, so a Hugging Face Hub id such as `bert-base-cased` raises `ModelFilesError` unless a directory of that name exists. To use a model from the Hub, download it once, for example with `hf download <repo> --local-dir models/second-model`, and pass the directory.

The tokenizer must be a fast tokenizer, one that the tokenizers package runs, because only a fast tokenizer reports where each token sits in the text. A directory with a `tokenizer.json`, or with vocabulary files that transformers converts to a fast tokenizer, works; a tokenizer that only has a slow implementation raises `ConfigurationError`. The windows open with the tokenizer's classification token, or its beginning-of-sequence token when it has none, close with its separator token or end-of-sequence token, and pad with its padding token; a tokenizer missing one of the three raises `ConfigurationError` naming it. The stage ignores any truncation or padding the tokenizer files set, so it never cuts a text short.

Building the stage raises `ModelFilesError` when the path is not a directory, when the directory holds no tokenizer files, when the `id2label` of `config.json` does not number its tags from 0 without gaps, or when transformers cannot load the configuration, the weights or the tokenizer. In the last case the transformers error is the cause of the `ModelFilesError` and its message is quoted. Weights saved in 16-bit floating point work, because the stage converts the model's scores to 32-bit floats before it decodes them.

The stage runs the model in evaluation mode under `torch.inference_mode()`, with 64-bit `input_ids` and `attention_mask`. It does not use the transformers `pipeline`: the pipeline groups tokens into words by a fallback guess when the tokenizer has no subword prefix, and it merges the chunks of a long text in its own way rather than by the edge-distance rule below.

One stage can serve any number of threads at once. Tokenizing runs in parallel, because the stage encodes through the tokenizers package, which encodes under a read lock, and it changes no tokenizer setting after you build it. The model runs one call at a time under a lock, so the stage never relies on one PyTorch module running in several threads at once; PyTorch spreads each call over the machine's cores itself. `close()` releases the model; after that, `detect` raises `RedactorClosedError`.

### PyTorch without the CUDA packages

On Linux, the torch wheels on PyPI depend on NVIDIA's CUDA packages, a large download that a machine without an NVIDIA GPU never uses. PyTorch publishes CPU-only wheels on its own package index. With uv, point torch at that index in your project's `pyproject.toml`:

```toml
[[tool.uv.index]]
name = "pytorch-cpu"
url = "https://download.pytorch.org/whl/cpu"
explicit = true

[tool.uv.sources]
torch = [{ index = "pytorch-cpu" }]
```

`explicit = true` keeps uv from taking any other package from that index. With pip, install torch from that index before the extra, so the extra finds it already in place:

```text
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install 'secret-redactor[transformers]'
```

The [uv guide to PyTorch](https://docs.astral.sh/uv/guides/integration/pytorch/) covers CUDA builds and per-platform choices.

## How the ONNX and transformers stages read a model's output

Both stages decode the model's output the same way. The decoding follows the algorithm of the [reference decoder](https://github.com/newmean-ai/pii/blob/main/js/src/decode.ts) that newmean-ai publishes with its models. The code in this library is an independent implementation written from a description of that algorithm.

1. The tokenizer encodes the text without special tokens. A text of more than `window - 2` tokens is cut into windows of `window - 2` tokens that start at 0 and advance by `window - 2 - stride` until the last `stride` tokens of the text lie inside a window, so consecutive windows share `stride` tokens. Each window gets the opening and closing token around it, and the stage sends the windows to the model in batches of up to eight, padding short windows with the padding token and an attention mask of 0.
2. Each token takes the tag with the highest score in the window where it sits farthest from the window's edge, and the earlier window when two are equally far. The stage averages no scores.
3. The tags become spans over the tokenizer's character offsets, skipping tokens with no width. `O` ends a span. A tag continues the open span when its label matches and it does not start with `B-`; any other tag opens a new span, so an `I-` tag with no span before it opens one. Spans of the same label with only whitespace between them merge into one.

The window must be longer than `stride + 2`; a shorter one raises `ConfigurationError`, because the windows could not advance.

## Platforms

newmean-pii publishes wheels for Linux on x86-64 and arm64, macOS on arm64 and x86-64, and Windows on x86-64. The wheels use the stable ABI, so one wheel serves every supported CPython version. Other platforms, such as Linux with musl or Windows on arm64, build the package from its source distribution, which needs a C compiler.

The Windows wheel runs a portable matrix kernel without the vector instructions the Linux and macOS wheels use, so long texts take markedly longer on Windows. The [newmean-pii package description](https://pypi.org/project/newmean-pii/) documents the kernels each platform runs.

The `onnx` extra installs only where onnxruntime publishes a wheel, because onnxruntime publishes no source distribution. Its current release has wheels for Linux on x86-64 and arm64 with glibc, macOS on arm64, and Windows on x86-64 and arm64. It has none for Linux with musl, for macOS on x86-64, or for CPython 3.15, so the extra does not install on CPython 3.15 until onnxruntime ships a wheel there. The [onnxruntime release files](https://pypi.org/project/onnxruntime/#files) list the current wheels. onnxruntime runs the quantized weights of the default model, `onnx/model_q4e.onnx`, on arm64 as it does on x86-64: the model jobs of `.github/workflows/test.yml` run the tests of `OnnxTokenClassifier.newmean` on both, and that file lists their platforms.

The `transformers` extra installs where torch publishes a wheel; the [torch release files](https://pypi.org/project/torch/#files) and the [CPU-only index](https://download.pytorch.org/whl/cpu/torch/) list them.

## Model licenses and attribution

The model files are published under the Apache License 2.0. Secret Redactor does not include or redistribute them: you download them yourself, and the download writes the model's `LICENSE` and `NOTICE` beside the weights, so every copy of the directory carries the terms.

The model's publisher makes a request in its `NOTICE` file. It is a request, not a license condition: if you use the models in a product, the publisher asks for a "Powered by newmean.ai" mention, linking to <https://newmean.ai>, in your documentation or in an about, licenses or settings screen.

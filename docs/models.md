# Models

secret-redactor finds secrets with rule stages and with model stages. This page covers the default model stage, how you get its files, what checks them, and the license terms that come with them.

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

A connection that goes longer than the timeout without data fails with `FetchError` naming the file. Like any other failed download, it leaves no `.part` file and no unverified file behind. A negative or non-finite timeout raises `ConfigurationError` in Python, and the command rejects it with status 2, before anything is downloaded.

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
| The library's test suite compares the manifest with the package's own pins | the two files the package loads, and the model version | on every test run, with no model files present |

When the package rejects a file, `NewmeanStage` raises `ModelFilesError` with the package's message, which names the file, followed by the line `run: python -m secret_redactor fetch-model <dir>`. Running that command replaces the damaged or missing file.

## Platforms

newmean-pii publishes wheels for Linux on x86-64 and arm64, macOS on arm64 and x86-64, and Windows on x86-64. The wheels use the stable ABI, so one wheel serves every supported CPython version. Other platforms, such as Linux with musl or Windows on arm64, build the package from its source distribution, which needs a C compiler.

The Windows wheel runs a portable matrix kernel without the vector instructions the Linux and macOS wheels use, so long texts take markedly longer on Windows. The [newmean-pii package description](https://pypi.org/project/newmean-pii/) documents the kernels each platform runs.

## Model licenses and attribution

The model files are published under the Apache License 2.0. secret-redactor does not include or redistribute them: you download them yourself, and the download writes the model's `LICENSE` and `NOTICE` beside the weights, so every copy of the directory carries the terms.

The model's publisher makes a request in its `NOTICE` file. It is a request, not a license condition: if you use the models in a product, the publisher asks for a "Powered by newmean.ai" mention, linking to <https://newmean.ai>, in your documentation or in an about, licenses or settings screen.

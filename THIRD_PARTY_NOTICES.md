# Third-party notices

## gitleaks

The token-shape rules in `src/secret_redactor/stages/_token_shapes_data.py` are adapted from the rule set of [gitleaks](https://github.com/gitleaks/gitleaks) at tag v8.30.1, apart from the shapes that file names as written from a provider's published URL form, token formats or key prefixes, or from the form a provider's tokens take. That file lists the gitleaks rule ids it adapts. gitleaks is distributed under the MIT License:

```text
MIT License

Copyright (c) 2019 Zachary Rice

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## The default model

This package does not include or redistribute the files of its default model, [newmean-ai/pii-large](https://huggingface.co/newmean-ai/pii-large). They are published under the Apache License 2.0, and you download them yourself with `fetch_model` or `python -m secret_redactor fetch-model DIR`; the download writes the model's own `LICENSE` and `NOTICE` files beside them. Redaction reads the files from a local directory and never downloads them.

The model's publisher makes this request in its `NOTICE` file, and it is a request, not a license condition:

```text
Attribution request (not a license condition): if you use the SDK or the models in a product, we would appreciate a
"Powered by newmean.ai" mention (linking to https://newmean.ai) in your documentation or an about, licenses or settings screen.
```

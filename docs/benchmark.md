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

The cases take the categories in turn, and the language changes after each full round of categories, so a set holds every category in every language once it has at least three rounds of cases. Each case seeds its own random generator from the seed and its index. A smaller set is therefore the start of a larger one with the same seed, and the cases do not depend on the process's hash seed or on the order you generate them in. The provider-token cases take the built-in token shapes in turn, one shape per round of categories, so the default set holds a token of every shape.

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
| `url-userinfo` | a password in the userinfo of a URL, percent-encoded as URLs require |
| `connection-string` | a password in a keyword connection string, quoted when it holds a semicolon |
| `env-block` | a `.env` block with a quoted password and a token |
| `authorization-header` | the value of an `Authorization` or API key header |
| `curl-user` | the password in `curl -u 'user:password'` |
| `curl-header` | a header value in `curl -H` |
| `private-key` | a private key block |
| `long-message` | about 4,000 characters of ordinary chat with a password in the last sentence |

The label covers the secret value only: never the naming word, the header name, the quotes around the value or the rest of the URL. Where a URL percent-encodes a password, the label covers the encoded form, because that form is what the text holds.

### Negative categories

| Category | What the text holds |
| --- | --- |
| `chat` | ordinary sentences |
| `identifier` | commit ids, short commit ids, digests, UUIDs, wheel file names, Markdown links with anchors, header names, version numbers, addresses with ports, e-mail addresses with and without digits, long file paths, container image references with a tag, and setting lines such as `LONG_SETTING_NAME=10` |
| `naming-word` | a naming word with no secret, such as `password: see the vault entry` or `api_key: <your key here>` |
| `documentation` | documentation text with Markdown links, backticked identifiers, command-line flags, and the words `passes` and `token` before identifiers |
| `must-stay` | package-index URLs with a `#sha256=` fragment, download links with a long random path segment, bare provider prefixes, and placeholders with small numbers |

## The metrics

`benchmark/score.py` scores what a configuration predicts against the labels. A prediction for a case is its predicted spans, as start and end offsets into the text, plus whether a second redaction of the redacted text changed it.

- The covered fraction of a secret is the number of its characters inside the union of the predicted spans, divided by its length.
- A positive case is caught when every secret's covered fraction is at least the caught fraction, 0.8 by default. The bar is a setting, kept at that default so the figures compare with common practice. The case is fully masked when every secret's covered fraction is 1, and a fully masked case also counts as caught. It is partial when it is not caught but some secret is covered above 0, and missed otherwise.
- A negative case is flagged when it gets any predicted span. Three spans in one case still count as one flagged case.
- Leak % is the share of secret characters outside every predicted span. Over-masking % is the share of characters outside secrets that a predicted span covers. Both sum characters over the cases before dividing, and both read 0 when nothing could be counted.
- Second-pass changes counts the cases where redacting the redacted text changed it. For a pipeline of the built-in rule stages the library guarantees no change by construction: no rule reports anything in a token that a placeholder borders or whose `;` could start a parameter name that runs into one, `Entropy` and `PasswordShapes` test no token that would hold the `=` of such a name running on behind the placeholder, every value ends before a `;` at which a parameter name of several words starts, and a private key block counts as one line where a shell command starts ([Placeholders](placeholders.md#a-second-pass)). For a pipeline with a model stage this column is the measurement.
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

The example passes no second-pass result, so its second-pass column reads 0. To measure it, redact each redacted text again and pass `second_pass_changed` for each case.

# Secret Redactor and Betterleaks

This page records one measurement, made on 2026-12-31, and is rendered from [`comparison.json`](comparison.json) alone by `python -m benchmark`. The metrics are defined in [the benchmark documentation](../docs/benchmark.md#the-metrics); how each row was measured is in [Comparing another redactor](../docs/benchmark.md#comparing-another-redactor).

- Secret Redactor 0.2.0, commit `5815e80e60ba75b1ca4b180325ad78fb18e8deb4`
- Betterleaks 2.0.3 (`betterleaks-cli==2.0.3,sha256:4420aa9c434a25b0cc5ad9e68b61627cbb058c5a9714d58e16d8271c4bd17fe4`), source [https://github.com/betterleaks/betterleaks](https://github.com/betterleaks/betterleaks) at tag `v2.0.3`, commit `bc75d2b1c15aa90276023ec7fd4c61ef5853af76`
- Platform: Linux x86_64, CPython 3.14
- Caught fraction: 0.8

## Reproducing and updating this page

Nothing updates this page on its own, and no automated check repeats the measurement: the page holds the rows of the versions and commits named above. [Comparing another redactor](../docs/benchmark.md#comparing-another-redactor) says which tree those rows are reproduced on and gives the commands, and the steps that measure and render the page anew for other versions.

## What was compared, and why this tool

Secret Redactor takes a text people wrote, such as a chat message or a tracker comment, and returns it with each secret replaced by a numbered placeholder. [Betterleaks](https://github.com/betterleaks/betterleaks) is a secrets scanner. Since version 2.0.0 it has a `redact` command that reads a text on standard input and writes it back with the secrets it finds replaced, so it can be given the same job. Gitleaks 8.30.1 detects secrets and reports them: its `stdin` command detects secrets in piped text, its `--redact` option hides the found secrets in its own logs and output, and its command list has no command that writes the scanned text back. That is why the comparison uses Betterleaks.

Every Betterleaks row gives `betterleaks redact` one text per call, on standard input, with the configuration built into the program. One call sets `--replacement` to a marker so that the replaced spans can be read back; a call without that option must replace the same spans, and a further call on that output shows whether a second pass changes it. A call that fails is an error and stops the row; it is never counted as a miss. The command's arguments, the version and the digest of the binary are stored with the data.

## The benchmark's own cases

These are the 2,000 cases the benchmark generates from seed 20261208 at commit `5815e80e60ba75b1ca4b180325ad78fb18e8deb4`, the cases [the results table](results.md) was measured on at that commit. The library's rows here are those of that commit; the results table follows the main branch, so its cases and its rows can differ from these. This project wrote the generator and built its rule stages against the same kinds of text. In the categories where a word names the password (`named-password`, `login-password`, `human-password` and `long-message`) about half of those words are Russian, a language the library ships naming words for. Read the rows with that in mind.

| Configuration | Cases | Caught | Fully masked | Partial | Missed | Flagged | Leak % | Over-masking % | Placeholders reported |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| betterleaks | 2,000 | 651 | 648 | 42 | 782 | 6 | 12.15 | 0.45 | 0 |
| betterleaks+model | 2,000 | 1,270 | 1,159 | 103 | 102 | 50 | 1.79 | 2.41 | 0 |
| rules | 2,000 | 1,222 | 1,216 | 0 | 253 | 4 | 2.48 | 0.03 | 0 |
| model | 2,000 | 1,132 | 968 | 185 | 158 | 49 | 3.12 | 2.11 | 0 |
| default | 2,000 | 1,397 | 1,396 | 2 | 76 | 25 | 0.73 | 0.21 | 0 |

| Category | Positives | Betterleaks | rules | default |
| --- | --- | --- | --- | --- |
| named-password | 106 | 13 | 83 | 98 |
| unnamed-password | 106 | 0 | 0 | 61 |
| login-password | 106 | 10 | 45 | 88 |
| human-password | 106 | 9 | 43 | 99 |
| provider-token | 106 | 72 | 106 | 106 |
| query-token | 105 | 28 | 105 | 105 |
| url-userinfo | 105 | 19 | 105 | 105 |
| connection-string | 105 | 53 | 105 | 105 |
| env-block | 105 | 83 | 105 | 105 |
| authorization-header | 105 | 51 | 105 | 105 |
| curl-user | 105 | 104 | 105 | 105 |
| curl-header | 105 | 104 | 105 | 105 |
| private-key | 105 | 105 | 105 | 105 |
| long-message | 105 | 0 | 105 | 105 |

| Category | Positives | Both | Betterleaks only | rules only | Neither |
| --- | --- | --- | --- | --- | --- |
| named-password | 106 | 13 | 0 | 70 | 23 |
| unnamed-password | 106 | 0 | 0 | 0 | 106 |
| login-password | 106 | 10 | 0 | 35 | 61 |
| human-password | 106 | 9 | 0 | 34 | 63 |
| provider-token | 106 | 72 | 0 | 34 | 0 |
| query-token | 105 | 28 | 0 | 77 | 0 |
| url-userinfo | 105 | 19 | 0 | 86 | 0 |
| connection-string | 105 | 53 | 0 | 52 | 0 |
| env-block | 105 | 83 | 0 | 22 | 0 |
| authorization-header | 105 | 51 | 0 | 54 | 0 |
| curl-user | 105 | 104 | 0 | 1 | 0 |
| curl-header | 105 | 104 | 0 | 1 | 0 |
| private-key | 105 | 105 | 0 | 0 | 0 |
| long-message | 105 | 0 | 0 | 105 | 0 |

Betterleaks caught no case that the library's rule stages missed. Its password rule reads a value after a name such as `password` and `:` or `=`, when a line end, a comment or one of `,` `;` `)` `}` `]` follows the value, and its rules name a secret in English. In the four password categories it catches no case written in Russian, and in any language it catches none of the passwords that have no naming word and none of the passwords at the end of a long message.

Of the 525 harmless cases Betterleaks replaces something in 6, the library's rule stages in 4 and its default pipeline in 25. Of all characters outside a secret, in every case of the set, Betterleaks replaces 0.45 %, the rule stages 0.03 % and the default pipeline 0.21 %.

The row `betterleaks+model` unites, per case, what Betterleaks replaces with what the library's model stage finds on the same text. It shows what the model stage adds to Betterleaks' rules: the union catches 1,270 cases against 651 for Betterleaks alone. The library's default pipeline catches 1,397 and replaces 0.21 % of the characters outside secrets against 2.41 % for the union: the pipeline's [allowlist](../docs/rules.md#allowlist) cuts harmless shapes out of the model's findings, and a plain union does not.

## The same cases without two things Betterleaks skips on purpose

Apart from a webhook address that is itself a provider token, every URL the generator writes names a host under `example.com`, `example.net` or `example.org`, and Betterleaks skips a credential in a URL on such a host by design. The generator also builds a JWT-shaped value as `ey` and random characters. A JWT starts with its encoded header, a JSON object; written the usual way, as `{"` and a name, it encodes as `eyJ`, and Betterleaks' JWT rule runs only on a text that holds those three letters. This variant renames each such host under the reserved `.test` domain, keeping its length, and gives each JWT-shaped value `J` as its third character; nothing else changes (800 cases changed). Betterleaks rates a credential on a `.test` host as low confidence. It replaces such a credential at its default setting, which these rows use, and leaves it at `--confidence=medium` or `high`.

| Configuration | Cases | Caught | Fully masked | Partial | Missed | Flagged | Leak % | Over-masking % | Second-pass changes | Placeholders reported |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| betterleaks@like-for-like | 2,000 | 731 | 728 | 42 | 702 | 6 | 10.23 | 0.45 | 0 | 0 |
| rules@like-for-like | 2,000 | 1,222 | 1,216 | 0 | 253 | 4 | 2.48 | 0.03 | 0 | 0 |
| model@like-for-like | 2,000 | 1,127 | 964 | 189 | 159 | 49 | 3.16 | 2.04 | 25 | 0 |
| default@like-for-like | 2,000 | 1,397 | 1,396 | 2 | 76 | 25 | 0.73 | 0.21 | 0 | 0 |

| Category | Positives | Betterleaks, generated | Betterleaks, like-for-like | rules, generated | rules, like-for-like |
| --- | --- | --- | --- | --- | --- |
| named-password | 106 | 13 | 13 | 83 | 83 |
| unnamed-password | 106 | 0 | 0 | 0 | 0 |
| login-password | 106 | 10 | 10 | 45 | 45 |
| human-password | 106 | 9 | 9 | 43 | 43 |
| provider-token | 106 | 72 | 73 | 106 | 106 |
| query-token | 105 | 28 | 28 | 105 | 105 |
| url-userinfo | 105 | 19 | 82 | 105 | 105 |
| connection-string | 105 | 53 | 53 | 105 | 105 |
| env-block | 105 | 83 | 83 | 105 | 105 |
| authorization-header | 105 | 51 | 67 | 105 | 105 |
| curl-user | 105 | 104 | 104 | 105 | 105 |
| curl-header | 105 | 104 | 104 | 105 | 105 |
| private-key | 105 | 105 | 105 | 105 | 105 |
| long-message | 105 | 0 | 0 | 105 | 105 |

Betterleaks catches 731 of these cases against 651 of the unchanged ones; the cases it gains are credentials in a URL, authorization headers and provider tokens. The rule stages' row is the same on both sets, case for case.

## Betterleaks' own rule tests

Betterleaks ships tests with each of its rules: lines a rule must match, with the secret it must find, and lines it must not match. These rows run both tools on the tests of the 506 rules its default configuration holds, read at run time from the tool's source at the commit above; this repository holds none of them. 3 tests that expect a finding on a file path and no value in the text are left out. Each line was written to test one rule, by the tool's authors. The two component kinds test rules that support another rule. Betterleaks never reports such a rule on its own: it runs one only for a match of the rule it supports.

| Kind of test | Lines | Betterleaks: replaced | Betterleaks: partly | Betterleaks: left | rules: replaced | rules: partly | rules: left | default: replaced | default: partly | default: left |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| match | 1,288 | 1,288 | 0 | 0 | 1,181 | 35 | 72 | 1,221 | 34 | 33 |
| match-component | 99 | 25 | 0 | 74 | 41 | 0 | 58 | 57 | 0 | 42 |

| Kind of test | Lines | Betterleaks: replaced something | Betterleaks: left clean | rules: replaced something | rules: left clean | default: replaced something | default: left clean |
| --- | --- | --- | --- | --- | --- | --- | --- |
| no-match | 1,022 | 219 | 803 | 538 | 484 | 622 | 400 |
| no-match-component | 95 | 7 | 88 | 19 | 76 | 34 | 61 |

On the lines a rule must match, Betterleaks replaces the expected secret in more lines than the library. 29 of those lines come from tests that set a file path; Betterleaks got each of them on standard input with that path as a source attribute (`--set-attr path=...`), and the table shows those outcomes. A text that arrives with no file name, such as a chat message, carries no path: without it Betterleaks leaves or replaces only in part 24 of those lines, measured in the same run. The library takes no path, so its rows are the same either way. The table sorts the 72 lines the library's rule stages leave by where the value stands:

| Class | Lines | Default pipeline covers part | Rule ids with most lines |
| --- | --- | --- | --- |
| Provider value with no fixed prefix | 31 | 15 | `sidekiq-secret` 8, `snyk-api-token` 4 |
| Line of a `generic-` rule: a password or key after a naming word | 10 | 2 | `generic-password` 8, `generic-api-key` 2 |
| Test that sets a file path | 7 | 6 | `kubernetes-secret-yaml` 4, `nuget-config-password` 2 |
| Value in a multi-line block (YAML, JSON, XML) | 7 | 3 | `generic-password` 3, `github-legacy-oauth-client-secret` 2 |
| Credential in a curl command | 6 | 4 | `curl-auth-header` 3, `curl-auth-user` 3 |
| URL that is itself the credential (webhook URL, URI) | 4 | 2 | `generic-credential-uri` 3, `microsoft-teams-webhook` 1 |
| Short provider value (under 16 characters) | 4 | 4 | `sumologic-access-id` 4 |
| Provider token with a fixed prefix | 3 | 3 | `canadian-digital-service-notify-api-key` 2, `composio-api-key` 1 |

A line a rule must not match tells only that this one rule must stay silent; it does not say the line holds no secret, and Betterleaks itself replaces something in 219 of them with all its rules active. The library's default pipeline replaces something in 622, including 218 of those 219. The table sorts the 404 lines only the library replaces in by what it replaces there. The classes are a reading of the replaced value's shape by stated rules (`benchmark/comparison.py`), one class per line; no person judged the lines one by one:

| Class | Lines | Of them with the rule stages alone | Of them by the model stage alone |
| --- | --- | --- | --- |
| Random-looking value: 12 or more characters with letters and digits and an entropy of at least 3.3 bits per character | 224 | 192 | 32 |
| Value another rule's test expects as its secret | 4 | 4 | 0 |
| Short value (under 12 characters), or a longer one that lacks letters or digits or stays below that entropy | 35 | 34 | 1 |
| Dummy value: one character repeated, few distinct characters or low entropy, often after a provider prefix | 59 | 42 | 17 |
| Placeholder word, variable reference or template (`$VAR`, `${...}`, `{{...}}`) | 28 | 17 | 11 |
| Code, identifier, path or URL | 40 | 26 | 14 |
| Hex run of 16 or more characters, or UUID | 14 | 7 | 7 |

The largest class, 224 lines, holds random-looking values of 12 or more characters; Secret Redactor reads them as secrets. In 141 lines the replaced value has a shape a reader can see is harmless: a dummy run of one character, a placeholder, a reference to a variable, code, a path or an id. The other 39 hold a short value that could be a password, or a value that another rule's test expects as its secret. On these lines the library replaces more than it needs to, and Betterleaks less.

## What each tool does better, from these rows

- On the generated cases Secret Redactor catches more: its default pipeline catches at least as many cases as Betterleaks in every category, and Betterleaks catches no password written without a naming word, at the end of a long message, or in a Russian case of the password categories. The library also replaces a smaller share of the characters outside secrets there.
- Betterleaks replaces more of the secrets its own rule tests expect, replaces something in fewer of the lines those tests say a rule must not match, and replaces something in fewer harmless cases of the generated set than the library's default pipeline, though in more than the library's rule stages.
- Betterleaks' rules plus the library's model stage catch more cases than Betterleaks alone and fewer than the library's pipeline, and replace a larger share of the characters outside secrets than either.

## What the comparison cannot show

- Both sets of cases were written by one side: the generated cases by this project, the rule tests by Betterleaks' authors. Neither is a sample of real chat or tracker text.
- The rows run Betterleaks with its default settings, on standard input only, with a file path given as a source attribute only to its own rule tests that set one; reading files, git history or container images, and checking a found credential with its provider, are outside what was measured.
- Both tools ran unadapted: Secret Redactor with its built-in rule stages, its default model and its default pipeline, Betterleaks with its built-in configuration. Either can be adapted (the row "Adapting it" below), so rows measured on your own texts with a pipeline or a configuration of your own can differ from these. No adapted setup of either tool was measured.
- The figures hold for the versions and commits named above, on the platform named above.

## Other differences

| | Secret Redactor | Betterleaks |
| --- | --- | --- |
| Form | a Python library, used in your process | a command-line program written in Go, with a Go library and bindings for Node.js, Python, C and Rust (the Python, C and Rust ones experimental, for macOS and glibc Linux) |
| What it finds secrets with | rule stages and a token-classification model stage; the rule stages also run alone | 506 rules, all but one a regular expression with keywords that must occur in the text, most with an entropy threshold and some with a token-ratio test; no model finds a secret. A rule can carry a validation expression that checks a candidate the rule found: those of the built-in rules ask the credential's provider, and the configuration reference shows one that asks a language model. The scanning commands run validation only on request (`--validate`, `--analyze`), and `redact` never runs it |
| Adapting it | a pipeline composed in Python: which stages run and in what order, a step wrapped with `veto`, `confirm` or `widen`, stages of your own and a second token-classification model, the model's sensitivity, the naming words (other languages from a word file), the token shapes and the placeholder form | a TOML configuration, given as a file with `--config` or `BETTERLEAKS_CONFIG` or inline in `BETTERLEAKS_CONFIG_TOML`, that extends the built-in rules or replaces them: rules of your own with a regular expression, keywords, Expr filter expressions and a confidence level, an inherited rule replaced by its id or removed, and filters over all findings. For one call, `--disable-rule` and `--isolate-rule` choose the rules, `--confidence` sets the lowest confidence that is replaced, and `--max-decode-depth` sets how many layers of encoding are decoded. A finding always comes from one of the rules: the Go library builds its scanner and its redactor from such a configuration and a set of options, its `pipeline` package joins the scanner to the provider checks of found credentials, and none of them takes a detector that is not a rule |
| Replacement | a numbered placeholder that names the kind, such as `[redacted password 1]` | `[REDACTED]`, or a template that numbers distinct values |
| Naming words | English and Russian built in; other languages from a word file | English in the built-in rules |
| Beyond redacting a text | nothing | scans files, directories, git history, container images and remote sources; checks, analyzes and revokes found credentials on request; decodes encoded values before matching |
| Network | redacting opens no connection | `redact` opens no connection |
| License | MIT | MIT |

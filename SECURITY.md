# Security

## What the library does not promise

secret-redactor lowers the chance that a secret in a text reaches a place it should not. It does not remove that chance, and it is no substitute for rotating a secret that was exposed.

- No detector finds every secret. The rule stages find the shapes [Rules](docs/rules.md) describes, and the model stage finds what its training taught it; a secret that matches no rule and that the model does not flag stays in the text.
- Short passwords with no naming word and no structure are the hardest class. A short word with a few digits, written in a sentence with no `password` before it, matches no rule of the default pipeline, and the model finds such a password only from the words around it. The opt-in `PasswordShapes` stage finds a password with no naming word when it mixes lowercase and uppercase letters, digits and punctuation, and it also masks ordinary strings that mix all four, as [Rules](docs/rules.md#passwordshapes) explains.
- Stages also flag harmless text now and then, such as an identifier that looks random. The [benchmark](docs/benchmark.md) measures both kinds of error on generated cases, and [the results table](benchmark/results.md) holds the current counts.
- Redacting a redacted text again changes nothing for a pipeline of the built-in rule stages, by construction. For a pipeline with a model stage that is measured, not promised ([Placeholders](docs/placeholders.md#a-second-pass)).

## Reporting a problem

Report a vulnerability privately through [GitHub's private vulnerability reporting](https://github.com/alex-feel/secret-redactor/security/advisories/new) for this repository, not in a public issue. A secret the library misses, a way to make it leave part of a secret in the text, and a flaw in how it fetches and checks the model files all count.

Never include a real secret in a report. Describe its shape instead: its length, the characters it uses, the words around it, and a made-up value of the same shape, with `example.com`, `example.net` or `example.org` for any host.

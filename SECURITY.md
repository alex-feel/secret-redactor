# Security

## What the library does not promise

secret-redactor lowers the chance that a secret in a text reaches a place it should not. It does not remove that chance, and it is no substitute for rotating a secret that was exposed.

- No detector finds every secret. The rule stages find the shapes [Rules](docs/rules.md) describes, and the model stage finds what its training taught it; a secret that matches no rule and that the model does not flag stays in the text.
- Short passwords with no naming word and no structure are the hardest class. A short word with a few digits, written in a sentence with no `password` before it, matches no rule of the default pipeline, and the model finds such a password only from the words around it. The opt-in `PasswordShapes` stage finds a password with no naming word when it mixes lowercase and uppercase letters, digits and punctuation, and it also masks ordinary strings that mix all four, as [Rules](docs/rules.md#passwordshapes) explains.
- Stages also flag harmless text now and then, such as an identifier that looks random. The [benchmark](docs/benchmark.md) measures both kinds of error on generated cases, and [the results table](benchmark/results.md) holds the current counts.
- Redacting a redacted text again changes nothing for a pipeline of the built-in rule stages, by construction. For a pipeline with a model stage that is measured, not promised ([Placeholders](docs/placeholders.md#a-second-pass)).

## Reporting a problem

Report a vulnerability privately through [GitHub's private vulnerability reporting](https://github.com/alex-feel/secret-redactor/security/advisories/new) for this repository, not in a public issue. The private channel is for vulnerabilities, and for this library these count:

- an error message, anything the library prints or logs, or the printed form of one of its objects carries the text it was given or a secret it found;
- a text makes redaction hang or exhaust memory;
- fetching the model accepts a file that fails its check, or writes outside the target directory;
- a model file runs code when it is loaded;
- a release or a build of the package is compromised.

A secret the library missed and harmless text it replaced are detection problems, not vulnerabilities: no detector finds everything, as the section above explains. Report them in public through the detection form among the [issue forms](https://github.com/alex-feel/secret-redactor/issues/new/choose), with made-up values, so others can find the report and follow the fix.

Never include a real secret in a report. Describe its shape instead: its length, the characters it uses, the words around it, and a made-up value of the same shape, with `example.com`, `example.net` or `example.org` for any host.

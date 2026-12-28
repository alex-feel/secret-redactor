# Writing a stage

A stage is any object with a `name` and a `detect` method. Adding one needs no change to the library: there is no base class, registry or entry point. Put the object in the step list of a `Redactor`.

```python
import re

from secret_redactor import Kind, Redactor, Span


class AcmeKeys:
    """Finds keys of a made-up format: acme_live_ followed by 32 hex digits."""

    name = 'acme-keys'
    _pattern = re.compile(r'(?<![A-Za-z0-9_])acme_live_[0-9a-f]{32}(?![A-Za-z0-9_])', re.ASCII)

    def detect(self, text: str) -> list[Span]:
        return [Span(m.start(), m.end(), Kind.API_KEY) for m in self._pattern.finditer(text)]


redactor = Redactor([AcmeKeys()])
```

The `Stage` protocol describes the shape, and `isinstance(obj, Stage)` checks it at run time.

## The contract

- **Name.** `name` is a string, unique among the stages of one redactor. Two different stage objects with the same name are refused when the redactor is built; the same object may appear in several places.
- **Offsets.** `detect(text)` receives the exact string of one run, the caller's string or, in a further run ([Placeholders](placeholders.md#a-second-pass)), the redactor's own output, and returns spans whose `start` and `end` are code-point offsets into the string it received, `end` exclusive. A stage wrapped in `StandIn` ([The pipeline](pipeline.md#standinstage-placeholder)) is also given that string with a stand-in word in place of each placeholder; it returns offsets into the string it received, and the wrapper maps them back. Spans may come in any order and may overlap.
- **No normalization without mapping back.** A stage that searches a normalized copy of the text (NFC, lowercase) maps its offsets back to the original string before it returns them.
- **Kinds.** Each span's `kind` is a `Kind` member or a kind word of your own, as [Placeholders](placeholders.md) describes.
- **Failure.** A stage that cannot look raises an exception. An empty result means nothing was found, never that the stage could not look.
- **Threads.** `detect` must be safe to call from several threads at once, because one redactor may serve many threads and tasks.

## Span validation

The redactor checks every span before it uses one. Each span must be a `Span` whose offsets are integers with `0 <= start < end <= len(text)`, and whose kind is a valid kind word. A violation fails the whole call with `StageError` naming the stage; nothing is clamped or skipped.

A stage that raises fails the call the same way: the exception becomes a `StageError` whose `stage` attribute names the stage and whose `__cause__` is the original exception. The message names the stage and the exception type and never quotes the text. `KeyboardInterrupt`, `SystemExit`, `asyncio.CancelledError` and other `BaseException` subclasses that are not `Exception` pass through untouched. No call returns a partial result: replacement starts only after every stage has returned and every span has been checked. A failure in a further run ([Placeholders](placeholders.md#a-second-pass)) fails the whole call the same way.

## Optional attributes

Eleven attributes change how the redactor treats a stage. The redactor reads them from the object, so the library never needs to import your stage's class.

- **`placeholder`.** A stage that recognizes placeholders, for example to skip text that is already redacted, exposes the `PlaceholderFormat` it recognizes. The redactor refuses the stage when its form differs from the redactor's own, because both sides must recognize the same placeholders.
- **`min_repeat_length`.** A stage whose reading depends on which copies of a found value the redactor replaces, as the built-in `Keywords` does, exposes the shortest length it counts; those copies leave out the other occurrences of a value under its own name but one right after a one-letter option ([Placeholders](placeholders.md#copies-of-a-found-value)). The redactor refuses the stage when that is lower than its own `min_repeat_length`, because a second pass could then change the text ([Placeholders](placeholders.md#a-second-pass)); an equal or higher value is accepted.
- **`client_ports`.** A stage that reads the password glued to the `-p` of a MySQL or MariaDB client, as the built-in `UrlCredentials` does, exposes the client ports it leaves as a `frozenset` of digit strings ([Rules](rules.md#urlcredentials)); the redactor compares that attribute with the frozen set of its own `client_ports` and refuses the stage when they differ, a list of the same ports included, because every reader of that password must read the same ones.
- **`endpoint_suffixes`.** A stage that leaves the host names of service endpoints, as the built-in `Entropy` and `Allowlist` do, exposes the endings it reads as a `frozenset` of entries such as `'.rds.amazonaws.com'` ([Rules](rules.md#entropy)); the redactor compares it with the frozen set of its own `endpoint_suffixes` and refuses the stage when they differ, a list of the same entries included, because every stage must leave the same hosts.
- **`mark_kind_words`.** A stage that leaves another tool's redaction marks, as the built-in rule stages do, exposes the words it reads a mark's kind from as a `frozenset` of lowercase words ([Rules](rules.md#what-every-rule-shares)); the redactor compares that attribute with the frozen set of its own `mark_kind_words` and refuses the stage when they differ, a list of the same words included, because every stage must leave the same marks.
- **`min_field_name_letters`.** A stage that cuts plain fields out of its findings, as the built-in `KeyValues`, `Keywords` and `Entropy` do, exposes the fewest letters of a field name it cuts as an `int` ([Rules](rules.md#what-every-rule-shares)); the redactor compares that attribute with its own `min_field_name_letters` by equality and refuses the stage when they differ, so a string such as `'2'` is refused while a value Python holds equal, such as `2.0` for 2 or `True` for 1, is accepted, because every stage must cut the same fields.
- **`password_option_clients`.** A stage that reads the word after a client's password option, as the built-in `UrlCredentials` does, exposes its client table as a `frozenset` of entries such as `'sqlcmd -P'` ([Rules](rules.md#urlcredentials)); the redactor compares it with the frozen set of its own `password_option_clients` and refuses the stage when they differ, a list of the same entries included, because every reader of the credential positions must read the same table.
- **`url_example_words`, `url_template_users` and `url_template_passwords`.** A stage that leaves an example password in a URL, as the built-in `UrlCredentials` and `Allowlist` do, exposes the three lists it reads, each as a `frozenset` of strings such as `'password'` ([Rules](rules.md#urlcredentials)); the redactor compares each with the frozen set of its own setting of the same name and refuses the stage when they differ, a list of the same entries included, because every stage must leave the same passwords.
- **`veto_only`.** A stage that sets `veto_only = True` marks harmless regions for a `veto`. The redactor refuses it as a finding step.

## Resources

A stage that holds native resources, such as a loaded model, implements `close()` and the context-manager methods, and loads and checks its files in `__init__`, so a bad model directory fails when the stage is built rather than on the first text.

A redactor closes only the stages it created itself. A stage you build and pass in stays yours to close, because one stage object may serve several redactors:

```python
with MyModelStage('models/my-model') as model:
    redactor = Redactor([model])
    clean = redactor.redact(text)
```

After `Redactor.close()`, every call on that redactor raises `RedactorClosedError`. Calling `close()` again does nothing.

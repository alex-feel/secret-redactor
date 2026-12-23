# Placeholders

Each secret the redactor removes is replaced with a placeholder that names its kind and a number, such as `[redacted password 1]` or `[redacted token 2]`. A reader of the redacted text can still tell the secrets apart and see which ones are the same.

## The form

The form is a setting of `Redactor`. The default is `DEFAULT_PLACEHOLDER`, whose template is `[redacted {kind} {n}]`. To use another one, build a `PlaceholderFormat` and pass it:

```python
from secret_redactor import PlaceholderFormat, Redactor

form = PlaceholderFormat('<<{kind} #{n}>>')
redactor = Redactor(steps, placeholder=form)
```

A template must follow these rules, or building the form raises `ConfigurationError`:

- `{kind}` and `{n}` each occur exactly once, in either order;
- the text before the first field, between the two fields and after the last field is non-empty;
- the template holds no other `{` or `}`.

Building the form also writes a placeholder for every built-in kind with several numbers and checks that each reads back as the same kind and number. Rendering replaces the two fields literally and never goes through `str.format`.

The redactor recognizes only placeholders of its own form. A stage that recognizes placeholders, as the built-in rule stages do, exposes the form it uses as a `placeholder` attribute, and the redactor refuses a stage whose form differs from its own.

## Kind words

The built-in kinds are the members of `Kind`: `password`, `token`, `api key`, `private key`, and the fallback `secret`. A stage of your own may return any other kind word made of one or more lowercase ASCII words separated by single spaces, such as `acme key`. A kind holds no digits, so the kind and the number of a placeholder never run together. A stage that returns any other kind fails the call with `StageError`.

## Numbering

Numbers count per kind and per text, in order of each value's first occurrence, starting at 1:

```text
pw-two-2 tk-one-1 pw-one-1 pw-two-2
[redacted password 1] [redacted token 1] [redacted password 2] [redacted password 1]
```

When the text already holds placeholders of the redactor's form, the numbering of each kind continues after the highest number of that kind present, and never fills gaps. A text holding `[redacted password 2]` gets `[redacted password 3]` for its next password and `[redacted token 1]` for its first token. This holds for custom kind words too: `[redacted acme key 2]` in the text makes the next one `[redacted acme key 3]`.

A further run within a call ([A second pass](#a-second-pass)) continues the call's numbering, so numbers still follow each value's first occurrence in the text you passed.

The library keeps no record across calls and never maps a value to a placeholder from an earlier text.

## The same value, the same placeholder

A value is the exact text a region covers. Every occurrence of one value gets the same placeholder, and two different values never share one. A finding that covers only part of a value found whole elsewhere is a different text, so it gets a number of its own.

## Copies of a found value

When a stage finds a value at one place, the other occurrences of that exact text are replaced with the same placeholder, even where no stage flagged them, so a secret pasted twice never survives once. A finding for such a copy reports empty `stages`. A value found inside a longer finding counts too: when a stage reports a value alone and the replaced region it falls in is longer, because another finding around it, beside it or overlapping it joins that region, as in `AUTH_TOKEN="Authorization: Bearer ..."`, where the header is replaced whole and the token is reported inside it, the token's other occurrences are replaced as well, under a placeholder of their own, because their text differs from the header's ([The same value, the same placeholder](#the-same-value-the-same-placeholder)). This holds only for an inner value whose first and last characters are letters or digits; where the same text is also a found value of its own, its own placeholder is used.

Two kinds of occurrence stay as plain text:

- an occurrence glued to a letter or digit on either side, because it is part of a longer word or number, except a letter that, after a `-`, forms a one-letter command-line option: in `mysql -u app -p...` and `sshpass -p...` the password after `-p` is a copy, where the `-` starts the text or follows whitespace, a quote, a backtick, `(`, `[` or `{`. So a one-letter option argument equal to a found value, as a user name equal to the password after `-u`, is replaced too;
- any occurrence of a value shorter than `min_repeat_length` characters.

In a further run within a call ([A second pass](#a-second-pass)) the test reads the redactor's own output, so beside a value an earlier run replaced, the end of that value's placeholder touches the occurrence or does not, as on a second call.

`min_repeat_length` is a setting of `Redactor` with the default 4. `Keywords` takes the same setting, because it decides which occurrences of a credential value end the search after a naming word inside them ([A second pass](#a-second-pass)). Shorter strings recur as ordinary words and numbers, and a found one-character password must not blank every such character in the text. Set it lower or higher when your texts call for it; values below 1 are refused.

## Placeholders are never reported

No finding ever covers a character of a placeholder already in the text, whatever a stage returns: the redactor cuts every span against the placeholders before and after the steps combine. The built-in rule stages also treat placeholders as hard delimiters, so they never read a word inside one as a naming word or a value.

## A second pass

Redacting a redacted text again changes nothing for a pipeline of the built-in rule stages. Every earlier replacement is a protected placeholder, neither found again nor renumbered, the rules never read inside a placeholder, the search for a value after a name stops at the first placeholder, and no free copy of a found value is left behind.

No built-in rule stage reports anything in a token that a placeholder borders. A naming word, a pair word, an assignment name, a URL, a connection-string parameter, a header name and a command flag in such a token anchor nothing, and the rules report no provider token shape, private key block, high-entropy value or password shape there. Replacing a secret inside a token leaves the rest of that token glued to the placeholder, and the rest no longer reads as what the whole token was. The rest of a URL holds no scheme. A header name typed straight after a replaced token stands at a boundary it did not have. A provider token pasted straight in front of another one now ends where its shape requires. A rule that read such a token would find on the second pass what it missed on the first. This holds by construction for the built-in rule stages, each one used alone included, with three exceptions below, one for `Keywords`, one for verification records and one for a stack frame whose tail holds a blank.

A naming word inside a credential value names nothing past the end of that value, and that holds for every other occurrence of the value the redactor replaces as a copy ([Rules](rules.md#keywords)). `Keywords` stops at such an occurrence only when the redactor would replace it, so it takes the redactor's `min_repeat_length`: `default_rules(min_repeat_length=...)` and `default_steps(..., min_repeat_length=...)` hand it on, and `Redactor.default` uses 4 for both. The redactor refuses a `Keywords` stage set lower than itself with a `ConfigurationError`, because such a stage would stop at an occurrence the redactor does not replace, and a second pass would then replace a value the first pass kept. A stage set higher is accepted and only reads more values after short occurrences. One exception remains: when a credential value is replaced only as part of a longer finding and the redactor does not replace its other occurrences, because its first or last character is no letter or digit, as `..._` in `AUTH_TOKEN="Authorization: Bearer ..._"`, or because no stage of the pipeline reports the value alone inside that finding, as with `KeyValues` and `Keywords` used without `AuthHeaders`, a later occurrence of the value, bare or after a one-letter option as in `-p...`, stays as written, and a second pass can replace the value written after it, which the first pass left.

Whether an assignment is read as a public verification record ([Rules](rules.md#entropy)) depends on two things outside the record's own token, and a first pass can move each. One is the end of an HTML comment: when the first pass replaces a secret that held the `-->` the comment ended at, as in `<!-- password: ...-->... ...-site-verification=... -->`, the comment runs on to a later `-->`, and the record the first pass left as written now stands inside it. The other, with `Entropy` used alone, is a name that names a secret around the record, when that stage replaces the name itself. A second pass can then replace a record the first pass left, or a value beside it.

`Entropy` leaves the part of a `(Native Method)`, `(Native method)` or `(Unknown Source)` stack frame before its blank only while the rest of that tail follows it ([Rules](rules.md#entropy)). When characters glued to the `)` of the tail make the token after the blank a finding, as in frames joined by a comma with no blank between them, the first pass replaces that token, the rest of the tail included, and leaves the part before the blank, which a second pass then replaces too. Where a blank or a line break follows the tail, as a trace prints it, both passes leave the frame.

A private key block spans several lines, and its placeholder takes one. Once the first pass replaces a block, the text before its BEGIN line and after its END line shares a line. The rules read across a line break in one place only, where a shell command starts, and there they count a block that `PrivateKeys` reports as one line on every pass. In `curl https://api.example.com <key block> -u admin:...`, the first pass therefore reads the `-u` password as the argument of that `curl`. A quoted value or a Markdown link around a block keeps its lines and reads as before.

A `;` starts a connection-string parameter when a name and `=` follow it, and a name may hold single spaces, as in `;Initial Catalog=`. A name after a `;` can therefore run across a space into a secret that another rule replaces: in `Pass=...;h <token>=` with a capitalized provider token, the first pass reads `h <token>` as a parameter name and ends the value at the `;`. No reading of the redacted text can tell what the replaced text was, so the rules do not guess. A token is closed too when a `;` in it could still start a parameter name where a placeholder begins, that is, when the text between the `;` and the placeholder is the beginning of a name that has not reached its `=`. A `;` whose name reaches its `=` before the placeholder, as in `;User ID=[redacted password 1]`, reads as on the first pass and closes nothing. This test reads the text after the `;` only up to where the placeholder begins, and reads no character of the placeholder as part of a name, even when the placeholder reads like a capitalized word.

The name may also go on behind the placeholder. When the words after a `;` read as a name of several words, the token that holds the name's `=` belongs to the connection string, as `ID=app` does in `;User ID=app`, and `Entropy` and `PasswordShapes` test each of its parameter values alone rather than the token whole. In `Pass=...;h <token> Source=...` with a capitalized provider token, the first pass reads `h <token> Source` as one name and scores the value of `Source` alone, which may be too short to report. The redacted text cannot tell whether the replaced text was a word of a name, so `Entropy` and `PasswordShapes` test no token that would hold the `=` of a parameter name that runs through a placeholder. Such a name follows the grammar of a name of several words: at most four words counted from the `;`, each word after the first capitalized, single spaces between them, and a placeholder of any form counting as one word, alone or glued to the letters, digits, `_`, `.` or `-` of a word. Its own text plays no part: a form that writes the kind word bare, such as `Redacted{kind}No{n}x`, gives `Redactedapi keyNo1x`, and that placeholder still counts as one word. The other rules read that token the same way on both passes, so they still find a named value in it, as in `;User [redacted token 1] Password=...`.

The first pass can itself remove the `;` that decision rests on. When the value holding the `;` stands a second time elsewhere, the redactor replaces that occurrence as a copy, `;` included, as in `Pwd=...;[redacted password 1] Password=... Pwd=...;,`. The redactor then runs its steps again on its own output within the same call, and repeats while a run removes such a `;`, so the token the first run skipped is tested in that call and redacting the result again changes nothing. A call makes at most one run more than the number of `;` outside placeholders in its text.

A value in braces after a name and its `=`, as connection strings quote one, runs to its first closing brace on the line. When a placeholder stands between the `{` and that brace, the redacted text cannot tell whether the replaced text held the closer, lay inside the braces or followed a `{` that opened nothing, so the rules read no braced value there, on every pass, and read the text behind the `{` as they would without it. A later `{` behind the placeholder opens a value of its own.

The `;` that starts a name of several words also ends every value before it. A header value, a value after a naming word, a named value and a URL value would otherwise run on to the end of their token, through the `;` and the first word of the name. In `X-Api-Key: ...;data source=...` the first pass reads `data source` as one name and scores the value of `source` alone. A finding that took in `...;data` would leave `[redacted api key 1] source=...`, where a second pass sees no `;`, reads `source=...` as a plain assignment and may report it. So every rule ends the header value before the `;`, the first pass gives `X-Api-Key: [redacted api key 1];data source=...`, and a second pass reads the same name there as the first did.

A naming phrase of several words before a separator, as in `access token=`, names its assignment by its last word, the one glued to the separator. In `password ...;access token=...;` the value after `password` runs to the end of its token and takes in `;access`, because a lowercase phrase that no client library documents starts no parameter name. The first pass replaces that value, so a space and `token=...;` follow the placeholder. Had the rules read `access token` as one name after the `;`, the first pass would have ended the value before the closing `;` and might have found it too short, while a second pass, with a space before `token`, would read the value with that `;` and report it. The rules read the character before `token` on both passes, a space each time, so both passes read the same value.

These rules have four costs. First, what the first pass leaves of a glued run stays visible on later passes too: when you paste two provider tokens with nothing between them and only the second one matches its shape there, the first pass replaces the second token and leaves the first, on that pass and every later one. Second, in a text that already holds a placeholder, the rules miss a new secret glued into the same token as the placeholder, as in `[redacted token 1]Authorization: Bearer ...`, and a value before a `;` whose following words could begin a parameter name that runs into the placeholder, as in `Password=...;h [redacted token 1]=x`. Third, in a text that already holds a placeholder, `Entropy` and `PasswordShapes` do not test the token that would hold the `=` of a parameter name that runs through the placeholder, as `Source=...` in `Pass=...;h [redacted token 1] Source=...`, except where the first pass replaces that `;` itself, as above, while the rules that read a name still find a named value there. Fourth, in a text that already holds a placeholder between such a `{` and the first `}` after it on the line, a new password written behind the placeholder is read as one connection-string parameter value, so `Entropy` or `PasswordShapes` used alone may leave it where they would report the braced value whole, while `KeyValues`, `Keywords` and `UrlCredentials` still replace it. A model stage may still find any of these. The further run has a price of its own: such a text runs every step again, a model stage included, also when the further run finds nothing new, and a value after a capitalized name behind the placeholder that only a second pass replaced before is replaced in the first call, a harmless one included, as in `Title=...`. The characters between such a `{` and the placeholder are read as a value of their own, so under a password parameter they are replaced even when they are few, as `{ab` in `Pwd={ab [redacted password 1] cd}`.

A model stage reads context, and replacing a value changes the context around it, so for pipelines with a model the guarantee is measured rather than built in. On a second pass a model may flag what it left alone on the first, such as a port outside a connection string, as in `PGPORT=5432`; the port of a key-value connection string beside another documented parameter, the host list that opens a Redis connection string and the `jdbc:` prefix of a JDBC URL are marked by the `Allowlist` of the default steps, beside a placeholder as on raw text, so the veto takes them out of the model's findings ([Rules](rules.md#allowlist) gives the bounds). It may also flag the host, port and path glued behind the placeholder of a URL password; there the `Allowlist` of the default steps reads the URL as it reads the raw one, so the veto takes them out of the model's findings and they stay in the text ([Rules](rules.md#allowlist)). The benchmark reports the number of texts a second pass changes for every shipped configuration.

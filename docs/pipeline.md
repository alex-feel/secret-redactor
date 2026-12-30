# The pipeline

A `Redactor` runs a list of steps over a text and replaces what they find. This page explains how the steps combine: their order, union, the four combinators `veto`, `confirm`, `widen` and `drop_prose`, the `StandIn` wrapper through which a model stage reads placeholders, how a region gets its kind, and what happens to a value that occurs more than once. It ends with a complete example that builds a pipeline of your own.

## Steps

A step is a stage, or a step wrapped in one of the combinators. You pass the steps to `Redactor` as a list:

```python
from secret_redactor import Redactor, confirm, veto, widen

redactor = Redactor(
    [
        custom_keys,  # a stage of your own
        veto(widen(model), by=allowlist),  # the model's findings, grown to the components they overlap, minus harmless shapes
        confirm(second_model, by=model),  # the second model counts only where the first agrees
        *rules,
    ]
)
```

Listing steps means union: a character is replaced when any top-level step finds it. The list order decides two things: the kind of a region when two steps name different specific kinds (see below), and the order in which the stages run and appear in each finding's `stages`.

Each distinct stage object runs once per run, however many times it appears in the tree, whether as a step or as the `by=` of a combinator. A call runs the steps once, and once more on its own output each time a run replaces something a reading rested on: a `;` that a skipped token rested on, a bracket without its pair before an `=` on its line, or a stretch that starts in the name, the sign or a blank past the first of the next assignment after a list comma ([Placeholders](placeholders.md#a-second-pass)). Stages run in the order they are first used, depth first and left to right.

Building a redactor raises `ConfigurationError` when:

- the list is empty, because an empty pipeline would hand the input back as if it were redacted;
- an item is neither a stage nor a combined step, or a `by=` is not a stage, by the run-time check of the `Stage` protocol: an object with a string `name` and a `detect` method (a stage class passed without parentheses has both, so it passes the check, and the first call raises `StageError` naming the stage);
- two different stage objects share one `name` (the same object in several places is fine);
- one stage object both finds secrets and serves as the `by=` of a `veto`;
- a stage that sets `veto_only = True` is used as a finding step;
- a stage with a `placeholder` attribute recognizes a different placeholder form than the redactor writes;
- a stage with a `min_repeat_length` attribute, such as the built-in `Keywords`, is set lower than the redactor's `min_repeat_length`;
- a stage with a `client_ports` attribute, such as the built-in `UrlCredentials`, `Keywords` and `Allowlist`, holds other client ports than the redactor's `client_ports`;
- `client_ports` is a single string such as `'3306'` or a value that cannot be iterated, or holds an entry that is not a string of ASCII digits;
- a stage with a `mark_kind_words` attribute, such as the built-in rule stages but `PrivateKeys`, and `Allowlist`, leaves other mark kinds than the redactor's `mark_kind_words`;
- `mark_kind_words` is a single string such as `'password'` or a value that cannot be iterated, or holds an entry that is not a word of ASCII letters and digits;
- a stage with a `min_field_name_letters` attribute, such as the built-in `KeyValues`, `Keywords` and `Entropy`, holds another value than the redactor's `min_field_name_letters`;
- `min_field_name_letters` is no integer of 1 or more;
- a stage with a `password_option_clients` attribute, such as the built-in `UrlCredentials`, `Keywords` and `Allowlist`, reads another client table than the redactor's `password_option_clients`;
- `password_option_clients` is a single string such as `'sqlcmd -P'` or a value that cannot be iterated, or holds an entry that is not client words followed by one option;
- a stage with an `endpoint_suffixes` attribute, such as the built-in `Entropy` and `Allowlist`, leaves other endpoint hosts than the redactor's `endpoint_suffixes`;
- `endpoint_suffixes` is a single string such as `'.rds.amazonaws.com'` or a value that cannot be iterated, or holds an entry that is not a `.` and lowercase labels;
- a stage with a `url_example_words`, `url_template_users` or `url_template_passwords` attribute, such as the built-in `UrlCredentials` and `Allowlist`, leaves other example passwords in a URL than the redactor's setting of the same name;
- `url_example_words`, `url_template_users` or `url_template_passwords` is a single string such as `'changeit'` or a value that cannot be iterated, or holds an entry that is empty, is no string or holds whitespace, `/`, `?`, `#` or `@`, or, in `url_template_users`, `:`;
- `min_repeat_length` is below 1.

## Why every stage sees the original text

Within a run, every stage receives the same text, never text another stage changed: the text you passed, or, in a further run ([Placeholders](placeholders.md#a-second-pass)), the redactor's own output of the run before, placeholders included. A stage wrapped in `StandIn` also reads that text with a stand-in word in place of each placeholder, and the wrapper maps its offsets back, so what it returns points into the run's text too. Within a run, stages therefore stay independent: adding, removing or reordering one never changes what another reports on that run's text, and the offsets every stage returns in a run point into the same string. Across runs, what every stage reported decides whether the redactor makes a further run and what text that run reads, so adding or removing a stage can change whether another stage, a model stage included, is called again, on what text, and what it reports there. Replacement happens once per run, after every stage has returned, and the redactor maps the offsets of a further run back, so every finding points into the text you passed.

## Placeholders already in the text

Before any step is evaluated, the redactor finds the placeholders of its own form already in the text. Their characters are protected. Every span a stage returns as a finding is cut against them, and a piece the cut leaves over that holds no letter and no digit is dropped. A span a stage returned that touches no placeholder is kept whole, whatever it holds, except that one that reaches into the escape of a quote ends before it ([Merging and kinds](#merging-and-kinds)). The same cut runs once more on the united findings of all steps. So no finding ever covers part of a placeholder, whatever a stage returns. The spans of a `by` stage only mark characters, so a veto and a confirmation use them as the stage returned them.

## `veto(step, by=stage)`

The characters of every span `by` returns are removed from each finding of `step`. A piece left over by the cut that holds no letter and no digit is dropped. The kinds of `by`'s spans are ignored: `by` only marks characters.

A veto changes only the findings of the step it wraps. When another top-level step finds the same characters, that finding survives, because the steps are united after the veto. Two vetoed steps never protect each other's findings either.

A stage built only to veto, such as an allowlist of harmless shapes, sets `veto_only = True`, and the redactor refuses it as a finding step.

A veto cuts only the step it wraps, so what keeps a vetoed model from losing a secret of a known shape is what the `by` stage marks. The built-in `Allowlist` never marks a credential position (a URL password as the shared URL reading reads it, a credential-named query value, a connection-string password, a `curl -u` password, the password glued to the `-p` of a MySQL or MariaDB client, the word after a client's password option or the item after it in a list, the token of a `/bot<id>:<token>` path, a credential header value), but for a URL password or credential-named query or fragment value written as capital words joined by `_`, such as `YOUR_API_KEY`, which no rule stage reports and which it marks with its URL unless a rule stage reads the same characters as another credential position, as in `?x=1;password=DB_PASSWORD`, or the value ends an unquoted URL right before the `)` that closes a command substitution ([Rules](rules.md#urlcredentials)), and but for a URL password that shows the URL is an example, an example word or the user name in lowercase at a local or documentation host or the template pair at any host, as in `postgres://app:password@localhost/app`, which no rule stage reports either and which it marks with its URL the same way ([Rules](rules.md#urlcredentials)), a token-shape match, the value the keyword rule, with its default gap and length, reads after one of the allowlist's naming words without the keyword rule's stop at the end of a credential value or at a route segment before a query, the value side of an assignment outside a URL, `NAME = VALUE` with blanks around the `=` included, and the value of an XML `key`/`value` pair, or a value the entropy rule or the lone-password rule reports with its default settings and those naming words. It never marks a quoted argument of 32, 40 or 64 hexadecimal digits of a call assigned to a name that names a secret either, as in `password = encrypt("...")`, when the argument stands on the line of the call, is no filler such as 32 zeros and is no assignment of its own, as `build="..."` is in `fetch(build="...")`: the assigned value ends before the argument, but the argument is a key handed to the code, so a model finding on it stands ([Rules](rules.md#allowlist)). Nor does it mark a quoted call argument the key-value rule reports, as it marks no value a rule stage reports. Under a name that names no secret, five kinds of value are the exception, and no rule stage reports any of them but for the piece of a route that the entropy rule reports, which stays unmarked: a URL value is judged part by part as a URL elsewhere is, a value that opens with a Markdown link is judged as the same link standing alone, and a prefixed digest such as `sha256:...`, a path or a file name that joins a uuid to plain parts, such as `logs/session-<uuid>.log`, and a hashed path, a path the entropy rule leaves because of a content address it holds, such as `/srv/cache/<hex>/out`, are marked. A bare hex id assigned to such a name outside every HTML comment is marked too when the same text also shows it in a URL part, as a hex id the allowlist marks or as the id of a comment marker it marks, unless a rule stage reports it, the keyword rule would read it but for its stop at the end of a credential value or but for the naming word being the last segment of a route before its query, or the assignment stands inside the value of an assignment whose name names a secret, as in `DB_PASSWORD: site-challenge=...` ([Rules](rules.md#allowlist)). One of 32, 40 or 64 digits assigned to a name that says it is a digest, as in `head_sha: ...`, `Commit: ...` or a lone `hash: ...`, is marked though the text shows it nowhere else, unless a material word stands in the name or in the label that holds the assignment, as in `X-Hub-Signature-256: sha256=...`, or, for a lone `hash`, a proof field such as `auth_date` stands in its group of lines; the exclusions above hold for it too ([Rules](rules.md#allowlist)). The value of a public verification record, under a name that ends in one of the record endings the naming words list and names no secret, is marked too, outside every HTML comment, and needs no second occurrence in the text; the same exclusions hold, so it stays unmarked where a rule stage reports it, where the keyword rule would read it but for its stop at the end of a credential value or but for the naming word being the last segment of a route before its query, and where the assignment stands inside the value of an assignment whose name names a secret ([Rules](rules.md#allowlist)). So are the public key token of an assembly name, a public key and a page cursor under a name that ends in one of the plain endings the naming words list, outside every HTML comment and under the same exclusions, and three more hold: none is marked where it shares its token component with its name, as the first query value of a route that does not open with `/` does, where its name stands in a credential position or in the value a naming word reads, or where a token shape or a password shape takes text glued in front of the ending ([Rules](rules.md#allowlist)). A count of two numbers of at most three digits, as in `12 → 57` or `37 of 90`, or a percentage of at most three digits is marked too, under any name, unless a digit group stands right before or right after it or the two numbers stand in a chain of three numbers or more on their line, as in `2 → 4 → 8`; the same exclusions hold, so it stays unmarked where a rule stage reports it ([Rules](rules.md#allowlist)). So are the digits of a whole assigned value of at most 12 digits by default under a name ending in `tokens`, `token count` or `token limit`, a usage or limit figure of a model API, under the same exclusions, and a Markdown link label that is the start of the hex id its own target ends in, an abbreviated commit id ([Rules](rules.md#allowlist)). A dummy value of one letter or digit repeated 16 or more times, alone or after up to three short labels, or a uuid of one repeated hexadecimal digit, is marked too, under any name, because no rule stage reports it; it stays unmarked in a credential position, as an unquoted assigned value with a sentence mark or a closer glued to it, and where its assignment stands inside the value of another assignment ([Rules](rules.md#allowlist)). An account's no-reply address and a mail address of word and digit parts are marked too wherever they stand apart outside a URL, and in the value of an assignment whose name names no secret, because no rule stage reports them; they stay unmarked after a naming word and under a name that names a secret ([Rules](rules.md#allowlist)). A name of the storage bucket form right after a bucket word, as in `the key for the bucket nw7-metrics-archive`, is marked too, because no rule stage reports it there, and the exclusions hold for it ([Rules](rules.md#allowlist)). A reference to an issue or pull request of another repository in the form GitHub links, as `acme/widgets#7`, is marked too, as a token of its own and as the value of an assignment whose name names no secret, and the exclusions hold for it, so it stays unmarked where a rule stage reports it, under a name that names a secret and after a naming word ([Rules](rules.md#allowlist)). An issue key right after a link phrase, as in `relates to PROJ-12`, is marked too, because no rule stage reports it there, and the exclusions hold for it ([Rules](rules.md#allowlist)). The port of a key-value connection string beside a documented parameter, the host list that opens a Redis connection string, the `jdbc:` prefix of a JDBC URL and a host value the entropy rule leaves (a host under a listed endpoint suffix, a host list or a SQL Server server value) are marked too, because no rule stage reports them; inside the value of an assignment whose name names a secret they stay unmarked ([Rules](rules.md#allowlist)). The name of an XML `key`/`value` pair that names a secret, as in `<add key="ClearTextPassword" value="" />`, is marked too, whatever its value, because no rule stage reports a name made of words; the same exclusions hold, so a name a rule stage reports stays unmarked ([Rules](rules.md#allowlist)). The scheme word of an `Authorization` header before a value the header rule reports, as `Bearer` in `Authorization: Bearer ...`, is marked too with the blanks after it, and only the credential positions and the token-shape matches cut it, so it is the one exception to what the allowlist never marks: it stands inside an assigned value, as in `"Authorization": "Bearer ..."`, and inside a value the keyword rule reads after a naming word earlier on the line, where the rule stage still replaces it, while a pipeline with no rule stage keeps the credential replaced and leaves the word ([Rules](rules.md#allowlist)). A command substitution assigned whole, as in `TOKEN=$(curl -s https://auth.example.com/token)`, is no value of its own under any name: the allowlist judges what stands inside it as it judges the same text anywhere else. The allowlist finds the first four with the same recognizers and the same value end the rule stages use, also in a token that a placeholder borders, where the rule stages report nothing, and the entropy and lone-password rules' values by running those rules themselves, so the guarantee holds even in a pipeline with no rule stage. A rule stage set to report more than its defaults is a step of its own, so the veto leaves its findings whole. The precedence runs from positive rule evidence to the allowlist to the model. [Rules](rules.md#allowlist) lists what the allowlist marks.

## `confirm(step, by=stage)`

A finding of `step` is kept when at least one span of `by` shares a character with it. Touching is not enough. The kept finding keeps its own extent and kind. The spans of `by` become findings only where `by` is also a step of its own.

## `widen(step)`

Each finding of `step` grows to the token components it shares at least one character with. A component that only borders the finding, across a separator such as `:`, `=` or `@`, is not taken: a finding `:p4ss` in `curl -u admin:p4ss` stays `:p4ss` and leaves `admin` alone. A token is a maximal run of characters other than whitespace, backticks and quotes; all other punctuation stays inside the token, because generated passwords contain it. `widen` reads a typographic quote as written, so a finding inside `“value”` grows to both quotes, where a rule stage reads them as plain quotes and leaves them outside ([Typographic marks](rules.md#what-every-rule-shares)). Structured tokens are split before widening, and growth stops at the component:

- a URL splits into scheme, user, password, host, port, each path segment, each query or fragment name and value;
- Markdown link syntax `[label](target)` splits into label and target;
- a route written without a scheme that opens with `/` splits at the `?` of its query into the route and the first parameter's name and value, as a later parameter does, when no `=` stands before that `?` and an identifier-like name and `=` follow it: in `GET /api/items?token=...` the components are `/api/items`, `token` and the value, so a finding on the first query value never grows over the route or the name, and a finding on a route segment grows to the route before the `?`; the route before the `?` is one component, only the first `?` is tried, and a route that does not open with `/`, as `items?token=...`, a bare query `?token=...` and a host path such as `api.example.com/v1/items?token=...` stay one component; the cost: a password that holds `?name=` and stands in a route segment, as in `GET /files/Kq7?m=... HTTP/1.1`, or stands alone and itself opens with `/`, splits there, so a finding on its tail leaves the head before the `?` as written;
- an assignment such as `NAME=VALUE`, `NAME: VALUE`, `NAME := VALUE` or `export NAME=VALUE` splits into name and value (`NAME = VALUE`, with blanks around the `=`, is three tokens, so a finding on its value never grows to its name), and a `;` or `&` that starts the next `name=value` parameter ends the value, though none between the braces of a value that opens with a single `{` right after a name and its `=` does, when the first `}` on its line that is not doubled is followed by a `;`, an `&`, ASCII whitespace, a quote, a backtick or the end of the text and no placeholder stands between the `{` and that `}` ([Rules](rules.md#what-every-rule-shares)); text that opens with no such name ends there too, as `Server}` does in `DRIVER={ODBC Driver 18 for SQL Server};SERVER=...`; a `,` that separates listed assignments, as in `login=..., password=..., region=...`, ends no component, so the comma stays in the component of the value before it and a finding of the step on that value grows over it, though the rule stages end the value before that comma ([Rules](rules.md#what-every-rule-shares));
- a command-line option such as `--password=VALUE`, `-password=VALUE` or `-Dpassword=VALUE` at the start of a token splits into its name and its value at the `=`, and its dashes belong to neither, so a finding on the value never grows over `--password=`;
- in the Redis client form, a `host:port` list, or a host without a port before a StackExchange.Redis option (a dotted host, `localhost`, or a name without a dot such as `redis`, which after `=` needs a name that starts its token), at the start of a token or after `=` followed by `,`-separated parameters, as in `cache.example.net:6380,password=...,ssl=True` and `cache.example.net,ssl=true,password=...`, and in a comma list of settings that opens the same way, as the mount options `username=...,password=...,uid=1000`, each `,` before the next `name=` ends the value before it, while a `,` before a `name=` anywhere else, as in `tags=a,b=c`, ends nothing;
- a component that holds a letter of a script written without blanks between words, as Chinese, Japanese and Thai are, or of a Korean word with its particle glued on, splits where ASCII characters and other characters meet, so in `密钥是...请不要泄露` a finding on the value grows to the value and not over the sentence, and an ASCII mark or name glued to the value, as the `:` of `密钥:...` and the `password=` of `数据库password=...然后重启`, goes with it; the cost: a value that itself holds such a letter beside ASCII characters, as a password that mixes kana and Latin letters, is several components, so a finding on one part of it does not grow to the rest;
- the `user:PASS` argument of `curl -u` splits into user and password;
- the `-p` of a MySQL or MariaDB client splits from its glued password, so a finding on the password never grows over `-p`, while a client port glued to `-p`, as `-p3306`, stays one component.

Inside one token, the value of an assignment is split at no further `=`: in `NAME=a=b` the value is `a=b`, so a finding on part of it grows to all of it, except that an option value that opens with an inner name that names a secret, ends in a plain ending or ends in a word of `[keys]` and `key` of the built-in naming words splits into that name and its value: in `--from-literal=password=...` the components are `from-literal`, `password` and the value, so a finding on the value never grows over `password=`, while in `--from-literal=username=...` the value is `username=...`. A component ends before a sentence tail when the line goes on after it: a period, which is `.` or `…`, or a closing `»` whose opening `«` stands before the component on the same line with no `»` between that `«` and the component, or one of each, followed by one or more spaces or tabs and another character on that line, unless the character right before the component is `=` ([Rules](rules.md#what-every-rule-shares)). So a finding on `...` in `see ...` followed by `. next` grows to the value without the period, a finding the step reported with its period keeps it, because a component only grows a finding, and at the end of a line or of the text the component keeps its tail. The `+` that marks an added line of a unified diff opens no name, so `+NAME=VALUE` is one component, and a finding on its value grows to the whole token, marker and name included, while the removed line `-NAME=VALUE` splits as an option does. A value that stands as a token of its own, as in `NAME = VALUE` and `NAME: VALUE`, is read as any token is: when it opens with an identifier-like name and `=`, it splits into that name and its value, so `Cookie: session=...` keeps `session` as a name of its own, and a finding on the part after the inner `=` grows to that part only. The cost: when a step reports only the part after the inner `=` of such a value, the part before it stays as written. A finding that covers a whole URL comes back unchanged. A finding that starts inside a shell command substitution `$(...)` that spans tokens and opens where a value can ([Rules](rules.md#what-every-rule-shares)) never takes its closing parenthesis, also when the step reported the parenthesis with it: in `export DB_PASSWORD=$(echo VALUE)` a finding on `VALUE` or `VALUE)` comes back as `VALUE`, and what the step reported past the parenthesis stays a finding of its own when it holds a letter or a digit and is dropped otherwise, as the sentence mark in `$(echo VALUE).` and the `#%` in `$(echo VALUE)#%` are, so a second pass reads the same substitution ([Rules](rules.md#what-every-rule-shares)). That parenthesis and such a dropped part are the only characters `widen` takes out of a finding; inside plain parentheses, as in `(echo VALUE)`, a finding on `VALUE` still grows to `VALUE)`, and so it does inside a `$(` glued to other characters, which opens no such substitution. So in `mysql -p$(echo VALUE) db` the first pass leaves a `$(` without its `)`, as in `mysql -p$(echo [redacted secret 1] db`, and a second pass changes nothing. A substitution that holds no space is one token and one component, so a finding inside it grows to the whole of it, both brackets included: `PW=$(VALUE)` comes back as `PW=[redacted secret 1]`. The cost: a password that holds a `)` and stands unquoted in a substitution closes it there, as the shell reads it, so that `)` stays in the text, between two placeholders when the rest of the password holds a letter or a digit, and before that rest, as written, when it holds neither. A placeholder ends every token, so growth never reaches into one.

`widen` closes the one-to-four-character gaps a model tends to leave at punctuation inside or at the edge of a password; it leaves out the sentence tail above.

## `drop_prose(step, naming_words=...)`

`drop_prose` drops the findings of `step` that are ordinary words of a sentence, which a model step tends to report in a chat answer or a note. It tests only findings of the generic kind `secret`, the kind a model stage reports; a finding of a specific kind is kept as the step reported it. A finding is prose when its text is one or more words of lowercase letters of one script, joined by blanks, tabs and the sentence marks `,` `.` `;` `:` `!` `?` `…`, an em dash and an en dash, in any number and order, as `purple tiger eats cold soup`, `sunflower,` and `синий трактор едет тихо` are. Words glued by such a mark with no blank, as `admin:letmein` and `correct.horse.battery`, are prose too. A capital, a digit, a hyphen, an apostrophe, an underscore, a quote, a bracket, a line break, a no-break space, a letter written with a combining accent, a letter of a script without case, such as Chinese or Arabic, any other character, or letters of two scripts make a finding no prose.

A prose finding is dropped only when all three hold: a letter stands somewhere after it on its line, so one that ends its line, or that only blanks, marks or digits follow, is kept; its line holds no `=`; and neither its line nor the line directly before it holds a naming word. An empty line between a naming word and the finding puts the naming word out of reach. A naming word is a form of the kinds of the naming words in force, built in or a deployment's own ([Naming-word data](rules.md#naming-word-data)), matched in any case as a whole word with no letter, digit or `_` on either side: `keys`, `db_password` and `wifiPassword` hold none, while `wifi-password` and `API_KEY` hold one. A pair word such as `creds`, and a word that only hints at a credential, such as `wifi`, `code` or `pin`, keep nothing. A naming word inside the finding keeps it, as in `secret garden`. A placeholder of the run is the redactor's own text, so a naming word or a `=` inside one keeps nothing: `secret` in `[redacted secret 1]` on the finding's line or the line before names nothing there, while `password:` before the placeholder in `password: [redacted secret 1] and purple tiger so you can join` keeps the finding. Only placeholders of the redactor's own form are set aside; in a redactor built with another form, a text such as `[redacted secret 1]` is read as written. The test for a letter after the finding reads its line as written. A dropped finding is no found value, so it makes no copies, while a kept finding keeps every copy of its value, also one that stands where a finding would be dropped.

`naming_words` sets the naming words; the built-in English and Russian words are used when it is omitted, and `default_steps` hands it the naming words it is given. The step reads the text of its run with its placeholders set aside, so when the step reports the same words again, a second pass keeps a prose finding only where the first pass kept it, also where the first pass replaced a value on the finding's line or on the line before it ([A second pass](placeholders.md#a-second-pass)).

Wrap the step after `widen`, so the test reads the grown finding and a word inside a longer token is no prose, and inside `veto`, as the default steps do:

```python
from secret_redactor import Redactor, drop_prose, veto, widen
from secret_redactor.stages import Allowlist, default_rules

steps = [veto(drop_prose(widen(model)), by=Allowlist()), *default_rules()]
```

The cost: a password of plain lowercase words, or one lowercase word, handed over inside a sentence with text after it and with no naming word on its line or the line before, comes back as written where only a model step covered it, as `I set the router to purple tiger eats cold soup so you can join` does, and so does a user and password written as `admin:letmein` in such a place. The same value at the end of its line or near a naming word is read as before.

Combinators nest: `veto(confirm(second, by=base), by=allowlist)` is a valid step.

## `StandIn(stage, placeholder=...)`

`StandIn` is a stage that wraps another stage, takes its name, and has it read a text that holds placeholders of the given form, the redactor's default form when omitted, twice: as written, and with the word `REDACTED` in place of each placeholder. Inside a token that a placeholder borders, a run of characters other than whitespace in which the placeholder counts as no whitespace, the reading as written decides; everywhere else the stand-in reading decides, its offsets mapped back onto the text, and a finding that touches the stand-in covers the whole placeholder. A text without a placeholder is read once.

`default_steps` wraps its model this way. Because the wrapper has the wrapped stage's name, a pipeline holds the wrapper or the bare stage, not both, so a stage used in several places is wrapped once and the wrapper is passed to each. A wrapper of another placeholder form than the redactor's is refused. The wrapper never closes the stage it wraps. [Placeholders](placeholders.md#a-second-pass) explains why the default steps read placeholders this way.

Where the wrapper cuts a span at the edge of such a token, a piece left over that holds no letter and no digit is dropped, as in the redactor's own cut ([Placeholders already in the text](#placeholders-already-in-the-text)), whose statements stay true for a wrapped stage. A span that is invalid for the text the wrapped stage read fails the call with `StageError`, as an invalid span of any stage does. The stand-in word exists only in what the wrapped stage reads, never in the redactor's output and never in what another stage reads. It is no stand-in value in the sense of [Rules](rules.md#what-every-rule-shares), where a stand-in is a value a person wrote in place of a secret, such as `<password>` or `[REDACTED]`, which the rule stages leave as written. This page uses "stand-in" for the wrapper's word and its reading only.

## Merging and kinds

Before a finding of any step, a model's included, is cut against the placeholders, a finding that ends inside the backslashes that escape a double quote, or right after them, ends before them, unless it starts inside them, so the quote keeps every level of its escaping ([Rules](rules.md#what-every-rule-shares)): a finding on `VALUE\` in `{\"token\":\"VALUE\"}` comes back as `VALUE`, and backslashes of the value before the escape stay in the finding. Before `'`, a finding that ends with the backslash before the quote, the last of a run of odd length, leaves that backslash in the text, unless the finding is that backslash alone. The cost: a value whose last character is a backslash, between quotes in a format where a backslash escapes nothing, as an XML attribute or a shell's single quotes, shows that backslash after its placeholder, as in `value="[redacted password 1]\"`. After the steps are united and cut against the placeholders, findings that overlap or touch merge into one region. A region's `stages` lists the stages that found part of it, in the order the stages run.

A value is the exact text of a region. All regions with the same value get one kind, chosen over every finding of every occurrence of that value:

1. any kind other than `secret` beats `secret`;
2. among those, the finding from the earliest top-level step wins;
3. within one step, the longest finding wins, then the leftmost.

So the list order decides between two specific kinds, and you control it. The result never depends on the order in which a stage returns its spans. A value that a further run finds again keeps the kind of the run that found it first.

## Repeated values

When a value found somewhere occurs again elsewhere in the text, the other occurrences are replaced with the same placeholder, even where no stage flagged them. Such a copy region reports empty `stages`. A found value is the text of a region, and also the text of a single finding inside a longer region whose first and last characters are letters or digits. Where both give the same text, the region's kind is used; otherwise the kind of such an inner value is chosen by the three rules above over the findings that give its text, and its copies get a placeholder of their own. A copy is taken only when it does not overlap a placeholder or another region, when no letter or digit touches it on either side, the letter of a one-letter option such as the `-p` of `-p...` aside, when the value has at least `min_repeat_length` characters, and when the value does not stand under its own name at a place that gives it, as in `password=password`, unless the copy stands right after such an option; in a further run the test reads that run's text ([Placeholders](placeholders.md#copies-of-a-found-value)). Values are processed longest first, so a copy of a longer value is never cut by a copy of a shorter one. The search for copies reads the text once for all found values together, so a long log with a different secret on every line costs one pass, not one per secret. At each place it tries one length for each different length among the values that share their first characters, as many as the shortest value has, so its time grows with the length of the text and with the number of those lengths. Tokens of one issuer that vary in length, such as JSON Web Tokens, share a long head and make this search a few times slower than values of one length, still a small part of a call. [Placeholders](placeholders.md) explains the setting and its default.

## A pipeline under full control

`Redactor.default` and `default_steps` cover the common case, and both take a placeholder form and naming words of your choice ([Getting started](getting-started.md#what-the-default-pipeline-runs)). `default_steps` also takes the repeat length for its `Keywords` stage, which is to be the redactor's `min_repeat_length`, while `Redactor.default` uses the default 4 throughout. Both take the client ports, which `default_steps` gives to the allowlist and the rule stages that read the password glued to a client's `-p` and which are to be the redactor's `client_ports` ([Rules](rules.md#urlcredentials)), the mark kind words, which `default_steps` gives to the allowlist and the rule stages and which are to be the redactor's `mark_kind_words` ([Rules](rules.md#what-every-rule-shares)), `min_field_name_letters`, which `default_steps` gives to the rule stages that cut plain fields out of a run of fields joined by `&` and which is to be the redactor's `min_field_name_letters` ([Rules](rules.md#what-every-rule-shares)), and the client table of the password options, which `default_steps` gives to the allowlist and the rule stages that read it and which is to be the redactor's `password_option_clients` ([Rules](rules.md#urlcredentials)), and the endings of the endpoint host names, which `default_steps` gives to the allowlist and the `Entropy` stage and which are to be the redactor's `endpoint_suffixes` ([Rules](rules.md#entropy)), and the three lists of the example passwords in a URL, `url_example_words`, `url_template_users` and `url_template_passwords`, which `default_steps` gives to the allowlist and to `UrlCredentials` and which are to be the redactor's ([Rules](rules.md#urlcredentials)). Both take the resource words too, which `default_steps` gives to the allowlist alone, because no rule stage reads them ([Rules](rules.md#allowlist)). Both take the link phrases too, which `default_steps` gives to the allowlist alone, because no rule stage reads them ([Rules](rules.md#allowlist)). Both take `keep_prose_findings`, which turns off the dropping of the model's findings that are ordinary words of a sentence ([drop_prose](#drop_prosestep-naming_words)). When you need more, build the stages yourself and list them in the order you want. The example below adds a rule stage of your own and a second model to the default model and the built-in rules, and it uses the order, a veto and a confirmation. It ships with the repository as `examples/custom_pipeline.py`:

```python
"""A pipeline under full control: a custom rule, a second model, an order, a veto and a confirmation."""

import re
import sys

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import Span
from secret_redactor import StandIn
from secret_redactor import confirm
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import NewmeanStage
from secret_redactor.stages import default_rules
from secret_redactor.stages.transformers import TransformersTokenClassifier


class AcmeKeys:
    """Finds keys of a made-up internal format: acme_live_ followed by 32 hex digits."""

    name = 'acme-keys'
    _pattern = re.compile(r'(?<![A-Za-z0-9_])acme_live_[0-9a-f]{32}(?![A-Za-z0-9_])', re.ASCII)

    def detect(self, text: str) -> list[Span]:
        """Find the keys in text.

        Returns:
            One span per key.
        """
        return [Span(m.start(), m.end(), Kind.API_KEY) for m in self._pattern.finditer(text)]


def redact_with_two_models(text: str, base_dir: str, second_dir: str) -> str:
    """Redact text with the default model, a second model it must confirm, a custom rule and the built-in rules.

    Args:
        text: The text to redact.
        base_dir: The directory that holds the default model's files.
        second_dir: The directory that holds a token-classification model saved by transformers.

    Returns:
        The text with every secret replaced by its placeholder.
    """
    labels = {'PASSWORD': Kind.PASSWORD, 'AUTH_TOKEN': Kind.TOKEN, 'SECRET_KEY': Kind.API_KEY}
    with NewmeanStage(base_dir) as base, TransformersTokenClassifier(second_dir, labels=labels) as second:
        model = StandIn(base)  # the model reads a stand-in word where a placeholder stands
        redactor = Redactor(
            [
                AcmeKeys(),  # first: its kind wins ties between specific kinds
                veto(widen(model), by=Allowlist()),  # harmless shapes are cut out of the model's findings
                confirm(second, by=model),  # the second model counts only where the first agrees
                *default_rules(),
            ]
        )
        return redactor.redact(text)


if __name__ == '__main__':
    # Read and write UTF-8 bytes, so the stream encoding of the locale never changes the text.
    text = sys.stdin.buffer.read().decode('utf-8')
    sys.stdout.buffer.write(redact_with_two_models(text, 'models/pii-large', 'models/second-model').encode('utf-8'))
```

What each step does:

- `AcmeKeys` is a stage of your own: a `name` and a `detect` method that returns spans of the text it was given. The key format is made up for the example and belongs to no real provider. The stage is the first step, so when it and a later step name different specific kinds for one value, its kind wins. [Writing a stage](stages.md) describes the contract a stage keeps.
- `model = StandIn(base)` has the default model read a stand-in word where a placeholder of the redactor's form stands, outside the placeholder's own token, as in the default steps ([StandIn](#standinstage-placeholder)); the one wrapper serves both places below, because a pipeline may not hold a stage and its wrapper side by side.
- `veto(widen(model), by=Allowlist())` takes the wrapped model's findings, grows each to the token components it shares a character with, and cuts out the harmless shapes the allowlist marks, such as commit ids and the hosts and paths of URLs. The veto changes only this step, so it never removes what the custom stage or a rule stage finds. This step keeps the model's findings of ordinary words of a sentence, which the default steps drop; `drop_prose` around `widen(model)` drops them.
- `confirm(second, by=model)` keeps a finding of the second model only where the default model, read through the wrapper, finds at least one of its characters too, so in a text that holds placeholders the wrapper's two readings decide the confirmation as they decide the step above. The wrapper appears twice in the list and still runs once per run.
- `*default_rules()` adds the built-in rule stages, each a step of its own.

The second model is a `TransformersTokenClassifier`, which needs the `transformers` extra. The label names in `labels` are names a third-party token-classification model may carry; use the names its `config.json` gives in `id2label`, without the `B-` or `I-` prefix. The stage drops every label the mapping leaves out, so a model that also tags personal data reports only the labels you map. [Models](models.md#the-transformers-stage) describes the stage and its settings.

The `with` statement closes both model stages when the function returns. A redactor leaves open every stage you pass to it, so the stages you build are yours to close. The function loads both models on every call so that it stands on its own; a service builds the stages and the redactor once and shares them across calls.

To run the example as a script, fetch the default model into `models/pii-large`, save the second model into `models/second-model`, and pass a text on standard input. The script reads the whole input, every line of it, as UTF-8 and writes the redacted text to standard output as UTF-8, whatever encoding the locale gives the console, so a Russian text redirected from a file on Windows reads as written. The commands below run in a POSIX shell and in `cmd.exe`:

```text
python -m secret_redactor fetch-model models/pii-large
python examples/custom_pipeline.py < notes.txt > notes.redacted.txt
```

PowerShell does not accept the `<` redirection, so in PowerShell hand the second command to `cmd.exe`:

```text
cmd /c "python examples/custom_pipeline.py < notes.txt > notes.redacted.txt"
```

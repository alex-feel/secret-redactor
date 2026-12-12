# Rules

The rule stages find secrets by their shape and by what surrounds them: a provider token by its prefix, a password by the word `password` before it, a URL password by its place in the URL. They are deterministic: the same text always gives the same findings, and none of them loads a model. This page describes each built-in rule, its settings with their defaults and the reason for each default, and the definitions the rules share.

## Using the rules

`default_rules()` returns a new list of the built-in rule stages with their default settings, in this order:

1. `PrivateKeys`
2. `TokenShapes`
3. `UrlCredentials`
4. `AuthHeaders`
5. `KeyValues`
6. `Keywords`
7. `Entropy`

One more built-in rule stage, `PasswordShapes`, is opt-in and not in the list ([PasswordShapes](#passwordshapes)).

The order matters when two rules give the same characters different specific kinds: the earlier rule's kind wins, as [The pipeline](pipeline.md) describes. A provider token therefore keeps the kind of its shape wherever it is assigned or named.

```python
from secret_redactor import Redactor
from secret_redactor.stages import default_rules

redactor = Redactor(default_rules())
clean = redactor.redact('export DB_PASSWORD=...')
```

Every rule stage recognizes placeholders, so it carries the placeholder form as its `placeholder` attribute, and the redactor refuses a stage whose form differs from its own. `default_rules(placeholder=...)` builds every stage with the form you pass; give the redactor the same one:

```python
from secret_redactor import PlaceholderFormat, Redactor
from secret_redactor.stages import default_rules

form = PlaceholderFormat('<<{kind}:{n}>>')
redactor = Redactor(default_rules(placeholder=form), placeholder=form)
```

`default_rules(naming_words=...)` hands your naming words to the stages that read them ([Adding a language](#adding-a-language)). For any other setting, such as the token shapes, a shortest length or the entropy bound, build the stages yourself. Every setting is a keyword argument:

```python
from secret_redactor import Redactor
from secret_redactor.stages import AuthHeaders, Entropy, KeyValues, Keywords, PrivateKeys, TokenShapes, UrlCredentials

redactor = Redactor(
    [
        PrivateKeys(),
        TokenShapes(),
        UrlCredentials(),
        AuthHeaders(),
        KeyValues(),
        Keywords(max_gap=60),
        Entropy(min_length=40),
    ]
)
```

No rule limits the text: a text of any length passes through whole, and the work grows in step with its length.

## What every rule shares

**Tokens.** A token is a maximal run of characters other than whitespace, backticks and quotes (`"` and `'`). Every other punctuation mark, angle brackets included, stays inside a token, because generated passwords contain it.

**Placeholders are hard delimiters.** A placeholder already in the text ends a token, and no rule reads a word inside one: the word `password` in `[redacted password 1]` is no naming word. No rule reports anything in a token that a placeholder borders, and nothing anchors there. A naming word, a pair word, an assignment name, a URL, a connection-string parameter, a header name or a command flag in such a token finds nothing, and neither does a header name that opens with a quote right after a placeholder. The rules report no token shape, no entropy candidate and no password shape in such a token. `PrivateKeys` leaves out a key block whose BEGIN line stands in one, and reports a key block that holds a placeholder without the placeholder and the tokens it borders. Such a token is what remains once a rule replaced a secret inside it, and the rest no longer reads as what the whole token was: the rest of a URL after a replaced password holds no scheme, a header name typed straight after a replaced token stands at a boundary it did not have, and a provider token pasted straight in front of another one now ends where its shape requires. A token is closed the same way when a `;` in it could still start a parameter name of several words that runs into a placeholder, as `;h [redacted token 1]=` could, because no reading of the redacted text can tell whether the replaced text was a word of the name ([Placeholders](placeholders.md#a-second-pass)). For the same reason `Entropy` and `PasswordShapes` test no token that would hold the `=` of a parameter name of several words that runs through a placeholder, as `Source=...` in `;h [redacted token 1] Source=...` would, while the other rules still read a named value there. A value that touches a placeholder is no value, and the search for a value after a naming word stops at the first placeholder. That is why redacting a redacted text again changes nothing, for the default rules and for every rule stage used alone. The rule costs three things. What the first pass leaves of a glued run stays visible on later passes too, such as a provider token pasted in front of another one whose shape alone matched. In a text that already holds a placeholder, the rules miss a new secret glued into the same token as the placeholder, and a value before a `;` whose following words could begin a parameter name that runs into the placeholder. And in such a text, `Entropy` and `PasswordShapes` do not test the token that would hold the `=` of a parameter name that runs through the placeholder.

**Where a value ends.** An unquoted value runs to the next whitespace, backtick, quote, placeholder or the end of the text, or to a `;` before it at which a parameter name of several words starts. A value that opens with a quote or a backtick runs to the matching closing character on the same line, without both. A value that opens with a stand-in that spans tokens, as `<your api key>`, `{{ secrets.token }}` and `os.environ['DB_PASSWORD']` do, is read to its closing bracket on the same line, in every position a rule reads a value from, and is then inert as a whole (see **Stand-ins that span tokens** below). Inside a connection string or a URL query, a `;` or `&` ends a value only where it starts the next `name=value` parameter, so a password holding `&` or `;` is found whole. After a `;`, the next parameter's name may hold words joined by single spaces: a name the client libraries document, in any case, as in `;Initial Catalog=` or `;initial catalog=`, or up to four words with each later word capitalized, as in `;User ID=`. A lowercase name of several words that no client library documents starts no parameter, so a libpq password holding `;`, followed by a space and the next parameter, as in `password=...;x dbname=orders`, is found whole. Every rule ends a value before the `;` of a name of several words, outside a connection string too: in `X-Api-Key: ...;data source=...` the header value stops at the `;`, because the rules read the token that holds `source=` as a parameter of that name, and a finding that took the `;` in would leave the redacted text with no name to read there. The cost: a secret that holds `;` and a word, followed by a space, a capitalized or documented word and `=`, is found only up to the `;`. Outside a connection string, a `;` before a name of one word, as in `...;Name=...`, stays inside the value. In the Redis client form, a `,` ends a value where it starts the next `name=` parameter. In a connection string, a `;` that ends the token, before whitespace, a quote, a backtick or the end of the text, closes the last parameter and is no part of the value: `Password=...;` gives the value without the `;`, and an inert value before a final `;` stays inert. Connection strings usually end in `;`, and a value that truly ends in one is quoted there. A setting is a connection-string parameter when its name follows a `;` or a Redis `,`, when such a separator that starts the next parameter follows its value, or when its name is `password` or `pwd` followed by `=`, alone or in the space-separated form `host=... password=...;`, so every rule ends that value where `UrlCredentials` does. The name of a setting is the word glued to its separator, or separated from it by blanks only, whatever naming phrase that word ends. In `...;access token=...;` the name is `token` and a space stands before it, so the value keeps its closing `;`, as it does in `the access token=...;`. In `...;token=...;` the name follows the `;`, and the value ends before the closing one. Only the character right before that word decides, so a finding that takes in a `;` and the first words of a phrase leaves the reading of the value as it was. The cost: in `Server=db.example.com;Access Token=...;` the name `Token` follows a space too, so its value keeps the closing `;` unless another parameter follows.

**The punctuation a sentence puts after a value.** Several readings below set aside what a sentence types right after a value: one closer `)`, `]`, `}` or `>` that has no opener in the value and one sentence mark `.`, `,`, `;`, `:`, `!` or `?`, in either order, or one of the two alone, at the end of a token that whitespace or the end of the text follows. A reading that sets aside one character only, such as the scored form of `Entropy`, follows the same condition. A token that a closing quote or backtick ends keeps that punctuation, because a value in quotes or backticks is the quoted text whole: a mark typed inside the closing quote, as in `"see (services/billing/app/warmup/timeouts_cache_v2.go)."`, is read as part of the value. A harmless shape is then judged with that punctuation, so `Entropy` reports the path of that example, and a padded encoding with a mark inside its quotes is not read as a padded encoding. The one reading that also sets the punctuation aside before a closing quote or backtick is the host that ends a raw URL password ([UrlCredentials](#urlcredentials)).

**Connection strings.** People paste connection strings in the forms the database and cloud vendors document, and the rules report the secret in them and nothing else: a host, a port, a database name or a user name stays out of every finding, with the one exception noted at the end of this passage. The forms:

- parameters separated by `;`, as in `Server=db.example.com;Database=orders;User Id=app;Password=...;`, the ODBC form with a `Driver={...}` parameter, the storage-account form with `AccountKey=...` and the Service Bus form with `SharedAccessKey=...`;
- names of several words, as in `Data Source=db.example.com,1433;Initial Catalog=orders;User ID=app;Password=...`, also in lowercase, as generated configuration writes them, as in `data source=db.example.com,1433;initial catalog=orders;user id=app;password=...;application name=...`;
- the Redis client form, a `host:port` list at the start of a token or after `=`, then parameters separated by `,`, as in `cache.example.net:6380,password=...,ssl=True`;
- the space-separated libpq form, `host=db.example.com port=5432 user=app password=...`;
- JDBC URLs, with the parameters in the query or after the host, as in `jdbc:sqlserver://db.example.com:1433;user=app;password=...`. An `@` in such a parameter value is no part of a userinfo.

A parameter value may be a URL, as in `Endpoint=sb://ns.example.net/;SharedAccessKeyName=...;SharedAccessKey=...`. Such a URL ends where the next parameter after its userinfo starts, so a URL password holding `;` and `=` stays whole, and the parameters after the URL are read as parameters. The password parameters are credential positions, and a parameter whose name names a secret for `KeyValues`, such as `SharedAccessKey` or `AccountKey`, gives its value with the kind its name names. `Entropy` scores each parameter value on its own and never a stretch across a parameter boundary, so a random value of 32 or more characters in a parameter no rule names is found alone. The exception is a token of only two parameters whose second name is neither a documented parameter name nor one that names a secret, or whose first value holds a `&` that starts a parameter, which `Entropy` reads as one assignment (see its section below).

**Documented parameter names.** The parameter names that the client libraries document ship as `data/connection_parameters.toml` inside the package, one list per client: the SQL Server client, the SQL Server ODBC driver, Npgsql, the two MySQL clients for .NET, StackExchange.Redis, and the storage-account and Service Bus forms. The rules compare a name with the lists without regard to case. The lists decide two things. A lowercase name of several words, such as `initial catalog`, starts a parameter only when a list holds it. A single `;` in a token splits it into two parameters when the name after the `;` is in a list or names a secret, and so do several `;` that each come before a listed name, as in `server=db.example.com;port=3306;user id=app`. So `Password=...;Server=db.example.com` keeps its host, while a generated password that holds `;`, letters and `=` is found whole, because its letters are no documented name.

**Inert values.** Values that stand in for a secret rather than being one are never reported: an empty value, `***` and other runs of `*` or `x`, `...`, a name in angle brackets such as `<password>`, `${...}`, `$VAR`, `{{...}}`, `%s`, `%(...)s`, `os.environ[...]`, and the words `changeme`, `example`, `null`, `none`, `true` and `false`, without regard to case. The list ships as `data/inert_values.toml` inside the package. Three other template forms are no inert values: `%NAME%`, a single-braced name such as `{password}` and a word such as `YOUR_PASSWORD`. They stay values, and in the ODBC form braces quote a real password, so in a credential position, as in `Password={db_password};` or `Password=%DB_PASSWORD%;`, the rules report them. The cost: a connection string pasted from a template with such a password is replaced, and the benchmark counts these lines as flagged in its `naming-word` row.

**Stand-ins that span tokens.** Three of the inert forms may hold a character that ends a token, and the data file lists them apart as `spaced_patterns`: a name in angle brackets, as in `API_KEY=<insert your api key>`, and a template reference in double braces, as in `Authorization: Bearer {{ secrets.deploy_token }}`, which may hold spaces, and a Python environment lookup, as in `DB_PASSWORD = os.environ['DB_PASSWORD']`, whose key may hold quotes. Such a stand-in opens where a value can, at the start of the text or after whitespace, a quote, a backtick, `=`, `:` or a placeholder, and closes at the first closing bracket on the same line; the brackets of a name may hold only letters, digits, spaces, `.`, `-` and `_`, and the brackets of a lookup hold no whitespace, so `os.environ[API TOKEN]` is no stand-in. Every rule reads it whole, to its closing bracket, in an assignment, after a naming word, in a connection-string parameter of each form, in a URL query or fragment value, as the password of `curl -u` and as a header value, and finds it inert. In `?token=<your token>&page=2` and in `curl -u admin:<your password> https://...` the stand-in runs past the end of its token and of its URL, and the rules read it whole all the same. The rest of the line is read as before: in `API_KEY=<old key> NEW_KEY=...` the second value is still found. No word inside such a stand-in is a naming word for `Keywords`, and `Entropy` and `PasswordShapes` test none of its tokens. A value read outside it ends before its opening bracket, and a value read inside it ends before its closing bracket, so no finding takes a bracket. A placeholder counts as a word of the stand-in, so when a provider token inside one is replaced, as in `{{ [redacted token 1] }}`, a second pass reads the same stand-in. A bracket that does not close on the line, a bracket glued to other characters, as in `P<x y>`, and a name in angle brackets or a template reference that holds no space read as before. A Python environment lookup whose key is quoted is read whole to its closing bracket, whatever follows the bracket. A lookup whose key is not quoted, as `os.environ[NAME]`, holds no character that ends a token, so it is one token and no stand-in that spans tokens, and the rules read it as any inert value of one token: alone it is inert, and with punctuation glued after its closing bracket, as in `os.environ[NAME],` or `os.environ[NAME])`, it is a value that keeps that punctuation, as the shared value end keeps it for every value ([KeyValues](#keyvalues)). A reading that sets aside one character after a value (see the shared definitions above), such as the token right after a naming word, finds the lookup inert when that one character is all that is glued to it, as in `the password os.environ[NAME],`, and reports the rest with it otherwise, as `os.environ[NAME])` in `the password os.environ[NAME]).`. A credential position that takes a value as written, such as an assignment, a header value or a connection-string parameter, reports the lookup with all of its punctuation, as it reports `${NAME},`. In a URL userinfo, as in `https://admin:<your password>@db.example.com`, the first space ends the URL, so no rule reads a value there, and the allowlist judges what is left of the URL as it judges any URL. The costs: a real value of several words written inside angle brackets or double braces is not reported as a value, and a lookup with an unquoted key and punctuation glued after it, as `password=os.environ[NAME],` in a call, is replaced. What a stand-in holds is still found where it has a shape of its own: a provider token by its shape, and inside double braces a named value, a connection-string password or a header value, as `...` in `{{ password=... }}`.

**The value-shape test.** A value found after a name or a naming word must look like a secret. The test rejects a value that is shorter than the rule's `min_length`, is inert, touches a placeholder, is a command-line flag (`-` or `--` and letters joined by `-`, with an optional `=value`), is a path, is a URL, or holds only letters joined by `-`, `_` or `.`, such as an identifier, a header name or a dotted module path. A path starts with `/`, `./`, `../` or `~/` and holds only letters, digits, `.`, `_`, `-` and `/`, or it is a Windows drive path: an ASCII letter, `:`, then `\` or `/`, then only letters, digits, `.`, `_`, `-`, `\` and `/`, as in `GOOGLE_APPLICATION_CREDENTIALS=C:\Users\me\keys\sa.json` or `PASSWORD_FILE=C:/ProgramData/app/db_password.txt`, which stay as written. The letters and digits of a path may be of any alphabet, so `export GOOGLE_APPLICATION_CREDENTIALS=/home/иван/keys/sa.json` and `PWD=/srv/данные/app` stay as written too, and a letter written as a base letter and one or more combining marks, as macOS writes `й`, `ё` and `ễ` in file names, counts as that letter. Any other character, such as a space, `#`, `%` or a `:` after the drive colon, makes the value no path. The flag and path clauses look at the whole value, so a password that starts with `-` or `/` still passes, and the whole value is tested as a path before any reading splits it, so the drive colon of `credentials: C:\Users\me\.aws\credentials` never splits it into a user name and a password, and neither does the drive colon of a path that stands later in running text, after a word that is no connector, inside brackets or before the punctuation a sentence puts after a value (see the shared definitions above), as in `the password file (C:\Users\me\db.txt), see`. One exception holds for the drive colon alone: after a naming word or a pair word, a Windows drive path that a line reference ends, the form in which compilers and runtimes print the place of an error, counts as a path too, so its drive colon splits nothing. The .NET stack frame `at App.Auth.Login(String password) in C:\src\App\Auth.cs:line 57` stays as written, and so do `the token check fails at C:\src\app\auth.js:57` and `at verify (C:\src\app\auth.js:57:12)`. A line reference is `:` and digits, `:` and digits twice (a line and a column), or `:` and one word of letters in any alphabet, the `line` or `строка` of a .NET frame, whose number is the next token. The reference has to end the value, so the secret on a line of grep output such as `C:\app\app.conf:12:password=...` is still replaced, and a value with another `:` after the drive colon, such as `C:\x:y9Z:k2Q`, keeps its reading. The value-shape test takes no such exception: `DB_PASSWORD=C:\x\y.cs:57` is no path and is replaced, and so is `token C:\src\app\auth.js:57`, where the path is the token right after the naming word and so the value itself; a POSIX path with a line reference keeps its reading too. Five costs follow. A password shaped exactly like a drive path, a letter, `:`, a slash and then only letters, digits, `.`, `_` and `-`, as in `DB_PASSWORD=Q:/...`, is not found by the rules and is left to the model, while one that holds any other mark after the drive letter is still found. A password shaped exactly like a POSIX path, such as a `/` followed by a word and a year, is left to the model in the same way, whatever alphabet the word is written in. A network share (`\\server\share\file`) and a relative path (`keys/sa.json`, `config\token.txt`) are no paths, because a random secret can have their shape, so such a value under a secret-naming name is still replaced. A user name of one letter with a password that starts with `\` or `/`, holds only the characters of a path and ends in a line reference, as in `login: C:\...:57`, reads as a drive path, so the rules do not split it and leave it to the model. A path in brackets right after a naming word or its connector, or right after a separator, is the value itself, and the test reads it with its opening bracket, so it is no path and is replaced when it passes the rest of the test: `add your SSH key (~/.ssh/id_ed25519.pub) to the server` comes back as `add your SSH key [redacted secret 1] to the server`, and `token: (/etc/app/token.txt).` loses its path as well. A value after a separator keeps a sentence mark glued to it in the same way, so `password: C:\Users\me\db.txt, see` loses its path too. Without the brackets, as in `add your SSH key ~/.ssh/id_ed25519.pub to the server`, and in brackets after a word that is no connector, as in `the token file (~/.config/gh/hosts.yml) expired`, the path stays as written.

**Where a token shape ends.** A shape keeps the bound its gitleaks source gives the token, and `src/secret_redactor/stages/_token_shapes_data.py` states how each kind of bound was converted. A shape whose source ends in the gitleaks terminator ends wherever letters, digits and the characters `_`, `-`, `+`, `/` and `=` end: a comma, a period, a bracket or an ampersand right after the token does not hide it, while a token-like stretch inside a longer base64 run is no token. A shape whose source sets a word boundary there ends wherever letters, digits and `_` end. A shape whose source sets no bound matches wherever its prefix stands, as in gitleaks: a token typed straight after a word, inside a longer run, or followed by more letters and digits is masked over its prefix and body, and a body of fixed length leaves the characters after it outside the finding. The data module shows which bound each shape of the table below carries.

## What is left to the model

The rules find what has a shape or a name: provider tokens, key blocks, credentials in their positions, values after naming words and long random values. A short password with no naming word before it and no structure, such as a word and a year typed in the middle of a sentence, has neither, and only a model stage finds it. The same goes for a secret whose naming word is a phrase the naming words do not list, or a setting name glued from words with no separator that does not end in `password`, such as `DBPASS`. A password shaped exactly like a path, a POSIX path or a Windows drive path in any alphabet, is left to the model as well (see the value-shape test above). A value made only of letters after a naming word is left to the model too, because the word after `token` or `secret` is usually the next word of the sentence. One part of the first class has an opt-in rule: once you add the `PasswordShapes` stage, it finds a short password with no naming word that mixes lowercase and uppercase letters, digits and a punctuation mark ([PasswordShapes](#passwordshapes)). A word and a year holds no punctuation mark, so it stays with the model.

## TokenShapes

Stage name `token-shapes`. It finds provider tokens and API keys by their shape, with the kind each shape names. The shapes are adapted from the rules of [gitleaks](https://github.com/gitleaks/gitleaks), distributed under the MIT License. `THIRD_PARTY_NOTICES.md` carries the license, and `src/secret_redactor/stages/_token_shapes_data.py` names the gitleaks release, the rules it adapts, and how each pattern was brought from Go's regular-expression syntax to Python's.

**Settings.** `shapes` replaces the built-in table, which `builtin_token_shapes()` returns, with your own list of `TokenShape`. A shape whose pattern does not compile under `re.ASCII`, names a group its pattern does not have, or carries an invalid kind word fails the construction with `ConfigurationError`.

**Which shapes are in the table.** The table holds the shapes whose matches begin with a distinctive literal prefix, plus two structural shapes. The gitleaks rules that need a keyword before a generic value stay out, because `KeyValues` and `Keywords` cover named values, and so do the private-key rules, which `PrivateKeys` replaces. A match that shares a character with a placeholder is not reported.

**Two rewritten shapes.** A Telegram bot token is a run of 5 to 16 digits, a colon, `A` and 34 letters, digits, `_` or `-`, with no digit right before it, and it needs no naming word nearby, because bot tokens pasted in URLs and sentences have none. The trade: any string of exactly that shape is masked. The digit-only guard on its left lets the shape match right after `bot` in a URL path such as `/bot<id>:<token>/getMe`. A Mailgun private key is `key-` and 32 lowercase hexadecimal digits between word boundaries.

The table, generated from the data:

<!-- token-shapes:start -->

| Shape | Kind | A match begins with |
| --- | --- | --- |
| `aws-access-token` | token | `A3T`, `AKIA`, `ASIA`, `ABIA`, `ACCA` |
| `github-pat` | token | `ghp_` |
| `github-oauth` | token | `gho_` |
| `github-app-token` | token | `ghu_`, `ghs_` |
| `github-refresh-token` | token | `ghr_` |
| `github-fine-grained-pat` | token | `github_pat_` |
| `gitlab-pat` | token | `glpat-` |
| `gitlab-pat-routable` | token | `glpat-` |
| `gitlab-ptt` | token | `glptt-` |
| `gitlab-rrt` | token | `GR1348941` |
| `gitlab-deploy-token` | token | `gldt-` |
| `gitlab-cicd-job-token` | token | `glcbt-` |
| `gitlab-runner-authentication-token` | token | `glrt-` |
| `gitlab-runner-authentication-token-routable` | token | `glrt-` |
| `gitlab-feed-token` | token | `glft-` |
| `gitlab-incoming-mail-token` | token | `glimt-` |
| `gitlab-scim-token` | token | `glsoat-` |
| `gitlab-kubernetes-agent-token` | token | `glagent-` |
| `slack-bot-token` | token | `xoxb-` |
| `slack-user-token` | token | `xoxp-`, `xoxe-` |
| `slack-app-token` | token | `xapp-` |
| `slack-webhook-url` | token | `https://hooks.slack.com/`, `http://hooks.slack.com/`, `hooks.slack.com/` |
| `stripe-access-token` | token | `sk_`, `rk_` |
| `openai-api-key` | api key | `sk-` |
| `anthropic-api-key` | api key | `sk-ant-api03-` |
| `anthropic-admin-api-key` | api key | `sk-ant-admin01-` |
| `gcp-api-key` | api key | `AIza` |
| `npm-access-token` | token | `npm_` |
| `pypi-upload-token` | token | `pypi-AgEIcHlwaS5vcmc` |
| `sendgrid-api-token` | token | `SG.` |
| `twilio-api-key` | api key | `SK` |
| `huggingface-access-token` | token | `hf_` |
| `huggingface-organization-api-token` | token | `api_org_` |
| `digitalocean-pat` | token | `dop_v1_` |
| `digitalocean-access-token` | token | `doo_v1_` |
| `databricks-api-token` | token | `dapi` |
| `notion-api-token` | token | `ntn_` |
| `linear-api-key` | api key | `lin_api_` |
| `sentry-user-token` | token | `sntryu_` |
| `sentry-org-token` | token | `sntrys_eyJpYXQiO` |
| `shopify-access-token` | token | `shpat_` |
| `shopify-shared-secret` | token | `shpss_` |
| `square-access-token` | token | `EAAA`, `sq0atp-` |
| `heroku-api-key-v2` | api key | `HRKU-AA` |
| `azure-ad-client-secret` | token | no fixed text (structural shape) |
| `vault-service-token` | token | `hvs.` |
| `vault-batch-token` | token | `hvb.` |
| `age-secret-key` | private key | `AGE-SECRET-KEY-1` |
| `1password-service-account-token` | token | `ops_eyJ` |
| `jwt` | token | `ey` |
| `telegram-bot-token` | token | no fixed text (structural shape) |
| `mailgun-private-api-token` | api key | `key-` |

<!-- token-shapes:end -->

## PrivateKeys

Stage name `private-keys`, kind `private key`. It finds PEM, OpenSSH and OpenPGP key blocks whose label ends in `PRIVATE KEY` or `PRIVATE KEY BLOCK`. A block from its BEGIN line to the next END line of the same label is one finding, armor lines included. A BEGIN line with no matching END line covers the base64 body lines after it, so a key pasted without its last line is still masked; armor header lines such as `Proc-Type:` and the blank line after them belong to the block. A placeholder inside a block is cut out of it. The stage has no settings besides `placeholder`.

## UrlCredentials

Stage name `url-credentials`. It finds credentials by their position, so a value there counts as a credential whatever it looks like:

- the password of a URL userinfo, `scheme://user:...@host` and `scheme://:...@host`, kind `password`, also when it is pasted as typed (below);
- a URL query or fragment value whose parameter name, lowercased without `-` and `_`, is `password`, `passwd`, `pwd` or `pass` (kind `password`), `token`, `accesstoken`, `refreshtoken` or `idtoken` (kind `token`), `apikey` or `key` (kind `api key`), or `auth`, `secret`, `clientsecret`, `signature`, `sig` or `credential` (kind `secret`);
- the `password=`, `pwd=` or `user password=` value of a connection string in ODBC, ADO, JDBC, Redis and libpq forms, after a `;`, after a Redis `,` or at the start of a token, kind `password`. A token that starts with `pwd=` or `password=`, in any letter case, and whose whole value is a path by the path clause of the value-shape test, a POSIX path or a Windows drive path, is no password parameter: a pasted `env` or `printenv` dump holds the shell's working directory as `PWD=/home/runner/work/app`, and that line and every copy of its path stay as written, as do `pwd=C:\srv\app` and `PWD=/srv/данные/app`. After a `;` or a Redis `,` the parameter keeps its reading whatever its value, so `Server=db.example.com;Pwd=/x1/y2` gives `/x1/y2`. The cost: a short password shaped exactly like a path in any alphabet, as in `password=/dev/shm` or `pwd=Q:/...`, is not found this way, while a long random one that starts with `/` is still found by `Entropy`, with the kind `secret`;
- the password after the first colon of the `USER:PASSWORD` argument of `curl -u` or `curl --user`, kind `password`, when `curl` stands earlier in the same command; a line that ends in `\` continues the command onto the next line, and a private key block counts as one line, so a flag after the block's END line belongs to a `curl` on its BEGIN line, as it does once the block's placeholder replaces it;
- the `<id>:<token>` part of a `/bot<id>:<token>` URL path segment, kind `token`.

An inert value, such as the one in `postgres://app:${DB_PASSWORD}@db.example.com`, is not reported, and neither is a value that stands in a token a placeholder borders, or whose URL, connection-string parameter, `curl` or `-u` flag stands in one.

**A password pasted as typed.** A URL password should be percent-encoded, but people paste it as they typed it. It may then hold `/`, `?` or `#`, which end the authority by the standard reading, and an `@` before them, which ends the userinfo there by the same reading. So the rule tests the host that the standard reading gives, in two cases:

- when what the standard reading takes for the authority holds no `@`, the host is the whole authority;
- when the authority holds an `@` and the userinfo before its last `@` holds a password, which a `:` in it shows, the host is the part after that `@`.

When that host cannot be a host with an optional numeric port, the userinfo runs to the last `@` that a host with an optional numeric port follows in the URL's list item (below), which for a URL alone in its token is the rest of the token; when no such `@` stands later, the standard reading stands. So in `postgresql://app:...@db.example.com:5432/orders` the rule finds a password whole when it holds `/`, `?`, `#` or a later `@`, or an `@` before its first mark followed by a piece that cannot be a host, and every other reader of the URL sees a userinfo there. A host that ends its token may carry a sentence mark, a closer without its opener, or a closer and a sentence mark in either order, so `(redis://:...@cache.example.com:6379)`, `(redis://:...@cache.example.com:6379).`, `(It is in mongodb://app:...@db.example.com.)`, `redis://:...@cache.example.com:6379,` before a space, `"postgres://app:...@db.example.com:5432."` with the period inside the quotes and the last URL of `hosts: [https://u:...@h1:9200,https://u:...@h2:9200]` give their passwords whole too. A userinfo without a password keeps the standard reading, because package requirements put a version or revision after an `@` in such URLs: `git+ssh://git@github.com:org/repo.git@v1.2` gives no finding.

A host name is made of letters, digits, `_`, `.` and `-`, with letters beyond ASCII for internationalized domain names and `_` for service names such as `db_primary`, as the URL standard admits them. A bracketed IPv6 address counts as a host, and so does a host and port followed by `;` parameters, as in a JDBC URL or `redis://cache.example.net:6380;password=...`, whose `@` in a parameter value stays part of that value. An empty authority, as in `file:///...`, counts as a host; an empty piece after the `@` of a userinfo that holds a password does not. Ordinary URLs with an `@` after the host keep their reading and give no finding, as in `https://registry.example.com/@scope/pkg`, `https://example.com:8080?email=a@b.example`, `http://localhost:3000/#/@me`, `http://[::1]/@x` and `s3://bucket/key@version`. A password before such a host, as in `https://user:...@example.com/?email=a@b.example`, or before a list of hosts with no `@` after it, as in `postgresql://app:...@h1:5432,h2:5432/orders`, is found alone.

The costs that remain:

- a raw password whose part before its first `/`, `?` or `#`, or before a `;` that starts a parameter, is all digits reads as a port;
- a raw password whose piece between an `@` and its first `/`, `?` or `#` can be a host ends the userinfo at that `@`, as `app:...@db2/...` does;
- a URL without a userinfo whose authority is a list of hosts or has an empty or non-numeric port reads as holding a userinfo when an `@` that a host follows stands later in its list item: the text before its first `:` reads as the user and stays, and the finding covers the rest up to that `@`, the port, the later hosts, the path and the query, as in `https://example.com:/a@b.example.org` and `mongodb://h1:27017,h2:27017/db?appName=x@y.example`;
- when the host after the `@` of a password is a list of hosts, is empty, or has an empty or non-numeric port, and an `@` that a host follows stands later in the same list item, the userinfo runs to that later `@`, so the finding also covers the hosts, path and query before it, as in `mongodb://app:...@h1:27017,h2:27017/db?appName=x@y.example`;
- after a raw password, a later parameter of the same token whose value holds an `@` that a host follows is taken into the password, as in `NAME=scheme://app:...@db.example.com/orders;Contact=a@b.example.com`, where the finding runs to `Contact=a`. The search for the later `@` does not stop at a `;` that starts a parameter, because a raw password may hold `@word;name=`, as in `NAME=s://app:...@abc;x=1@db.example.com`, which is found whole; a password cut short leaves part of it in the text, while a wider mask hides a little more than it needs to.

**A list of URLs.** A token may hold several URLs joined by `;` or `,`: the broker list `amqp://user:...@h1:5672//;amqp://user:...@h2:5672//` that task queues document, the comma-separated address list of an AMQP client, `REDIS_URLS=redis://:...@h1:6379/0,redis://:...@h2:6379/0`, or the YAML flow list `hosts: [https://user:...@h1:9200,https://user:...@h2:9200]`. A `;` or `,` followed right after by a URL start, a scheme and `://`, ends the URL before it, also when that URL carries a query or fragment, as in `redis://:...@h1:6379/0?ssl=true,redis://:...@h2:6379/0` or `rediss://:...@h1:6380/0?ssl_cert_reqs=required;rediss://:...@h2:6380/0?ssl_cert_reqs=required`. The rule reads each URL of the list by itself: it finds each password alone, and the search for a later `@` after a raw password stays inside the password's own list item, so `amqp://user:...@host1:5672,amqp://user:...@host2:5672` gives two findings even when the first password holds `/`. When the list is the value of a connection-string parameter, as in `Endpoint=sb://a.example.net/,sb://b.example.net/;SharedAccessKey=...`, each of its URLs ends where the next parameter starts, so the key after the list is still a named value. A URL after any other character stays part of the URL around it, as a redirect target after `=` in `https://example.com/login?next=https://example.org/path` or an archive path after `/` does, and a list of hosts with no scheme before each host, as in `mongodb://app:...@h1:27017,h2:27017/db`, is one URL. A `;` or `,` in a query or fragment ends the item too, unless that query or fragment continues after it, and the one sign of that is an `&` and a parameter name later in the token, in a list item before that item's own `?` or `#`. Such a parameter belongs to no query of its own item, so it continues the query the separator stands in, and the URLs between are a value of that query: in `https://example.com/cb?scope=a,https://x.example/y&token=...` and `https://example.com/cb?next=https://a.example.com/x,https://b.example.com/y&token=...` the token stays a query value of the one URL, while in `https://example.com/cb?next=https://a.example.com/x,amqp://user:...@h2.example.com` the rule reads the password after the `,` as the password of its own URL. A separator after the last such parameter ends the item again, so `https://example.com/cb?next=https://a.example.com/x,https://b.example.com/y&token=...;amqp://user:...@h2.example.com` gives a token and a password. Two costs remain. A later such parameter keeps every separator in a query before it from ending an item, the query of an earlier item included, so in `redis://:...@h1/0?ssl=true,redis://:...@h2/0,https://h3.example.com/cb?scope=a,https://x.example/y&token=...` the first URL runs to the end of the token and the password of the second URL is not found. A `;` and a parameter name are no such sign, because after a list of URLs they start the next parameter of a connection string, as `;SharedAccessKey=` does in `Endpoint=sb://a.example.net/?x=1,sb://b.example.net/;SharedAccessKey=...`, so `https://example.com/cb?scope=a,https://x.example/y;token=...` reads as two URLs and its token is not found, while `CB=https://example.com/cb?scope=a,https://x.example/y;token=...` gives a token, because the name in front makes the token a connection string.

**Settings.** `min_length`, default 1: the shortest value reported. The position alone makes a value a credential, and a one-character password is still a password, so the stage reports every value by default.

## AuthHeaders

Stage name `auth-headers`. It finds the values of HTTP headers that carry credentials: `Authorization: Bearer ...` and `Authorization: Token ...` give a token, `Authorization: Basic ...` a password, and `X-Api-Key`, `Api-Key`, `X-Auth-Token`, `Private-Token` and `X-Access-Token` an API key or a token. A header matches without regard to case, bare, inside `curl -H "..."` and in JSON-like text such as `"Authorization": "Bearer ..."`. The value runs to a quote, a backtick or whitespace. An inert value such as `$TOKEN` or `<token>` is not reported, nor is a value in a token that a placeholder borders, and a header name in such a token, or right after a placeholder, anchors nothing. The stage has no settings besides `placeholder`.

## KeyValues

Stage name `key-values`. It finds values assigned to names that name a secret, in the forms `NAME=VALUE` (which covers `export NAME=VALUE` and `.env` lines), `NAME = VALUE` with spaces or tabs on both sides of the `=`, as TOML, INI and Python settings write it, `NAME: VALUE`, `NAME := VALUE` and JSON-like `"name": "value"`. A blank on one side of the `=` only, as in `NAME =VALUE` or `NAME= VALUE`, makes no assignment. In `NAME = VALUE` the name is the word the blanks and the `=` follow, as `aws_secret_access_key` is in `aws_secret_access_key = ...`.

The stage splits a name into components at `_`, `-`, `.` and between camelCase words, so `DB_PASSWORD`, `db.password` and `dbPassword` all read as `db password`. The name names a secret when one component is an identifier word of the naming words (`password`, `passwd`, `pwd`, `pass`, `sshpass`, `token`, `apikey`, `secret`, `auth`, `credential`, `credentials`), or when two adjacent components form a naming-word form such as `api key` or `access key` or join into an identifier word such as `apikey`. The word `key` counts only as the last component after another one, as in `API_KEY` or `SECRET_KEY`, so `KEY_ID` and `API_KEY_ID` name no secret. A component that ends in `password` after at least one other letter names a password too, with the kind the identifier word `password` has, when the naming words list `password` as an identifier word: the glued names that vendors document, such as `PGPASSWORD` of libpq and `MYSQLPASSWORD`, `REDISPASSWORD` and `MONGOPASSWORD`, and the ones people choose, such as `DBPASSWORD` or `rootpassword`, are read, so `PGPASSWORD=... psql -h db.example.com -U app orders` gives the password. The identifier word `sshpass` names the variable that `sshpass -e` reads. No other naming word is matched at the end of a component, because `pass`, `key` and `auth` end ordinary words such as `bypass`, `monkey` and `oauth`, and `passwd` ends `NOPASSWD` of a sudoers line. The cost: a value under such a name is replaced whenever it passes the value-shape test, a number of at least `min_length` digits included, as `disabled-2024` is in `autopassword=disabled-2024` and `20240501` in `lastpassword=20240501`, while the bare lines `nopassword=true` and `showpassword: false` stay. A sentence mark glued to such a plain value changes that, as it does under every name that names a secret (below): `sets showpassword: false.` loses `false.`.

The kind is the kind of the last naming word in the name, the two-component form first. An identifier word names the kind it is listed under in the `[identifiers]` table, a two-component form the kind of the form, and `key` on its own the kind `secret`: `DB_PASSWORD`, `DB_PASS` and `PGPASSWORD` are passwords, `AUTH_TOKEN` a token, `SECRET_ACCESS_KEY` and `API_KEY` API keys, and `SECRET_KEY` a secret.

The value follows the shared value end, or the connection-string one for a connection-string parameter, and must pass the value-shape test. The shared value end keeps a sentence mark or closer glued to the value, so under any name that names a secret the stage replaces a plain word together with the mark after it when the two hold at least `min_length` characters: `password: required.` loses `required.`, and `show_password: false.`, `showPassword: false.` and `showpassword: false.` lose `false.`, as they lose `false,`, `false!`, `false;` and `false)`. `nopassword=true.` stays, because `true.` has five characters. A name inside a URL is left to `UrlCredentials`, while the parameters after a URL that is itself a connection-string parameter value are read as assignments, so `SharedAccessKey=...` after `Endpoint=sb://...;` is found. A name in a token that a placeholder borders anchors nothing, and a value in such a token is not reported.

The spaced form costs something: settings files and code assign more than secrets to secret-named settings, and the stage replaces any such value that passes the value-shape test. `auth_token = get_token()` loses `get_token()`, `password = input("Password: ")` loses `input(`, and `secret_name = "prod/db/main"` loses `prod/db/main`.

**Settings.**

- `min_length`, default 6: the shortest value reported. Six characters keep out the short settings, flags and switches that configuration assigns to secret-named keys, such as `on`, `0600` or `auto`, while a credential is longer.
- `naming_words`, default the built-in English and Russian words: the words that qualify a name, described under the naming-word data below.

## Keywords

Stage name `keywords`. It finds the value people write after a naming word, such as `password`, `api key` or `пароль`, on the same line.

**Naming words.** A naming word matches only as a whole word, without regard to case, between Unicode word boundaries, so `passes` and `compass` never match `pass`, and `ключ` never matches inside `подключения`. The kind is the kind the naming word names. A naming word inside or right next to a placeholder anchors nothing.

**The value slot.** Within `max_gap` characters after the naming word, on the same line and before the next placeholder, the stage looks for a value in three forms:

1. a value in backticks or quotes, as in ``Password for the staging database: `...` ``;
2. a value after `:`, `=`, `:=`, `—` or ` - `, optionally quoted, as in `password: ...`;
3. the unquoted token right after the naming word, or right after a connector word that follows it, as in `set the admin password to ...,` or `api key ...`, with one trailing sentence mark or unbalanced closer stripped where whitespace or the end of the text follows it (see the shared definitions above). When the token without that character is shorter than `min_length`, the character stays: a password one character short of `min_length` is found with the mark after it, and an inert value of that length, as `${NAME},` under the default `min_length` of 8, is a value with its mark and is replaced.

Words may stand between the naming word and a value of the first two forms. Such a value shorter than `min_length` is no candidate, and a quote glued to a letter, as in `isn't`, opens none. A separator inside a URL or a Markdown link target counts for nothing, and so does the drive colon of a value that is a Windows drive path as a whole or a drive path that a line reference ends, as in `in C:\src\App\Auth.cs:line 57` (see the value-shape test above). A value after a separator takes the connection-string value end when the name of the assignment is a connection-string parameter, as in `;Password=...;`, `,password=...,ssl=True` and `Password=...;`; that name is the word glued to the separator, so after `access token=` it is `token` (see the shared definitions above).

A token of the third form is a candidate only when it passes the value-shape test, because the word after a naming word is usually the next word of the sentence, as in `password reset`. It is judged by its core, because punctuation around a word never makes the word a value: leading openers and Markdown emphasis marks (`(`, `[`, `{`, `<`, `*`, `_`, `~`) and trailing sentence marks, closers and emphasis marks are set aside first, and a core made only of letters joined by `-`, `_` or `.` is a word and no candidate, whatever surrounds it, as in `the tokens changed,`, `token [optional` or `**Token value.**`. The core decides only whether the token is a word or a tracker key: the value-shape test reads the token with its leading openers, so a path in brackets there, as in `the token (~/.config/gh/hosts.yml) expired`, is no path and is replaced (see the value-shape test above). A token that holds `](` is the end of a link label glued to its target: only the part before `](` is judged, and a link target is never a value. A tracker key, an uppercase project key, a hyphen and a number such as `OPS-1234`, bare or in brackets, is no candidate either, because such a reference after a naming word names a ticket. A token of the third form that is no candidate does not end the search: a later value of the first two forms within `max_gap` is still the value slot.

The earliest candidate is the value slot. The stage reports it when it passes the value-shape test. When it fails, as a name, a path or an inert value does, the occurrence yields nothing, and the stage never moves on to a later candidate. A value of the third form that truly ends in a sentence mark keeps that last character visible, because masking it too would eat the sentence's punctuation.

**Pair words.** After a pair word, such as `creds`, `login` or `логин`, and an optional separator, the stage reports the password of `USER:PASSWORD` or `USER / PASSWORD` when it passes the value-shape test. A Windows drive path, whole or with a line reference that ends it, is no such pair, so `creds C:\Users\me\.aws\credentials` stays as written. `login: admin` followed by `password: ...` on the next line is found through the naming word `password`.

**Settings.**

- `max_gap`, default 40: how many characters after the naming word a value may start. Forty characters reach past a short phrase such as `for the staging database` and stop before an unrelated value later in a long line.
- `min_length`, default 8: the shortest value reported. Eight characters keep out the ordinary words and numbers that follow a naming word in prose, and match the shortest password most password policies accept.
- `naming_words`, default the built-in English and Russian words.

### Naming-word data

The naming words are data, not code. Each language is one TOML file with up to four tables, as in the built-in English file, `src/secret_redactor/data/naming_words/en.toml`:

```toml
[kinds]
password = ['password', 'passwords', 'passwd', 'pwd', 'passphrase']
token = ['token', 'tokens', 'access token', 'bearer token']
'api key' = ['api key', 'api-key', 'api_key', 'apikey', 'access key']
secret = ['secret', 'secrets', 'client secret', 'key']

[pairs]
words = ['creds', 'credentials', 'login']

[connectors]
words = ['is', 'to', 'was', 'now', 'set to', 'equals']

[identifiers]
password = ['password', 'passwd', 'pwd', 'pass', 'sshpass']
token = ['token']
'api key' = ['apikey']
secret = ['secret', 'auth', 'credential', 'credentials']
```

- `[kinds]` maps each kind word to the exact forms that name it, and a form names one kind. A language that inflects nouns lists every form it needs, as the built-in Russian file does for `пароль`, `пароля`, `паролем` and the rest. The bare words `key` and `ключ` take the fallback kind `secret`, because a wrong specific kind misleads more than a generic one.
- `[pairs]` lists the words before a user name and its password.
- `[connectors]` lists the words that may stand between a naming word and an unquoted value.
- `[identifiers]` maps each kind word to the words that make a setting name such as `DB_PASSWORD` name a secret of that kind, for `KeyValues`, and an identifier word names one kind. An identifier word takes its kind from this table alone, so `DB_PASS` is a password as `?pass=` is in a URL. Setting names are written in Latin letters, so a file for another language lists only the words its setting names use, often none.

`pass` is an identifier word, for names like `DB_PASS`, but no prose naming word: it is an English verb, and matching it would flag sentences such as "the test passes".

`NamingWords` stores every word lowercased and collapses each run of whitespace between the words of a form to one space, so `Access  Token` and `access token` are one form. In a text, a form, a pair word or a connector matches in any case, and one of several words matches only where its words stand one space apart: `access  token`, with two spaces or a tab, does not match `access token`. `NamingWords.builtin()` returns the built-in English and Russian words, `NamingWords.from_toml(path)` reads a file, and `merged()` combines sets. A file that is not valid TOML, such as one saved in an encoding other than UTF-8, a file with an unknown table, a table of the wrong type, words that are not in an array, an empty word, a kind that is not lowercase ASCII words, or a form or an identifier word listed under two kinds raises `ConfigurationError`, and so does merging sets that give one form or one identifier word two kinds.

### Adding a language

A new language is one TOML file, in UTF-8 like every TOML file. For German, save this as `de.toml`:

```toml
[kinds]
password = ['passwort', 'passworts', 'passwörter', 'kennwort', 'kennworts', 'kennwörter']
token = ['zugangstoken']
'api key' = ['api-schlüssel', 'zugangsschlüssel']
secret = ['geheimnis', 'schlüssel']

[pairs]
words = ['zugangsdaten', 'anmeldedaten']

[connectors]
words = ['ist', 'lautet', 'auf']

[identifiers]
password = ['passwort', 'kennwort']
```

Then merge it with the built-in words and pass the result to `default_rules`:

```python
from secret_redactor import Redactor
from secret_redactor.stages import NamingWords, default_rules

words = NamingWords.builtin().merged(NamingWords.from_toml('de.toml'))
redactor = Redactor(default_rules(naming_words=words))
redactor.redact('das neue Kennwort lautet ...')
redactor.redact('DB_KENNWORT=...')
```

`default_rules(naming_words=words)` gives the words to `KeyValues`, `Keywords` and `Entropy`, the rule stages that read naming words, and builds the other four stages as it does without them. The stages use the words as given, so merge in the built-in words, as above, to keep finding English and Russian names. The default pipeline takes the same keyword and also gives the words to the `Allowlist` that vetoes the model ([Getting started](getting-started.md#what-the-default-pipeline-runs)):

```python
redactor = Redactor.default('models/pii-large', naming_words=words)
```

`default_steps(model, naming_words=words)` does the same around a model stage you build. `PasswordShapes` and `Allowlist` read naming words too, so pass them the same words when you build them yourself.

## Entropy

Stage name `entropy`, kind `secret`. It finds long values whose characters are spread the way a random string's are.

**Candidates.** The candidates are the tokens, split at Markdown link syntax and at the parameters of a connection string (below). A piece of a token that holds a URL is no candidate, so a URL is none, while the label of a link to a URL and the other parameters of a connection string whose value is a URL still are: each part of a URL is a credential position, a token shape or a harmless part, and the stage leaves a long random path segment, such as the one in a signed download link, alone so the link stays usable.

Link syntax is read as people write it. A `](` belongs to a link when an unclosed `[` opens its label earlier on the same line, in the same token or in an earlier one, and a `)` later on the line closes its target. A label of several words spans several tokens, as in `[the release notes](notes.md#version-2-stable)`, and an image link, a link inside parentheses and a target with a title are links too. The end of a link's label is a candidate of its own, and a link target is never scored, whatever its length: a relative target names a page or a file, and an absolute one is a URL. A placeholder on the line counts as any number of opening `[` and closes every `(` still open before it, because a value replaced on a first pass may have taken a link's brackets with it, and a second pass must still read the rest as the link it was; after a placeholder, a `](` therefore reads as a link even with no `[` before it.

Generated passwords hold brackets too, so the split gives way where a token is no link. When a token holds `](` with no link around it and no URL, and none of its pieces passes, the stage scores the token whole, so a password with `](` inside is found. A leading `[` or `(` stays out of the candidate only when it is punctuation: the token holds link syntax, or the bracket's matching closer ends the token, not counting one sentence mark or unbalanced closer after it before whitespace or the end of the text, as in `(value)` or `[value],`. In `"(value)."` the mark before the closing quote counts, so the bracket belongs to the value. A leading bracket without its closer, as in a password that starts with `(`, belongs to the value. The stage takes a punctuation bracket back in when leaving it out would make the form shorter than `min_length`, as it does with a trailing mark. The cost: in prose such as `(` followed by 32 random characters and more words, the opening bracket goes into the placeholder. A harmless shape after such a bracket stays as written, as in `the file (queue/billing/warmup/app_v18.ts is the new one) moved`, because the stage judges the shape without the bracket (below).

A candidate that opens with an identifier-like name (a letter or `_`, then letters, digits, `_`, `.` or `-`) and `=`, `:` or `:=` is scored in two forms. The stage scores its value first, and when the value passes, the value is the finding, so a name is never masked together with a long value. Otherwise the stage scores the whole candidate, which is the finding when it passes, unless the value has a shape that is no secret (listed below) or the value alone stays below `min_bits_per_char`: then the candidate reads as an ordinary assignment, such as `LONG_SETTING_NAME=10`, and the stage reports nothing. The stage reads the value, for its shape and for its score, without the punctuation a sentence puts after it (see the shared definitions above), as it judges every shape (below), so `NAME=VALUE).` before a space is decided as `NAME=VALUE` is. One exception follows from the first scoring of the value, which takes the value as a scored form (see **Where a candidate ends** below): when the value alone is shorter than `min_length` and the value with the punctuation after it reaches `min_length`, the value is scored with that punctuation, so when it passes, the finding is the value with the punctuation and the name stays visible, where the bare assignment of the same value is reported whole, name included. Under the default `min_length` of 32 this holds for a value of 31 characters, which keeps the first character after it, as `VALUE.` or `VALUE)`, and for a value of 30 characters before a closer and a mark in either order, which keeps both, as `VALUE).` or `VALUE.)`. A candidate whose value is empty or made only of `=` signs is scored without its separator and those signs, and the punctuation a sentence puts after it does not count, as in `(QUJD...==).` before a space: a setting name with an empty value, as `NAME=` in an `.env` template, is judged like any other candidate, so an identifier-like name gives nothing, while an encoded value whose body reads as a name and ends in padding, as `QUJD...==`, is found whole, padding included. Scoring both forms catches a generated password that happens to hold `=` or `:` after a few letters. An assignment with blanks around its `=`, as in `NAME = VALUE`, is three tokens, so the stage scores its value as a candidate of its own and never joins the name to it. When the name names a secret for `KeyValues` with the stage's `naming_words`, as `DB_PASSWORD` does, a passing whole candidate gives its value alone, so `DB_PASSWORD=` followed by 20 random characters keeps its setting name visible. The cost: a setting whose name names no secret and whose value has 16 to 31 random characters is masked whole, name included.

**Connection strings.** A token of a connection string gives each parameter value as a candidate of its own, without the `;` that closes the string, and a parameter whose value is a URL gives none. A token is read that way when a Redis `,` in it starts a parameter, when a `;` in it starts a name of several capitalized words, when it continues a name of several words from the token before, or when it opens with a parameter name and `=` (or with the `};` that ends a braced value) and one of these holds: two `;` in it start parameters; one `;` starts a parameter whose name names a secret for `KeyValues`, as in `Server=db.example.com;Password=...`; or every parameter boundary of the token is a `;` before a documented name (see the shared definitions above), as in `Password=...;Server=db.example.com`, `server=db.example.com;port=3306;user` or `source=db.example.com,1433;initial catalog=...`. A lowercase name of several words counts only by that last clause. Generated passwords hold `;`, `&`, letters and `=`, so any other token reads as one value, up to a `;` at which a parameter name of several words starts: in `...;data source=...` the stage scores the text before the `;` apart from the first word of the name, as every rule ends a value there (see the shared definitions above). A token that holds `](` with no link around it is scored whole only when it is no connection string, and when it opens with an assignment the stage judges it like any other assignment, so the name stays out of the finding. A token that a placeholder borders gives no candidate at all, though a parameter name of several words that starts in it still carries the connection string on to the next token. Nor does a token that would hold the `=` of a parameter name running through a placeholder, as `Source=...` in `Pass=...;h [redacted token 1] Source=...`, because the redacted text cannot tell whether the first pass read it as a parameter of the connection string ([Placeholders](placeholders.md#a-second-pass)). The cost: a connection string of only two parameters in one token whose second name is neither documented nor secret-naming, as in `Server=db.example.com;Note=...`, or whose first value holds a `&` that starts a parameter, reads as an assignment whose value runs to the end of the token. When that value passes, the rest of the token is masked with it, which leaves no part of a value visible.

**What is never reported.** A candidate made only of hexadecimal digits, such as a commit id or a digest; a candidate that does not hold both a letter and a digit, which keeps out long snake, kebab and camelCase identifiers, while a random secret of 32 or more characters from a mixed alphabet almost always holds both; an identifier-like candidate, made of at least three parts joined by `_`, `-`, `.`, `/`, `\`, `:` or `@` in which every part is letters, digits, or letters followed by digits, which leaves file names with a version such as `Quarterly_Report_Final_v2.1.pdf`, branch names, source paths, POSIX and Windows paths such as `D:\work\release-2024-05-01\artifacts\app-1.4.2-win-amd64.zip`, image references and constant names with a digit alone (one join may hold several separators, as in `project/-/blob`, `module::name` or the `\\` that opens a network share, and a separator at either end of the candidate, as in an absolute path, starts or ends no part); a `sha1:`, `sha256:` or `sha512:` digest, alone, after an image name and `@`, or after an option and `=` as in the hash pin `--hash=sha256:...`; a uuid; a wheel or source archive file name; an inert value; and anything in a token that a placeholder borders. An assignment whose value has one of these shapes is not scored whole either, so `COMMIT=` followed by a commit id stays as it is. The stage judges these shapes on the candidate as the token scan gives it, without the token's leading bracket and without the punctuation a sentence puts after a value: one closer that has no opener in the candidate and one sentence mark, in either order, before whitespace or the end of the text. A mark or a bracket that the scored form keeps, and a leading bracket whose closer comes later in the text, therefore never make a harmless shape a finding: `The bug is in app/warmup/timeouts_cache_v2.go, around the retry loop.`, whose path has 31 characters, and `see (services/billing/app/warmup/timeouts_cache_v2.go). next` stay as written. The identifier-like clause excludes no generated password that holds a punctuation mark outside those separators, other than that leading bracket, closer and mark, which the stage does not read as part of the shape. The cost: a value made only of plain parts stays as written with such punctuation around it at every length, as it does without it, a random one included. The clause excludes no unbroken run of letters and digits; a passphrase of words joined by separators, written with no naming word before it, falls under it and is left to the model, and so is a secret made only of such parts joined by `/` or `\`. A `;` joins no parts, so a list of Windows paths joined by `;`, as in `PATH=C:\Python312\Scripts;C:\Python312;C:\Windows\System32`, is still reported when it scores.

**Where a candidate ends.** The scored form leaves out one trailing `.`, `,`, `;`, `:`, `!` or `?`, or a closer `)`, `]`, `}` or `>` that has no opener in the candidate, before whitespace or the end of the text, unless leaving it out makes the form shorter than `min_length`. Punctuation inside a candidate never ends it. A 32-character secret followed by a punctuation mark is therefore found whole, while a secret that truly ends in such a mark keeps that last character visible, because masking the mark too would eat the sentence's punctuation. The scored form leaves out one character only, so after `(value).` it leaves out the mark alone, and the closer of a secret in brackets before a sentence mark goes into the placeholder, as in `see ([redacted secret 1]. next`; the secret itself is replaced whole. The stage judges the shapes that are never reported (above) without the token's leading bracket and without both the closer and the mark after the value, as the shared definitions above describe them, even where the scored form keeps them, so that punctuation never turns a harmless shape into a finding.

**The score.** The Shannon entropy in bits per character must reach `min_bits_per_char`. Some long tokens that are no secret reach the default: a long POSIX or Windows file path, a container image reference with a tag, or an e-mail address with digits may score above 4 bits per character. The identifier-like clause leaves them alone when they are made of plain parts; one with a part such as `2fa` is scored, and the stage masks it when it passes. The benchmark publishes what the stage flags among such look-alikes.

**Settings.**

- `min_length`, default 32: the shortest candidate scored. Thirty-two characters is the length of the shortest common generated keys and tokens, and below it ordinary long words, identifiers and file names reach a high entropy too often.
- `min_bits_per_char`, default 4.0: the lowest entropy reported. A random string of 32 or more characters drawn from letters, digits and punctuation scores well above 4 bits per character, while prose, identifiers and hexadecimal ids score below it.
- `naming_words`, default the built-in English and Russian words: the words that tell a setting or parameter name that names a secret, read as `KeyValues` reads them. Give the stage the words you give `KeyValues`, so a name `KeyValues` reads as naming a secret stays out of this stage's findings too.

## PasswordShapes

Stage name `password-shapes`, kind `password`. It finds passwords that stand with no naming word before them, by the mix of character classes they hold. It is opt-in: `default_rules()` and `default_steps(model)` both leave it out, so `Redactor.default` does not run it, and you add it to your steps yourself:

```python
from secret_redactor import Redactor
from secret_redactor.stages import PasswordShapes, default_rules

redactor = Redactor([*default_rules(), PasswordShapes()])
```

With the default model in front of the rules:

```python
from secret_redactor import Redactor, default_steps
from secret_redactor.stages import NewmeanStage, PasswordShapes

with NewmeanStage('models/pii-large') as model:
    redactor = Redactor([*default_steps(model), PasswordShapes()])
```

**Why it is opt-in.** It targets the largest class of secrets the default rules miss: short passwords with no naming word and no structure. Its catch rate is known only for generated passwords that force its four character classes, and nobody has measured its false flags on real text, so it ships outside the defaults. Add it when catching such passwords matters more to you than masking an ordinary string that mixes all four classes. Such strings exist: the stage reports everything after `D:` in `D:\Builds\App2\out`, everything after `width=` in `width=100;Height=200`, and the value of `Version=1.2.3+Build5`. The benchmark keeps such strings in a negative category of their own, `password-look-alike`, and the row of that category in the results table shows what the stage costs ([Benchmark](benchmark.md#negative-categories)).

**Candidates.** The stage reads the candidates of `Entropy`: the tokens, split at Markdown link syntax and at the parameters of a connection string, as that section describes. A piece of a token that holds a URL gives no candidate, so a URL gives none, while the label of a link to a URL still does, and so do the other parameters of a connection string whose value is a URL, as `SharedAccessKey=...` after `Endpoint=sb://...;`. A link target, a token that a placeholder borders and a token that would hold the `=` of a parameter name running through a placeholder give no candidate. A candidate ends before a `;` at which a parameter name of several words starts, so in `...;user id=...` the stage tests the text before the `;` without it. When a token holds `](` with no link around it and no URL, and none of its pieces is a finding, the stage tests the token whole. Each parameter of a connection string gives its value, and the stage tests that value whole, even when it ends in `=` or holds a `:`. Any other candidate that opens with an identifier-like name (a letter or `_`, then letters, digits, `_`, `.` or `-`) and `=`, `:` or `:=` is an assignment, and the stage tests its value alone, so the name stays visible; an assignment with an empty value gives nothing. Like `Entropy`, the stage leaves out a leading `[` or `(` that is punctuation, and one trailing `.`, `,`, `;`, `:`, `!` or `?`, or a closer `)`, `]`, `}` or `>` that has no opener in the candidate, before whitespace or the end of the text, unless leaving either out makes the form shorter than `min_length`.

**What makes a finding.** The stage reports a form when all of these hold:

- it has at least `min_length` characters;
- every character is printable ASCII;
- it holds at least one lowercase letter, one uppercase letter and one digit;
- it holds at least one of the punctuation marks ``!"$%&'()*+,;<=>?[\]^`{|}~``: every printable ASCII punctuation mark except `.`, `-`, `_`, `/`, `:`, `#` and `@`, the marks that file names, URLs, flags, identifiers, addresses, times and anchors are written with, so a backslash counts here even though `Entropy` reads it as a join of identifier-like parts (quotes and the backtick end a token, so they never stand inside a candidate);
- it is not an inert value, such as `${...}`, `$NAME` or `{{...}}`.

**What stays visible.** The candidate rules decide what the stage reports of a password that holds the characters they act on. A password whose last character is a sentence mark or an unbalanced closer, before whitespace or the end of the text, comes back without that character when the rest is long enough, and the stage misses it when that character was its only counted punctuation mark. A password that opens with `(` or `[` and ends with the matching closer, before whitespace or the end of the text, comes back without both brackets when the rest is long enough. The stage leaves out one trailing character only, and a value in quotes or backticks keeps the punctuation at its end (see the paragraph on the punctuation a sentence puts after a value in [What every rule shares](#what-every-rule-shares)). So the closer goes into the placeholder and the opener stays visible in two frames: before a sentence mark that whitespace or the end of the text follows, as in `(...).`, and before a closing quote or backtick, as in `` `(...)` ``. In `"(...)."`, where a mark stands between the closer and the closing quote, the stage reports the password with both brackets and the mark. Outside a connection string, a password that opens with a letter or `_`, then only letters, digits, `_`, `.` or `-` up to an `=` or `:`, reads as an assignment: the stage reports only the part after the separator, and misses the password when that part is shorter than `min_length` or lacks a class. A password inside a URL is left to `UrlCredentials`.

**Settings.**

- `min_length`, default 8: the shortest password reported. NIST SP 800-63B-4 lets a service accept passwords as short as eight characters, and only for a password used together with a second factor. A lower setting catches shorter passwords and flags more ordinary strings that happen to mix the four classes.
- `naming_words`, default the built-in English and Russian words: the words that tell a parameter name that names a secret. A token with one `;` is read as a connection string when the parameter after the `;` has such a name, so give the stage the words you give `KeyValues` and `Entropy`. Without your words it reads `Server=db.example.com;Kennwort=...` as one value and, when that value has the shape, reports it from `db.example.com` to the end of the token.
- `placeholder`: the placeholder form the redactor uses.

## Allowlist

Stage name `allowlist`. It finds no secret. It marks harmless shapes that a model sometimes flags, and `veto(model, by=Allowlist())` removes their characters from the model's findings. It sets `veto_only = True`, so a redactor accepts it only as the `by` of a veto. The kind of each span names the harmless class, for inspection only; a veto ignores kinds.

```python
from secret_redactor import Redactor, veto, widen
from secret_redactor.stages import Allowlist, default_rules

redactor = Redactor([veto(widen(model), by=Allowlist()), *default_rules()])
```

**What it marks.**

- `link target`: the target of a Markdown link or of a reference definition (`[label]: target`) that names no URL scheme, such as `docs/setup.md` or `#installation`. A reference definition counts only as a whole line, with an optional title, whose target holds `.`, `/` or `#`, so a chat line of several words after `[name]:` stays unmarked. The cost: a line `[name]: value` whose value is one token that holds one of those three marks reads as a reference definition, and the allowlist marks the value unless a rule reports it. A `#` word outside link syntax is no anchor, because a generated password can start with `#`.
- `url part`: a URL with its separators: the scheme, host, port, every path segment, the parameter names, and the values of query and fragment parameters whose name names no credential, such as the `#sha256=` digest of a package-index link. A long random path segment, as in a signed download link, is marked too, so links stay usable. In a list of URLs in one token, as in `amqp://app:...@h1.example.com//;amqp://app:...@h2.example.com//`, each URL is read by itself and the `;` or `,` between two of them is marked. The user of a URL is marked when it is made only of letters joined by `-`, `_` or `.`, as a name is (`app`, `deploy`, `svc-orders`). Any other user stays unmarked, because people pass a token as the user, alone or before a fixed word as the password. A model finding over a whole URL shrinks to the parts listed under the next heading.
- `hex id`: a token of 32, 40 or 64 hexadecimal digits, such as a commit id or a checksum. Only an opening bracket before it and the punctuation a sentence puts after a value (see the shared definitions above) may set it apart, whether or not the closer has its opener in the token, as in `(...).`, `(see ...).` and `fixed in ...).` before a space; with two closers after it, it is no id. A hex id in quotes or backticks is the quoted text whole, so `"fixed in (...)."` and `` `...,` `` hold no id. Hex digits inside a longer token are no id, so a secret with inner punctuation never turns half harmless.
- `digest`: a `sha1:`, `sha256:` or `sha512:` digest as a token, with the image name and `@` or the option and `=` before it, as in `app@sha256:...` and `--hash=sha256:...`, set apart from the sentence as a hex id is.
- `uuid`: a uuid as a token, set apart from the sentence as a hex id is.
- `package file`: a wheel or source archive file name as a token, set apart from the sentence as a hex id is.
- `header name`: an HTTP header name in backticks, either an `X-` name or a standard one such as `Content-Type`, and the name of a header passed to `-H`. Its value stays unmarked.
- `provider prefix`: a prefix a token shape declares, at the start of a token or right after an opening bracket `(`, `[`, `{` or `<`, and followed by `...`, whitespace, a backtick, a quote or the end of the text, as in `ghp_...` and `(ghp_...)`. For a shape whose pattern ignores case, the prefixes match in any case.
- `placeholder`: a placeholder already in the text.

**What it never marks.** The allowlist cuts these out of every region it marks:

- the credential positions that `UrlCredentials` and `AuthHeaders` read: a URL userinfo password, a query or fragment value whose name names a credential, a connection-string password, the password of `curl -u`, the token of a `/bot<id>:<token>` path segment, and a credential header value;
- every match of a token shape;
- the value `Keywords` reads after a naming word or a pair word with its default `max_gap` and `min_length`, with any words between the naming word and a quoted value or a value after a separator, as in ``Token for the mirror: `...` ``;
- the value side of every assignment outside a URL: `NAME=...`, `export NAME=...`, `NAME = ...` with blanks on both sides of the `=`, `NAME: ...`, `NAME := ...` and `"name": "..."`, with the two exceptions below, a stand-in that spans tokens read whole, as in `API_KEY=<your api key>`;
- every value `Entropy` reports with its default settings, such as a long random value that stands where the target of a reference definition would, as in `[note]: ...`.

Under a name that names no secret for `KeyValues`, such as `Docs` or `image`, the allowlist judges two kinds of value by what they are, because no rule reports either. A value that is a URL, or a list of URLs, is judged part by part as a URL elsewhere is: in `Docs: https://example.com/files/...` the URL is marked, while a user that is no name, the password and credential-named query values stay unmarked. A value that is a prefixed digest, such as `sha256:...` or `registry.example.com/team/app@sha256:...`, is marked, also when the punctuation a sentence puts after a value follows it, as in `(set IMAGE_DIGEST=sha256:...).` before a space. A bare hex id or uuid assigned to a name stays unmarked, because a secret has that shape too. Under a name that names a secret, such as `DB_PASSWORD`, the allowlist marks nothing of the value, URLs and digests included.

It finds the first four with the same recognizers and the same value end the rule stages use, and the last by running `Entropy` itself with its default settings and the allowlist's naming words, so it marks no part of a value the rule stages report with their default settings. The first four exclusions also hold in a token that a placeholder borders, where the rule stages report nothing: a credential position, a token-shape match, an assignment value and the value after a naming word stay unmarked there, also when the naming word is glued to a placeholder or the value runs up to one. A naming word inside a placeholder anchors nothing. A `Keywords` stage with a wider `max_gap` or a lower `min_length`, or an `Entropy` stage with a lower `min_length` or `min_bits_per_char`, reports values the allowlist may mark, such as a hex value further from its naming word. Such a stage is a step of its own, and a veto cuts only the step it wraps, so its findings stay. Inside a URL two more parts stay unmarked: the values of connection parameters such as `;user=app`, and the value of a query or fragment parameter whose name holds an identifier word of the naming words, such as `db_password`.

The exclusions have costs. A harmless value of any other shape assigned to a name, such as a commit id after `Commit:` or in `commit = ...`, `sha = ...` or `build_id = ...`, stays unmarked, so a model finding there stands, and so does one on a URL user that holds a digit, such as `app1`. A harmless shape that `Entropy` reports stays unmarked as well, such as a hex id of 32 digits in braces in the few cases where the braces lift the token over the entropy bound. `Entropy` reports it either way, and a veto never removes the finding of a rule stage. A URL password pasted as typed stays unmarked as far as the URL reading takes it for the password. Where that reading ends it early, as for a password whose part before its first `/`, `?` or `#` is all digits and so reads as a port, the allowlist marks the rest as host or path. A placeholder that stands where a value goes, as in `DB_PASSWORD=[redacted password 1]`, is that value, so a hex id or uuid glued behind it is marked like any other.

**A URL whose password is a placeholder.** After a first pass, a URL whose userinfo password was replaced reads `postgresql://deploy:[redacted password 1]@db.example.com:5432/orders`. A placeholder ends a token, so the rest, `@db.example.com:5432/orders`, holds no scheme and reads as no URL. A model that flags it on a second pass would get its host, port and path replaced. The allowlist reads such a URL as it reads the raw one: where a placeholder stands right after `scheme://user:` or `scheme://:` and an `@` follows it, it marks the host, the port, the path segments and the names of the query, fragment and connection parameters, and it marks the parameter values exactly as in the raw URL, so a credential-named value and a connection parameter value stay unmarked. Every URL of a list whose password is a placeholder reads the same way, and so does such a URL that is a connection-string parameter value. The reading reaches no further than those URLs. The cost: a URL without a password that follows the query or fragment of such a URL in the same token, as `amqp://h3.example.com//` in `amqp://app:[redacted password 1]@h1.example.com//?heartbeat=30;amqp://h3.example.com//`, keeps the reading the placeholder leaves it, as part of the value of `heartbeat`, and stays unmarked, so a model finding on it stands. A placeholder anywhere else, in the user, the host or the path, or before an `@` with no URL scheme in front, changes nothing. The rule stages keep their reading: they report nothing in a token that a placeholder borders ([Placeholders](placeholders.md#a-second-pass)).

**Settings.**

- `naming_words`, default the built-in English and Russian words: the words whose values and identifier words stay unmarked, and that tell an assignment name that names a secret. Pass the same words your `Keywords`, `KeyValues` and `Entropy` stages use. The allowlist reads the values after a naming word with the default `max_gap` and `min_length` of `Keywords`, and it gives the words to the `Entropy` stage it runs to find the values it leaves unmarked.
- `token_shapes`, default the built-in table: the shapes whose matches stay unmarked and whose prefixes are marked. Pass the same shapes your `TokenShapes` stage uses.
- `placeholder`: the placeholder form the redactor uses.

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

To change a setting, build the stages yourself. Every setting is a keyword argument:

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

**Placeholders are hard delimiters.** A placeholder already in the text ends a token, and no rule reads a word inside one: the word `password` in `[redacted password 1]` is no naming word. A rule never anchors a naming word, an assignment name or a URL right next to a placeholder, nor in a token that a placeholder cuts, which is what remains of a token once a secret inside it was replaced: the rest of a URL after a replaced password holds no scheme and reads as no URL. A value that touches a placeholder is no value, and the search for a value after a naming word stops at the first placeholder. That is why redacting a redacted text again changes nothing.

**Where a value ends.** An unquoted value runs to the next whitespace, backtick, quote, placeholder or the end of the text. A value that opens with a quote or a backtick runs to the matching closing character on the same line, without both. Inside a connection string or a URL query, a `;` or `&` ends a value only where it starts the next `name=value` parameter, so a password holding `&` or `;` is found whole.

**Inert values.** Values that stand in for a secret rather than being one are never reported: an empty value, `***` and other runs of `*` or `x`, `...`, a name in angle brackets such as `<password>`, `${...}`, `$VAR`, `{{...}}`, `%s`, `%(...)s`, `os.environ[...]`, and the words `changeme`, `example`, `null`, `none`, `true` and `false`, without regard to case. The list ships as `data/inert_values.toml` inside the package.

**The value-shape test.** A value found after a name or a naming word must look like a secret. The test rejects a value that is shorter than the rule's `min_length`, is inert, touches a placeholder, is a command-line flag (`-` or `--` and letters joined by `-`, with an optional `=value`), is a path (it starts with `/`, `./`, `../` or `~/` and holds only letters, digits, `.`, `_`, `-` and `/`), is a URL, or holds only letters joined by `-`, `_` or `.`, such as an identifier, a header name or a dotted module path. The flag and path clauses look at the whole value, so a password that starts with `-` or `/` still passes.

**Where a token shape ends.** A provider token ends wherever letters, digits and the characters `_`, `-`, `+`, `/` and `=` end. A comma, a period, a bracket or an ampersand right after a token therefore does not hide it, while a token-like stretch inside a longer base64 run is no token.

## What is left to the model

The rules find what has a shape or a name: provider tokens, key blocks, credentials in their positions, values after naming words and long random values. A short password with no naming word before it and no structure, such as a word and a year typed in the middle of a sentence, has neither, and only a model stage finds it. The same goes for a secret whose naming word is a phrase the naming words do not list. A value made only of letters after a naming word is left to the model too, because the word after `token` or `secret` is usually the next word of the sentence.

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

- the password of a URL userinfo, `scheme://user:...@host` and `scheme://:...@host`, kind `password`;
- a URL query or fragment value whose parameter name, lowercased without `-` and `_`, is `password`, `passwd`, `pwd` or `pass` (kind `password`), `token`, `accesstoken`, `refreshtoken` or `idtoken` (kind `token`), `apikey` or `key` (kind `api key`), or `auth`, `secret`, `clientsecret`, `signature`, `sig` or `credential` (kind `secret`);
- the `password=`, `pwd=` or `user password=` value of a connection string in ODBC, ADO, JDBC and libpq forms, kind `password`;
- the password after the first colon of the `USER:PASSWORD` argument of `curl -u` or `curl --user`, kind `password`;
- the `<id>:<token>` part of a `/bot<id>:<token>` URL path segment, kind `token`.

An inert value, such as the one in `postgres://app:${DB_PASSWORD}@db.example.com`, is not reported.

**Settings.** `min_length`, default 1: the shortest value reported. The position alone makes a value a credential, and a one-character password is still a password, so the stage reports every value by default.

## AuthHeaders

Stage name `auth-headers`. It finds the values of HTTP headers that carry credentials: `Authorization: Bearer ...` and `Authorization: Token ...` give a token, `Authorization: Basic ...` a password, and `X-Api-Key`, `Api-Key`, `X-Auth-Token`, `Private-Token` and `X-Access-Token` an API key or a token. A header matches without regard to case, bare, inside `curl -H "..."` and in JSON-like text such as `"Authorization": "Bearer ..."`. The value runs to a quote, a backtick or whitespace. An inert value such as `$TOKEN` or `<token>` is not reported. The stage has no settings besides `placeholder`.

## KeyValues

Stage name `key-values`. It finds values assigned to names that name a secret, in the forms `NAME=VALUE` (which covers `export NAME=VALUE` and `.env` lines), `NAME: VALUE`, `NAME := VALUE` and JSON-like `"name": "value"`.

The stage splits a name into components at `_`, `-`, `.` and between camelCase words, so `DB_PASSWORD`, `db.password` and `dbPassword` all read as `db password`. The name names a secret when one component is an identifier word of the naming words (`password`, `passwd`, `pwd`, `pass`, `secret`, `token`, `apikey`, `auth`, `credential`, `credentials`), or when two adjacent components form a naming-word form such as `api key` or `access key` or join into an identifier word such as `apikey`. The word `key` counts only as the last component after another one, as in `API_KEY` or `SECRET_KEY`, so `KEY_ID` and `API_KEY_ID` name no secret.

The kind is the kind of the last naming word in the name, the two-component form first: `DB_PASSWORD` is a password, `AUTH_TOKEN` a token, `SECRET_ACCESS_KEY` an API key and `SECRET_KEY` a secret. An identifier word takes the kind that the `[kinds]` table of the naming words gives it, or `secret` when no kind lists it.

The value follows the shared value end and must pass the value-shape test. A name inside a URL is left to `UrlCredentials`.

**Settings.**

- `min_length`, default 6: the shortest value reported. Six characters keep out the short settings, flags and switches that configuration assigns to secret-named keys, such as `on`, `0600` or `auto`, while a credential is longer.
- `naming_words`, default the built-in English and Russian words: the words that qualify a name, described under the naming-word data below.

## Keywords

Stage name `keywords`. It finds the value people write after a naming word, such as `password`, `api key` or `пароль`, on the same line.

**Naming words.** A naming word matches only as a whole word, without regard to case, between Unicode word boundaries, so `passes` and `compass` never match `pass`, and `ключ` never matches inside `подключения`. The kind is the kind the naming word names. A naming word inside or right next to a placeholder anchors nothing.

**The value slot.** Within `max_gap` characters after the naming word, on the same line and before the next placeholder, the stage looks for a value in three forms:

1. a value in backticks or quotes, as in ``Password for the staging database: `...` ``;
2. a value after `:`, `=`, `:=`, `—` or ` - `, optionally quoted, as in `password: ...`;
3. the unquoted token right after the naming word, or right after a connector word that follows it, as in `set the admin password to ...,` or `api key ...`, with one trailing sentence mark or unbalanced closer stripped.

Words may stand between the naming word and a value of the first two forms. Such a value shorter than `min_length` is no candidate, and a quote glued to a letter, as in `isn't`, opens none. A separator inside a URL counts for nothing. A token of the third form is a candidate only when it passes the value-shape test, because the word after a naming word is usually the next word of the sentence, as in `password reset`.

The earliest candidate is the value slot. The stage reports it when it passes the value-shape test. When it fails, as a name, a path or an inert value does, the occurrence yields nothing, and the stage never moves on to a later candidate. A value of the third form that truly ends in a sentence mark keeps that last character visible, because masking it too would eat the sentence's punctuation.

**Pair words.** After a pair word, such as `creds`, `login` or `логин`, and an optional separator, the stage reports the password of `USER:PASSWORD` or `USER / PASSWORD` when it passes the value-shape test. `login: admin` followed by `password: ...` on the next line is found through the naming word `password`.

**Settings.**

- `max_gap`, default 40: how many characters after the naming word a value may start. Forty characters reach past a short phrase such as `for the staging database` and stop before an unrelated value later in a long line.
- `min_length`, default 8: the shortest value reported. Eight characters keep out the ordinary words and numbers that follow a naming word in prose, and match the shortest password most password policies accept.
- `naming_words`, default the built-in English and Russian words.

### Naming-word data

The naming words are data, not code. Each language is one TOML file with up to four tables:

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
words = ['password', 'passwd', 'pwd', 'pass', 'secret', 'token', 'apikey', 'auth', 'credential', 'credentials']
```

- `[kinds]` maps each kind word to the exact forms that name it, and a form names one kind. A language that inflects nouns lists every form it needs, as the built-in Russian file does for `пароль`, `пароля`, `паролем` and the rest. The bare words `key` and `ключ` take the fallback kind `secret`, because a wrong specific kind misleads more than a generic one.
- `[pairs]` lists the words before a user name and its password.
- `[connectors]` lists the words that may stand between a naming word and an unquoted value.
- `[identifiers]` lists the words that make a setting name such as `DB_PASSWORD` name a secret, for `KeyValues`. Setting names are written in Latin letters, so a file for another language usually leaves this table out.

`pass` is an identifier word, for names like `DB_PASS`, but no prose naming word: it is an English verb, and matching it would flag sentences such as "the test passes".

Words are compared lowercased, with single spaces between the words of a form. `NamingWords.builtin()` returns the built-in English and Russian words, `NamingWords.from_toml(path)` reads a file, and `merged()` combines sets. A file with an unknown table, a table of the wrong type, an empty word, a kind that is not lowercase ASCII words, or a form listed under two kinds raises `ConfigurationError`.

### Adding a language

A new language is one TOML file. For German, save this as `de.toml`:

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
```

Then merge it with the built-in words and give the result to the stages that read naming words:

```python
from secret_redactor import Redactor
from secret_redactor.stages import Entropy, KeyValues, Keywords, NamingWords, TokenShapes

words = NamingWords.builtin().merged(NamingWords.from_toml('de.toml'))
redactor = Redactor(
    [
        TokenShapes(),
        KeyValues(naming_words=words),
        Keywords(naming_words=words),
        Entropy(),
    ]
)
redactor.redact('das neue Kennwort lautet ...')
```

## Entropy

Stage name `entropy`, kind `secret`. It finds long values whose characters are spread the way a random string's are.

**Candidates.** The candidates are the tokens, split at Markdown link syntax: `[label](target)` gives the label and the target as two candidates. A token that holds a URL is no candidate: each part of a URL is a credential position, a token shape or a harmless part, and the stage leaves a long random path segment, such as the one in a signed download link, alone so the link stays usable.

Generated passwords hold brackets too, so the split gives way where a token is no link. When a token holds `](` but no complete link (a `[` that opens the label and a `)` that closes the target) and none of its pieces passes, the stage scores the token whole. A password with `](` inside is therefore found, and a relative link such as `[v2.14.0](docs/v2.14.0.md#notes-3)` stays as it is. A leading `[` or `(` stays out of the candidate only when it is punctuation: the token holds link syntax, or the bracket's matching closer ends the token, as in `(value)` or `[value],`. A leading bracket without its closer, as in a password that starts with `(`, belongs to the value. The stage takes a punctuation bracket back in when leaving it out would make the form shorter than `min_length`, as it does with a trailing mark.

A candidate that opens with an identifier-like name (a letter or `_`, then letters, digits, `_`, `.` or `-`) and `=`, `:` or `:=` is scored in two forms. The stage scores its value first, and when the value passes, the value is the finding, so a name is never masked together with a long value. Otherwise the stage scores the whole candidate, which is the finding when it passes, unless the value has a shape that is no secret (listed below) or the value alone stays below `min_bits_per_char`: then the candidate reads as an ordinary assignment, such as `LONG_SETTING_NAME=10`, and the stage reports nothing. The stage judges the value without its trailing mark, as it does every scored form (below). Scoring both forms catches a generated password that happens to hold `=` or `:` after a few letters. Its cost: a setting with no naming word in its name and a value of 16 to 31 random characters is masked whole, name included.

**What is never reported.** A candidate made only of hexadecimal digits, such as a commit id or a digest; a candidate that does not hold both a letter and a digit, which keeps out long snake, kebab and camelCase identifiers, while a random secret of 32 or more characters from a mixed alphabet almost always holds both; a `sha1:`, `sha256:` or `sha512:` digest, alone, after an image name and `@`, or after an option and `=` as in the hash pin `--hash=sha256:...`; a uuid; a wheel or source archive file name; an inert value; and a value that touches a placeholder. An assignment whose value has one of these shapes is not scored whole either, so `COMMIT=` followed by a commit id stays as it is.

**Where a candidate ends.** The scored form leaves out one trailing `.`, `,`, `;`, `:`, `!` or `?`, or a closer `)`, `]`, `}` or `>` that has no opener in the candidate, before whitespace or the end of the text, unless leaving it out makes the form shorter than `min_length`. Punctuation inside a candidate never ends it. A 32-character secret followed by a punctuation mark is therefore found whole, while a secret that truly ends in such a mark keeps that last character visible, because masking the mark too would eat the sentence's punctuation.

**The score.** The Shannon entropy in bits per character must reach `min_bits_per_char`. Some long tokens that are no secret reach the default: a long file path, a container image reference with a tag, or an e-mail address with digits may score above 4 bits per character, and the stage masks them. The benchmark publishes what the stage flags among such look-alikes.

**Settings.**

- `min_length`, default 32: the shortest candidate scored. Thirty-two characters is the length of the shortest common generated keys and tokens, and below it ordinary long words, identifiers and file names reach a high entropy too often.
- `min_bits_per_char`, default 4.0: the lowest entropy reported. A random string of 32 or more characters drawn from letters, digits and punctuation scores well above 4 bits per character, while prose, identifiers and hexadecimal ids score below it.

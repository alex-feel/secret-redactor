# Changelog

## [0.3.1](https://github.com/alex-feel/secret-redactor/compare/v0.3.0...v0.3.1) (2027-01-02)


### Bug Fixes

* leave a file path the entropy rule leaves when a line reference is glued to it ([#217](https://github.com/alex-feel/secret-redactor/issues/217)) ([2566436](https://github.com/alex-feel/secret-redactor/commit/2566436ff49451bcd3373c695eea846ecb62aaa6))

## [0.3.0](https://github.com/alex-feel/secret-redactor/compare/v0.2.0...v0.3.0) (2027-01-01)


### Features

* keep a plain word before a comma, semicolon or closing bracket after a secret name as written ([#211](https://github.com/alex-feel/secret-redactor/issues/211)) ([ac425da](https://github.com/alex-feel/secret-redactor/commit/ac425da42bfe22861728fac535215d9b1900b38a))
* leave a shell command line after a naming word or a secret name as written ([#209](https://github.com/alex-feel/secret-redactor/issues/209)) ([4a4f8bf](https://github.com/alex-feel/secret-redactor/commit/4a4f8bfb0b462eaf7414d0f9ee73f37d7a1edb47))
* read a quoted phrase after pwd or passwd only right after the word ([#212](https://github.com/alex-feel/secret-redactor/issues/212)) ([5f6f8ce](https://github.com/alex-feel/secret-redactor/commit/5f6f8ce5e2dacf380f52bd447c2845dd5da34c50))

## [0.2.0](https://github.com/alex-feel/secret-redactor/compare/v0.1.5...v0.2.0) (2026-12-31)


### ⚠ BREAKING CHANGES

* a redactor refuses a stage whose min_repeat_length is lower than its own, so Redactor(default_rules(), min_repeat_length=12) raises ConfigurationError; pass the same value to default_rules, default_steps or Keywords.

### Features

* keep a hex digest assigned under a digest name from being replaced by the model ([370e6c0](https://github.com/alex-feel/secret-redactor/commit/370e6c0b812c7c20eb05d9125f39e301d7e13364))
* keep a route and its parameter name readable when a model finds its first query value ([370e6c0](https://github.com/alex-feel/secret-redactor/commit/370e6c0b812c7c20eb05d9125f39e301d7e13364))
* keep the scheme word of an Authorization header when a model step replaces the credential ([ae4e93d](https://github.com/alex-feel/secret-redactor/commit/ae4e93d78036adad723ee7f04560024e8508ea4c))
* leave a braced template name such as {password} as written ([370e6c0](https://github.com/alex-feel/secret-redactor/commit/370e6c0b812c7c20eb05d9125f39e301d7e13364))
* leave a bucket name right after a bucket word as written when only a model step reports it ([#207](https://github.com/alex-feel/secret-redactor/issues/207)) ([5815e80](https://github.com/alex-feel/secret-redactor/commit/5815e80e60ba75b1ca4b180325ad78fb18e8deb4))
* leave a one-token value that follows a quoted label after other words ([370e6c0](https://github.com/alex-feel/secret-redactor/commit/370e6c0b812c7c20eb05d9125f39e301d7e13364))
* leave a public key assigned as one base64 run to a public-key name, model step included ([#206](https://github.com/alex-feel/secret-redactor/issues/206)) ([6360ea8](https://github.com/alex-feel/secret-redactor/commit/6360ea8b05bf15f18c01500de6285aa9ec742612))
* leave a public key token and a page cursor as written ([#196](https://github.com/alex-feel/secret-redactor/issues/196)) ([78aaeaa](https://github.com/alex-feel/secret-redactor/commit/78aaeaa343467ac2ea7b83534eb28aa3f2a3a668))
* leave a public verification record under a site or domain verification name as written ([#165](https://github.com/alex-feel/secret-redactor/issues/165)) ([2add3b1](https://github.com/alex-feel/secret-redactor/commit/2add3b12cf9b98b653276312018cc9233d4f8353))
* leave a stand-in value as written when code punctuation is glued after it ([370e6c0](https://github.com/alex-feel/secret-redactor/commit/370e6c0b812c7c20eb05d9125f39e301d7e13364))
* leave a token count and a commit id in a link label as written ([#189](https://github.com/alex-feel/secret-redactor/issues/189)) ([f02290a](https://github.com/alex-feel/secret-redactor/commit/f02290ab2f0ec71e6fb7912852e7509ae52a1470))
* leave a uuid inside a path or joined to plain words as written ([#202](https://github.com/alex-feel/secret-redactor/issues/202)) ([ae4e93d](https://github.com/alex-feel/secret-redactor/commit/ae4e93d78036adad723ee7f04560024e8508ea4c))
* leave a variable glued to a closing bracket readable and keep password= inside brackets replaced ([370e6c0](https://github.com/alex-feel/secret-redactor/commit/370e6c0b812c7c20eb05d9125f39e301d7e13364))
* leave an issue key right after a tracker link phrase as written when only a model step reports it ([5815e80](https://github.com/alex-feel/secret-redactor/commit/5815e80e60ba75b1ca4b180325ad78fb18e8deb4))
* leave an issue reference such as owner/repo[#123](https://github.com/alex-feel/secret-redactor/issues/123) as written when only a model step reports it ([5815e80](https://github.com/alex-feel/secret-redactor/commit/5815e80e60ba75b1ca4b180325ad78fb18e8deb4))
* leave another tool's redaction mark and named secret references as written ([#198](https://github.com/alex-feel/secret-redactor/issues/198)) ([d3015d3](https://github.com/alex-feel/secret-redactor/commit/d3015d3029cef5d9f409f631532ac35089c3292d))
* leave content-addressed paths and commit-pinned references as written ([370e6c0](https://github.com/alex-feel/secret-redactor/commit/370e6c0b812c7c20eb05d9125f39e301d7e13364))
* leave database and public key names, key notations and type words under key names as written ([370e6c0](https://github.com/alex-feel/secret-redactor/commit/370e6c0b812c7c20eb05d9125f39e301d7e13364))
* leave documented service endpoint hosts, host lists and SQL Server servers as written ([ae4e93d](https://github.com/alex-feel/secret-redactor/commit/ae4e93d78036adad723ee7f04560024e8508ea4c))
* leave example passwords in URLs to local and documentation hosts as written ([370e6c0](https://github.com/alex-feel/secret-redactor/commit/370e6c0b812c7c20eb05d9125f39e301d7e13364))
* leave Maven and Ant filter tokens, $ENV{NAME}, #{name} and positional {0} fields as written ([#201](https://github.com/alex-feel/secret-redactor/issues/201)) ([910b7a3](https://github.com/alex-feel/secret-redactor/commit/910b7a3e588d521f502cec55fcf5e09ca3d22625))
* leave ordinary lowercase words that only the model reports inside a sentence as written ([5815e80](https://github.com/alex-feel/secret-redactor/commit/5815e80e60ba75b1ca4b180325ad78fb18e8deb4))
* leave plain fields beside a secret in a run of fields joined by & ([#199](https://github.com/alex-feel/secret-redactor/issues/199)) ([ee3dc9b](https://github.com/alex-feel/secret-redactor/commit/ee3dc9b299e9db28808096613fb84a3be587ac49))
* leave the phrase after a quoted label that names a secret ([910b7a3](https://github.com/alex-feel/secret-redactor/commit/910b7a3e588d521f502cec55fcf5e09ca3d22625))
* mark a JVM stack frame so a model step leaves it ([ae4e93d](https://github.com/alex-feel/secret-redactor/commit/ae4e93d78036adad723ee7f04560024e8508ea4c))
* mark a path or file name that joins a uuid to plain parts so a model step leaves it ([ae4e93d](https://github.com/alex-feel/secret-redactor/commit/ae4e93d78036adad723ee7f04560024e8508ea4c))
* mark endpoint hosts, host lists and SQL Server servers so a model step leaves them ([370e6c0](https://github.com/alex-feel/secret-redactor/commit/370e6c0b812c7c20eb05d9125f39e301d7e13364))
* read a placeholder as a stand-in word in the model step, through a public wrapper ([#191](https://github.com/alex-feel/secret-redactor/issues/191)) ([09a23e0](https://github.com/alex-feel/secret-redactor/commit/09a23e00801efb90d65f0babbeb302f5567e8728))
* read a setting written as a name field and a value field by its name ([6360ea8](https://github.com/alex-feel/secret-redactor/commit/6360ea8b05bf15f18c01500de6285aa9ec742612))
* read the value of an XML add element and leave its setting name as written ([#175](https://github.com/alex-feel/secret-redactor/issues/175)) ([15c4be9](https://github.com/alex-feel/secret-redactor/commit/15c4be9d2e95981d05f0d46c5e0e3e3b275a47e5))
* replace a credential after a vendor scheme word and a Vault service token at its documented lengths ([#176](https://github.com/alex-feel/secret-redactor/issues/176)) ([9dbc638](https://github.com/alex-feel/secret-redactor/commit/9dbc6383481f3ce619e26834eb7e4a2ac60d079a))
* replace a Discord webhook URL and leave stand-in webhook tokens ([#174](https://github.com/alex-feel/secret-redactor/issues/174)) ([670cca5](https://github.com/alex-feel/secret-redactor/commit/670cca576ffd5b23adcf810e4dbb3f852a146eda))
* replace a Doppler token in each documented format and leave a qualified class name as written ([#190](https://github.com/alex-feel/secret-redactor/issues/190)) ([644bf8f](https://github.com/alex-feel/secret-redactor/commit/644bf8f5187da99ed8cba2e37aabc3b983257542))
* replace a password glued to -p after a MySQL or MariaDB client ([#197](https://github.com/alex-feel/secret-redactor/issues/197)) ([3274d55](https://github.com/alex-feel/secret-redactor/commit/3274d559604ba2b7e4e8ed7c70fc2abbb3710a34))
* replace a password written as the item after a client's password option in a list ([#203](https://github.com/alex-feel/secret-redactor/issues/203)) ([370e6c0](https://github.com/alex-feel/secret-redactor/commit/370e6c0b812c7c20eb05d9125f39e301d7e13364))
* replace a password-shaped value that stands alone beside an account ([#182](https://github.com/alex-feel/secret-redactor/issues/182)) ([6766231](https://github.com/alex-feel/secret-redactor/commit/67662315bbd00f1b4397f2a81207b026180f79f9))
* replace a quoted argument of a call assigned to a secret name ([#194](https://github.com/alex-feel/secret-redactor/issues/194)) ([fcbd1c1](https://github.com/alex-feel/secret-redactor/commit/fcbd1c100c1dd4eee1ed52ab6f6692512f67e697))
* replace a Terraform Cloud API token ([#195](https://github.com/alex-feel/secret-redactor/issues/195)) ([0c55da2](https://github.com/alex-feel/secret-redactor/commit/0c55da2ff894678783f330f1c096682031420729))
* replace provider tokens that are a fixed prefix joined to a uuid wherever they stand ([ae4e93d](https://github.com/alex-feel/secret-redactor/commit/ae4e93d78036adad723ee7f04560024e8508ea4c))
* replace secrets in JSON escaped inside a string and keep the escape of every quote ([370e6c0](https://github.com/alex-feel/secret-redactor/commit/370e6c0b812c7c20eb05d9125f39e301d7e13364))
* replace the password written after a client's password option ([#200](https://github.com/alex-feel/secret-redactor/issues/200)) ([73b37ce](https://github.com/alex-feel/secret-redactor/commit/73b37cee47bb8364001fc6893ca2ca7aafedeee6))
* score any redactor that reads standard input on the benchmark, and add a comparison page ([#208](https://github.com/alex-feel/secret-redactor/issues/208)) ([7b4447a](https://github.com/alex-feel/secret-redactor/commit/7b4447abc8e9dee628ab1d06a18d4867ad72eaa9))
* stop a naming word inside a credential value from naming the value after it ([#164](https://github.com/alex-feel/secret-redactor/issues/164)) ([74902a6](https://github.com/alex-feel/secret-redactor/commit/74902a68266024337cb981ac3bcbe57cb539d095))


### Bug Fixes

* cut a time field between bars out of a random-value candidate ([5d9226a](https://github.com/alex-feel/secret-redactor/commit/5d9226ac359df7bf2e893756c9e182a30c2de4d0))
* keep a model finding on a hex key passed as a call argument under a secret name ([15c4be9](https://github.com/alex-feel/secret-redactor/commit/15c4be9d2e95981d05f0d46c5e0e3e3b275a47e5))
* keep a secret-naming setting name inside a command-line option value visible ([d053837](https://github.com/alex-feel/secret-redactor/commit/d0538371664c736cd8ffec7a84dd92b5a61c0832))
* leave a .NET member path with a compiler-generated name as written ([5d9226a](https://github.com/alex-feel/secret-redactor/commit/5d9226ac359df7bf2e893756c9e182a30c2de4d0))
* leave a bracketed masking word, %NAME% and make's reference forms as written ([#177](https://github.com/alex-feel/secret-redactor/issues/177)) ([8e9d6f2](https://github.com/alex-feel/secret-redactor/commit/8e9d6f29241ff30db7229d74ef6ff04b2a48a523))
* leave a capitals stand-in in a URL credential position as written ([#186](https://github.com/alex-feel/secret-redactor/issues/186)) ([8614326](https://github.com/alex-feel/secret-redactor/commit/86143266b54b623b38c3f918910ff88ec6769d8a))
* leave a claim pair or a grant type after a word that names a secret as written ([1104b87](https://github.com/alex-feel/secret-redactor/commit/1104b87bff92d162af11cc2804d3dce5c5d915bc))
* leave a count of small numbers beside a word that names a secret as written ([#168](https://github.com/alex-feel/secret-redactor/issues/168)) ([b8d252b](https://github.com/alex-feel/secret-redactor/commit/b8d252bab1cf02b085ae0feb2f848ea4d9377d97))
* leave a dummy value made of one repeated character as written ([#171](https://github.com/alex-feel/secret-redactor/issues/171)) ([6bc4a10](https://github.com/alex-feel/secret-redactor/commit/6bc4a10e72b4e545d906e189c8611aa052a49347))
* leave a file named by a uuid as written ([5d9226a](https://github.com/alex-feel/secret-redactor/commit/5d9226ac359df7bf2e893756c9e182a30c2de4d0))
* leave a hex id assigned to a plain name unmasked when the text shows it elsewhere ([#160](https://github.com/alex-feel/secret-redactor/issues/160)) ([01608c2](https://github.com/alex-feel/secret-redactor/commit/01608c2f0a0f72a929846066c293ecc253f25173))
* leave a key template, an interface label and a generic cast after a naming word as written ([1104b87](https://github.com/alex-feel/secret-redactor/commit/1104b87bff92d162af11cc2804d3dce5c5d915bc))
* leave a name written after a secret name as written, also before a code mark ([#178](https://github.com/alex-feel/secret-redactor/issues/178)) ([29716bd](https://github.com/alex-feel/secret-redactor/commit/29716bd30e7e11669e2e55077a088ef231aaba31))
* leave a partly masked value and a placeholder name with digits as written ([8e9d6f2](https://github.com/alex-feel/secret-redactor/commit/8e9d6f29241ff30db7229d74ef6ff04b2a48a523))
* leave a path in brackets after a naming word as written ([29716bd](https://github.com/alex-feel/secret-redactor/commit/29716bd30e7e11669e2e55077a088ef231aaba31))
* leave a permission scope after a naming word as written ([5d9226a](https://github.com/alex-feel/secret-redactor/commit/5d9226ac359df7bf2e893756c9e182a30c2de4d0))
* leave a placeholder name without a digit as written ([d053837](https://github.com/alex-feel/secret-redactor/commit/d0538371664c736cd8ffec7a84dd92b5a61c0832))
* leave a quoted prompt after a naming word as written ([d053837](https://github.com/alex-feel/secret-redactor/commit/d0538371664c736cd8ffec7a84dd92b5a61c0832))
* leave a relative file path in brackets after a secret name as written ([#184](https://github.com/alex-feel/secret-redactor/issues/184)) ([1104b87](https://github.com/alex-feel/secret-redactor/commit/1104b87bff92d162af11cc2804d3dce5c5d915bc))
* leave a relative file path under a secret name as written ([5d9226a](https://github.com/alex-feel/secret-redactor/commit/5d9226ac359df7bf2e893756c9e182a30c2de4d0))
* leave a repository file path with one short lowercase part as written ([#166](https://github.com/alex-feel/secret-redactor/issues/166)) ([551f86e](https://github.com/alex-feel/secret-redactor/commit/551f86e397ec8f1f250ae083b192d0e125b57673))
* leave a request line with template parameters in braces as written ([#180](https://github.com/alex-feel/secret-redactor/issues/180)) ([d053837](https://github.com/alex-feel/secret-redactor/commit/d0538371664c736cd8ffec7a84dd92b5a61c0832))
* leave a step symbol such as P2 or Px written for a password as written ([d053837](https://github.com/alex-feel/secret-redactor/commit/d0538371664c736cd8ffec7a84dd92b5a61c0832))
* leave a step symbol such as Pw1 or PA written for a password as written ([1104b87](https://github.com/alex-feel/secret-redactor/commit/1104b87bff92d162af11cc2804d3dce5c5d915bc))
* leave a store path of lowercase parts after a naming word as written ([1104b87](https://github.com/alex-feel/secret-redactor/commit/1104b87bff92d162af11cc2804d3dce5c5d915bc))
* leave a table border drawn with box-drawing characters as written ([#170](https://github.com/alex-feel/secret-redactor/issues/170)) ([0c7ce7f](https://github.com/alex-feel/secret-redactor/commit/0c7ce7f41bfbd2ec5af79ac58a1ad66bf1b74c58))
* leave a test name with a short prefix as written ([#179](https://github.com/alex-feel/secret-redactor/issues/179)) ([5d9226a](https://github.com/alex-feel/secret-redactor/commit/5d9226ac359df7bf2e893756c9e182a30c2de4d0))
* leave a value right after a label word as written ([5d9226a](https://github.com/alex-feel/secret-redactor/commit/5d9226ac359df7bf2e893756c9e182a30c2de4d0))
* leave a workload name with its generated tail as written ([#187](https://github.com/alex-feel/secret-redactor/issues/187)) ([7c2ae90](https://github.com/alex-feel/secret-redactor/commit/7c2ae90475bf8064ead14a3dce3c35b31e150e06))
* leave an account no-reply address and a mail address of plain words and digits as written ([#185](https://github.com/alex-feel/secret-redactor/issues/185)) ([ed340ac](https://github.com/alex-feel/secret-redactor/commit/ed340ac28515a473f7551b0778cda33e1ac26a3c))
* leave an assigned hex id the text shows elsewhere unmasked after a label too ([#163](https://github.com/alex-feel/secret-redactor/issues/163)) ([98d35e6](https://github.com/alex-feel/secret-redactor/commit/98d35e60b6c5f3d21af17ec29f27005657cdd4f3))
* leave an HTML tag, a status line and a column definition after a naming word as written ([29716bd](https://github.com/alex-feel/secret-redactor/commit/29716bd30e7e11669e2e55077a088ef231aaba31))
* leave code written after a word that names a secret as written ([#172](https://github.com/alex-feel/secret-redactor/issues/172)) ([fa74c39](https://github.com/alex-feel/secret-redactor/commit/fa74c396ba2871d4f83f4aba51b5b071ba3eeb6b))
* leave code, markup and lists glued from plain words as written ([#193](https://github.com/alex-feel/secret-redactor/issues/193)) ([61f2085](https://github.com/alex-feel/secret-redactor/commit/61f2085bd7e845e37a1f9bb31ff1fffe9f7ea8c0))
* leave five more stack-frame forms as written ([#173](https://github.com/alex-feel/secret-redactor/issues/173)) ([40c6c6f](https://github.com/alex-feel/secret-redactor/commit/40c6c6fb49476ee20e025400beadf48f56600951))
* leave prose written without blanks as written ([5d9226a](https://github.com/alex-feel/secret-redactor/commit/5d9226ac359df7bf2e893756c9e182a30c2de4d0))
* leave tagged image references, Helm chart references and stack frames without a source line as written ([#183](https://github.com/alex-feel/secret-redactor/issues/183)) ([a78ccc8](https://github.com/alex-feel/secret-redactor/commit/a78ccc8edf6ce44133c1dc4c8985aa594d0edd8d))
* leave the CA certificate hash of a join command as written ([29716bd](https://github.com/alex-feel/secret-redactor/commit/29716bd30e7e11669e2e55077a088ef231aaba31))
* leave the comma that separates listed assignments as written ([5d9226a](https://github.com/alex-feel/secret-redactor/commit/5d9226ac359df7bf2e893756c9e182a30c2de4d0))
* leave the label of a marker comment unmasked with its id ([#162](https://github.com/alex-feel/secret-redactor/issues/162)) ([6ad1229](https://github.com/alex-feel/secret-redactor/commit/6ad1229b48d7847956876a5e52178f3a883b0346))
* leave the next field after a short own value of a naming word as written ([1104b87](https://github.com/alex-feel/secret-redactor/commit/1104b87bff92d162af11cc2804d3dce5c5d915bc))
* leave the query after a route segment that names a secret as written ([d053837](https://github.com/alex-feel/secret-redactor/commit/d0538371664c736cd8ffec7a84dd92b5a61c0832))
* mark a connection port and a jdbc prefix as harmless ([15c4be9](https://github.com/alex-feel/secret-redactor/commit/15c4be9d2e95981d05f0d46c5e0e3e3b275a47e5))
* read a braced connection-string value to its closing brace ([9dbc638](https://github.com/alex-feel/secret-redactor/commit/9dbc6383481f3ce619e26834eb7e4a2ac60d079a))
* read a short route with a query piece by piece and report its code value alone ([d053837](https://github.com/alex-feel/secret-redactor/commit/d0538371664c736cd8ffec7a84dd92b5a61c0832))
* read curly quotes, guillemets, the curly apostrophe and the ellipsis character as their plain marks ([370e6c0](https://github.com/alex-feel/secret-redactor/commit/370e6c0b812c7c20eb05d9125f39e301d7e13364))
* read no braced value across a placeholder ([d053837](https://github.com/alex-feel/secret-redactor/commit/d0538371664c736cd8ffec7a84dd92b5a61c0832))
* read the Slack webhook host literally ([#205](https://github.com/alex-feel/secret-redactor/issues/205)) ([135ed3b](https://github.com/alex-feel/secret-redactor/commit/135ed3bb10e34c9e5092ade80ca480868a3de813))
* replace a copy of a found value glued to a one-letter option ([9dbc638](https://github.com/alex-feel/secret-redactor/commit/9dbc6383481f3ce619e26834eb7e4a2ac60d079a))
* replace a later copy of a value found inside a longer finding ([d053837](https://github.com/alex-feel/secret-redactor/commit/d0538371664c736cd8ffec7a84dd92b5a61c0832))
* replace a Slack webhook URL at the GovSlack host ([135ed3b](https://github.com/alex-feel/secret-redactor/commit/135ed3bb10e34c9e5092ade80ca480868a3de813))
* replace no other copy of a value that is the same word as its own name ([#192](https://github.com/alex-feel/secret-redactor/issues/192)) ([a071e5d](https://github.com/alex-feel/secret-redactor/commit/a071e5d8e222f49b9e672c68f924ce1e270ffb4b))
* replace only the password in a comma setting list that opens with a plain word ([d053837](https://github.com/alex-feel/secret-redactor/commit/d0538371664c736cd8ffec7a84dd92b5a61c0832))
* run the steps again when a replacement removes the semicolon a skipped token rested on ([#169](https://github.com/alex-feel/secret-redactor/issues/169)) ([56e2a73](https://github.com/alex-feel/secret-redactor/commit/56e2a7374f848e3ff30ca874b3fbda59cbd6c25c))
* set a sentence tail aside when a closing backtick follows it ([8e9d6f2](https://github.com/alex-feel/secret-redactor/commit/8e9d6f29241ff30db7229d74ef6ff04b2a48a523))

## [0.1.5](https://github.com/alex-feel/secret-redactor/compare/v0.1.4...v0.1.5) (2026-12-17)


### Bug Fixes

* leave the hex id of a marker in an HTML comment unmasked ([#158](https://github.com/alex-feel/secret-redactor/issues/158)) ([fd21095](https://github.com/alex-feel/secret-redactor/commit/fd210958c7e1c4ce9200e78486a344f62d4c5c5f))

## [0.1.4](https://github.com/alex-feel/secret-redactor/compare/v0.1.3...v0.1.4) (2026-12-17)


### Bug Fixes

* leave a method and a route after a naming word unmasked ([#157](https://github.com/alex-feel/secret-redactor/issues/157)) ([a5184ab](https://github.com/alex-feel/secret-redactor/commit/a5184ab2d8c0d25c68c8ac7db2c075f3b99ccdde))
* move the pinned model package to newmean-pii 1.7.3 ([#152](https://github.com/alex-feel/secret-redactor/issues/152)) ([503fed7](https://github.com/alex-feel/secret-redactor/commit/503fed7697d566cf809e4dcf646b60d13ecbbd0b))
* score a route segment by segment in the entropy stage ([#156](https://github.com/alex-feel/secret-redactor/issues/156)) ([fb25ccb](https://github.com/alex-feel/secret-redactor/commit/fb25ccbf420909832c53b71805ea72366ee5ef86))

## [0.1.3](https://github.com/alex-feel/secret-redactor/compare/v0.1.2...v0.1.3) (2026-12-16)


### Bug Fixes

* judge a Markdown link after a plain name as the same link standing alone ([#150](https://github.com/alex-feel/secret-redactor/issues/150)) ([e439a29](https://github.com/alex-feel/secret-redactor/commit/e439a2900f80cb0d16ab8b3e16475c67b6f62989))
* leave a JVM stack frame with a source line out of the entropy findings ([#147](https://github.com/alex-feel/secret-redactor/issues/147)) ([5445d65](https://github.com/alex-feel/secret-redactor/commit/5445d65c50acccee16752053f7294b7ef879f150))
* mark a chat command addressed to a bot as harmless in the allowlist ([#149](https://github.com/alex-feel/secret-redactor/issues/149)) ([553643c](https://github.com/alex-feel/secret-redactor/commit/553643cd3eb32f8b46b5644c20e483e9e6891dd1))
* set a sentence's closing period or quote aside when reading a named value ([#151](https://github.com/alex-feel/secret-redactor/issues/151)) ([8c82982](https://github.com/alex-feel/secret-redactor/commit/8c8298255cb5c567c54192fe404489c16a349fd7))

## [0.1.2](https://github.com/alex-feel/secret-redactor/compare/v0.1.1...v0.1.2) (2026-12-16)


### Bug Fixes

* keep both tokenizer extras on tokenizers releases before 1.0 ([#145](https://github.com/alex-feel/secret-redactor/issues/145)) ([d3c9c37](https://github.com/alex-feel/secret-redactor/commit/d3c9c372e0a436ce65e48cd0f1e9a22836af693d))

## [0.1.1](https://github.com/alex-feel/secret-redactor/compare/v0.1.0...v0.1.1) (2026-12-13)


### Bug Fixes

* read a JSONPath field path in braces as an inert value ([#141](https://github.com/alex-feel/secret-redactor/issues/141)) ([933e97a](https://github.com/alex-feel/secret-redactor/commit/933e97aac3c6613ae25f4238f85cbdf2ee18c7c7))
* read a shell command substitution as a stand-in for its output ([#140](https://github.com/alex-feel/secret-redactor/issues/140)) ([184be8b](https://github.com/alex-feel/secret-redactor/commit/184be8b896fc243b93045b34e060d733a1102c7d))

## 0.1.0 (2026-12-13)


### Features

* add the Allowlist stage that vetoes harmless shapes in model findings ([#17](https://github.com/alex-feel/secret-redactor/issues/17)) ([be6961a](https://github.com/alex-feel/secret-redactor/commit/be6961a16742f2ee0eb6985628c0b4f7d78f1167))
* add the benchmark case generator and scorer ([#11](https://github.com/alex-feel/secret-redactor/issues/11)) ([cbd40a3](https://github.com/alex-feel/secret-redactor/commit/cbd40a365e2052ac3606c896423a67698ceb50ec))
* add the benchmark runner and publish its results table ([#30](https://github.com/alex-feel/secret-redactor/issues/30)) ([4e3adda](https://github.com/alex-feel/secret-redactor/commit/4e3addac464c7ec779f0898e284c1173c9369033))
* add the core types, the stage protocol and the placeholder form ([#3](https://github.com/alex-feel/secret-redactor/issues/3)) ([d3703c8](https://github.com/alex-feel/secret-redactor/commit/d3703c8b7685fc66424f84d82e3a7a40056c898b))
* add the credential, key-value, keyword and entropy rules ([#13](https://github.com/alex-feel/secret-redactor/issues/13)) ([b86b899](https://github.com/alex-feel/secret-redactor/commit/b86b8991a208a0d4839b7e1c5f69f773136efaac))
* add the default model stage and the fetch-model command ([#6](https://github.com/alex-feel/secret-redactor/issues/6)) ([e6d7d7b](https://github.com/alex-feel/secret-redactor/commit/e6d7d7b2e55395e2edd8fc75d0a992c0f7d39ad4))
* add the default pipeline with Redactor.default and default_steps ([#24](https://github.com/alex-feel/secret-redactor/issues/24)) ([eba182b](https://github.com/alex-feel/secret-redactor/commit/eba182b35dc88e1ec608f709e44b4441b0ebb951))
* add the ONNX Runtime token-classification stage ([#10](https://github.com/alex-feel/secret-redactor/issues/10)) ([a7b1916](https://github.com/alex-feel/secret-redactor/commit/a7b19167f53f3a6278913b3909155c69fc720021))
* add the opt-in PasswordShapes stage ([#23](https://github.com/alex-feel/secret-redactor/issues/23)) ([60c591c](https://github.com/alex-feel/secret-redactor/commit/60c591c2f1482eacef477d6f456c116ae7392aed))
* add the Redactor and the veto, confirm and widen combinators ([#8](https://github.com/alex-feel/secret-redactor/issues/8)) ([d43ebb2](https://github.com/alex-feel/secret-redactor/commit/d43ebb27462d6f5b5dbb5ae419b38f1096d7f98f))
* add the text scanning and the credential-position recognizers ([#5](https://github.com/alex-feel/secret-redactor/issues/5)) ([5cdcc0d](https://github.com/alex-feel/secret-redactor/commit/5cdcc0d6b9e6bdef2865950c414e863d387ec675))
* add the token-shape and private-key stages ([#7](https://github.com/alex-feel/secret-redactor/issues/7)) ([7a386d7](https://github.com/alex-feel/secret-redactor/commit/7a386d73e6a14aebefbdadafdb1fa1c495ccf583))
* add the transformers token-classification stage ([#12](https://github.com/alex-feel/secret-redactor/issues/12)) ([bbc83da](https://github.com/alex-feel/secret-redactor/commit/bbc83daf531850e684c4e34c173bd72a80d4123b))
* give password-shaped look-alikes a benchmark category of their own ([#38](https://github.com/alex-feel/secret-redactor/issues/38)) ([c608d79](https://github.com/alex-feel/secret-redactor/commit/c608d7917d984ee41eae1d89fa204d0a6fc47c70))
* pass naming words through the default rules and the default pipeline ([#29](https://github.com/alex-feel/secret-redactor/issues/29)) ([3755aac](https://github.com/alex-feel/secret-redactor/commit/3755aac3b5d242c99fd79681c43c1c42cd8f018b))
* read a setting name that ends in password as naming a password ([#62](https://github.com/alex-feel/secret-redactor/issues/62)) ([79bda3e](https://github.com/alex-feel/secret-redactor/commit/79bda3e10980ee6dde251185687347269fba74ab))
* read NAME = VALUE with blanks around the equals sign as an assignment ([#58](https://github.com/alex-feel/secret-redactor/issues/58)) ([1c49d90](https://github.com/alex-feel/secret-redactor/commit/1c49d90d84d0807e57bf7f71fc96cc3e393dd44e))


### Bug Fixes

* center the logo lettering on the bars ([#33](https://github.com/alex-feel/secret-redactor/issues/33)) ([fe60912](https://github.com/alex-feel/secret-redactor/commit/fe609128f92943148da6b778a9d225985e8cd01e))
* claim the download wait only when it ran out ([#134](https://github.com/alex-feel/secret-redactor/issues/134)) ([1868e53](https://github.com/alex-feel/secret-redactor/commit/1868e53df5ca358214023db4c711eb71e488e448))
* cover the body of an unterminated key block after a blank line ([#116](https://github.com/alex-feel/secret-redactor/issues/116)) ([d72c1c3](https://github.com/alex-feel/secret-redactor/commit/d72c1c30c2c8f369f69a1b63faeffc051859b4f5))
* end every value before the semicolon of a parameter name of several words ([#25](https://github.com/alex-feel/secret-redactor/issues/25)) ([4fb3dd4](https://github.com/alex-feel/secret-redactor/commit/4fb3dd4513b1880694763ab12528270431fc73dd))
* exit the benchmark with a usage error for what it cannot build or store ([#53](https://github.com/alex-feel/secret-redactor/issues/53)) ([ff5dd4e](https://github.com/alex-feel/secret-redactor/commit/ff5dd4eb105bac74777c7ff1cb8b16b30e4082f0))
* find a raw URL password when a bracket or sentence mark follows the host ([#52](https://github.com/alex-feel/secret-redactor/issues/52)) ([6f75d78](https://github.com/alex-feel/secret-redactor/commit/6f75d781ad32f33b97cb47a4fd497052f8c29081))
* find a raw URL password when a closer and a sentence mark follow the host ([#65](https://github.com/alex-feel/secret-redactor/issues/65)) ([2354202](https://github.com/alex-feel/secret-redactor/commit/23542029aeb13cce2c99be37aadb286f22353353))
* find an encoded value ending in padding before a closer and a sentence mark ([#66](https://github.com/alex-feel/secret-redactor/issues/66)) ([14208c6](https://github.com/alex-feel/secret-redactor/commit/14208c69658b8c8b32b8f8d1efc8690935f69ce1))
* find the copies of all found values in one pass over the text ([#69](https://github.com/alex-feel/secret-redactor/issues/69)) ([7facd29](https://github.com/alex-feel/secret-redactor/commit/7facd2943846794b964d87cfd6c6d1383492e894))
* generate JDBC and User Password connection strings in the benchmark ([#54](https://github.com/alex-feel/secret-redactor/issues/54)) ([250c429](https://github.com/alex-feel/secret-redactor/commit/250c42983a146fa22f63b7cd4016812ef8d8c200))
* judge the shape of an entropy candidate without the punctuation around it ([#64](https://github.com/alex-feel/secret-redactor/issues/64)) ([73dc544](https://github.com/alex-feel/secret-redactor/commit/73dc544b4d93afd07e81246f395875663e5652cf))
* keep a bracketed hex id that a sentence mark follows ([#50](https://github.com/alex-feel/secret-redactor/issues/50)) ([d71141c](https://github.com/alex-feel/secret-redactor/commit/d71141c39ece912acc035ef2e30b28388b273a9c))
* keep a Windows path whole before punctuation after a naming word ([#75](https://github.com/alex-feel/secret-redactor/issues/75)) ([c79b475](https://github.com/alex-feel/secret-redactor/commit/c79b475f0a07d2722b469118c7bbcd4b52a38431))
* keep a Windows path whole when a line reference follows it ([#106](https://github.com/alex-feel/secret-redactor/issues/106)) ([3d4fad5](https://github.com/alex-feel/secret-redactor/commit/3d4fad5693ce01cb565e50805c7e1578f2d57d82))
* keep the last semicolon of a quoted connection-string value ([#48](https://github.com/alex-feel/secret-redactor/issues/48)) ([b073236](https://github.com/alex-feel/secret-redactor/commit/b07323646b994950b4578c3e375ae9ac3940fbdc))
* keep the semicolon that closes a password parameter out of entropy findings ([#43](https://github.com/alex-feel/secret-redactor/issues/43)) ([45d5ec2](https://github.com/alex-feel/secret-redactor/commit/45d5ec204f8c5b5d82d5329ca3c03fa4383e1ffc))
* leave a path after a pwd= or password= name at the start of a token as written ([#59](https://github.com/alex-feel/secret-redactor/issues/59)) ([f2940af](https://github.com/alex-feel/secret-redactor/commit/f2940af3bb52ea72c1452a375c743a83c5f9bf14))
* leave a Windows path made of plain parts as written in the entropy rule ([#63](https://github.com/alex-feel/secret-redactor/issues/63)) ([047679e](https://github.com/alex-feel/secret-redactor/commit/047679eb5fa9011eb58fcb20b3fc7d5603f65bd7))
* leave every value the entropy rule reports unmarked in the allowlist ([#28](https://github.com/alex-feel/secret-redactor/issues/28)) ([f6d39b0](https://github.com/alex-feel/secret-redactor/commit/f6d39b0a32c1d23e3e85b6b4b7e0f0c49d304f6e))
* leave the name of an empty setting alone and find padded encoded values ([#47](https://github.com/alex-feel/secret-redactor/issues/47)) ([1b38666](https://github.com/alex-feel/secret-redactor/commit/1b38666982da80fd9446acf9c857a32abcf464e2))
* link the release tag from the description of a built package ([#34](https://github.com/alex-feel/secret-redactor/issues/34)) ([5988ee3](https://github.com/alex-feel/secret-redactor/commit/5988ee39950b2d3551ef71e2cdc998b7d23eaa43))
* mark a hex id or digest that a closer and a sentence mark follow ([#67](https://github.com/alex-feel/secret-redactor/issues/67)) ([17933ed](https://github.com/alex-feel/secret-redactor/commit/17933edc0926da141306dcb9fab2f5e64e779b4b))
* name an assignment by the word glued to its separator ([#26](https://github.com/alex-feel/secret-redactor/issues/26)) ([cb5ce2b](https://github.com/alex-feel/secret-redactor/commit/cb5ce2b966d5e37c5d90f1d2f287ec31ca628952))
* name the run as the source of the tables the benchmark prints ([#117](https://github.com/alex-feel/secret-redactor/issues/117)) ([4f6bcb7](https://github.com/alex-feel/secret-redactor/commit/4f6bcb7468c4dd7031e2f043ca30aaf7e697f0a0))
* read a command-line option written --name=value as an assignment ([#110](https://github.com/alex-feel/secret-redactor/issues/110)) ([e93a0f3](https://github.com/alex-feel/secret-redactor/commit/e93a0f366739b0245de996a3128c71a53e92db78))
* read a GitHub Actions expression as an inert stand-in ([#115](https://github.com/alex-feel/secret-redactor/issues/115)) ([ffe9eb9](https://github.com/alex-feel/secret-redactor/commit/ffe9eb9e2e6b77efb031511ef8387327212177a7))
* read a host before a quoted sentence tail as the end of a raw URL password ([#74](https://github.com/alex-feel/secret-redactor/issues/74)) ([9ae72bc](https://github.com/alex-feel/secret-redactor/commit/9ae72bcd8a166bff338c0182ac500270ca043a9e))
* read a Python environment lookup with a quoted key as one inert value ([#76](https://github.com/alex-feel/secret-redactor/issues/76)) ([4903990](https://github.com/alex-feel/secret-redactor/commit/490399010af3b2881e16ce0dbf814f2b6dcf410d))
* read a stand-in that holds spaces as one inert value ([#35](https://github.com/alex-feel/secret-redactor/issues/35)) ([267135d](https://github.com/alex-feel/secret-redactor/commit/267135d63853eb35b43ac699950e25be9e8d20f7))
* read a URL whose password is a placeholder as the raw URL in the allowlist ([#27](https://github.com/alex-feel/secret-redactor/issues/27)) ([7ee512c](https://github.com/alex-feel/secret-redactor/commit/7ee512cf4e27e413709f6bff4cd2e085508c719d))
* read a value after --password= as a password whatever its length ([#111](https://github.com/alex-feel/secret-redactor/issues/111)) ([704a66b](https://github.com/alex-feel/secret-redactor/commit/704a66b10e18d8dc33c71380f95d999bebc72647))
* read a Windows drive path as a path ([#61](https://github.com/alex-feel/secret-redactor/issues/61)) ([f9a87dd](https://github.com/alex-feel/secret-redactor/commit/f9a87dd4bfd533d375d35196fa3e42d4e3db5892))
* read each URL of a list by itself and a raw URL password with an @ whole ([#15](https://github.com/alex-feel/secret-redactor/issues/15)) ([176abf9](https://github.com/alex-feel/secret-redactor/commit/176abf9151c307c404f44b60aadab7b47ae0223f))
* read nine vendor credential names among URL query parameters ([#136](https://github.com/alex-feel/secret-redactor/issues/136)) ([8f80f2d](https://github.com/alex-feel/secret-redactor/commit/8f80f2dfbe9bda81428a1cae76fdef502bd849f0))
* read no pair after a pair word glued by a dash to the next word ([#139](https://github.com/alex-feel/secret-redactor/issues/139)) ([81cd874](https://github.com/alex-feel/secret-redactor/commit/81cd874bbc0325091b73cff9f402b534e45e76be))
* read path segments in any alphabet as a path ([#82](https://github.com/alex-feel/secret-redactor/issues/82)) ([1f1958e](https://github.com/alex-feel/secret-redactor/commit/1f1958e1c5e1444ee1c2e06985dc27b11dce3cf7))
* read the StackExchange.Redis form whose host has no port ([#138](https://github.com/alex-feel/secret-redactor/issues/138)) ([df07a5b](https://github.com/alex-feel/secret-redactor/commit/df07a5b324d7b6cd08117b84a366c8f9b6eac0e5))
* refuse --check for a configuration outside the results table ([#77](https://github.com/alex-feel/secret-redactor/issues/77)) ([b28f189](https://github.com/alex-feel/secret-redactor/commit/b28f1898cde9a156d0b72585432aa3952ca4bb9d))
* refuse an empty step iterable when building a redactor ([#95](https://github.com/alex-feel/secret-redactor/issues/95)) ([03f5475](https://github.com/alex-feel/secret-redactor/commit/03f54756edd6552b1eb8f833cca22c06e149dacc))
* reject a bad --timeout with the command line's own text ([#135](https://github.com/alex-feel/secret-redactor/issues/135)) ([4f4edbc](https://github.com/alex-feel/secret-redactor/commit/4f4edbc7e826699093c809d6d557c55543cd1b9f))
* report a naming-word file that is not UTF-8 as a configuration error ([#42](https://github.com/alex-feel/secret-redactor/issues/42)) ([dec65d9](https://github.com/alex-feel/secret-redactor/commit/dec65d9c4dad9e2c3c6306b94912cdc228ce2fea))
* report nothing in a token that a placeholder borders, in every rule stage ([#16](https://github.com/alex-feel/secret-redactor/issues/16)) ([a12b036](https://github.com/alex-feel/secret-redactor/commit/a12b036408f4f4925815f4b1da1e2bbabeb1ddf5))
* report only the secret of connection strings and named assignments ([#14](https://github.com/alex-feel/secret-redactor/issues/14)) ([bd2d6a4](https://github.com/alex-feel/secret-redactor/commit/bd2d6a436e4eb59b0b0e456efbddb354e5e906d9))
* score no token that a parameter name could reach through a placeholder ([#19](https://github.com/alex-feel/secret-redactor/issues/19)) ([5d72f73](https://github.com/alex-feel/secret-redactor/commit/5d72f732178bd39bae9261c175b4062a76c7c752))
* show one README logo that reads on light and dark pages ([#32](https://github.com/alex-feel/secret-redactor/issues/32)) ([c275a8f](https://github.com/alex-feel/secret-redactor/commit/c275a8f74fa5cac3e24d3fbb533513546c874ea5))
* stop a widened finding at the password of a Redis or ODBC connection string ([#51](https://github.com/alex-feel/secret-redactor/issues/51)) ([4b55e24](https://github.com/alex-feel/secret-redactor/commit/4b55e24e08c6060522b47f1bd8a33495ebe1b5c3))

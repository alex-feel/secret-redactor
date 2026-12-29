"""The built-in table of provider token shapes.

Source: the rules of the file `config/gitleaks.toml` of gitleaks (https://github.com/gitleaks/gitleaks)
at tag v8.30.1, Copyright (c) 2019 Zachary Rice, distributed under the MIT License, whose text
`THIRD_PARTY_NOTICES.md` carries. Every shape below keeps the id of the gitleaks rule it adapts, with one
exception: `telegram-bot-token` rewrites the rule `telegram-bot-api-token` and carries a new id. Seventeen
shapes are no gitleaks rule: `discord-webhook-url` is written from the URL form the provider publishes for
its webhooks, the seven `doppler-*` shapes from the token formats Doppler publishes (a type code between
`dp.` and `.`, a service token's optional environment part, and 40 to 44 letters and digits, named
`body`), and nine shapes of a fixed prefix joined to a uuid: `launchdarkly-sdk-key` from the key prefix
LaunchDarkly publishes for its SDK keys, followed by a lowercase uuid; `launchdarkly-api-token` from the
form of a LaunchDarkly API access token, `api-` and a lowercase version 4 uuid;
`hubspot-private-app-token` from the form of a HubSpot private app access token, `pat-`, the region code
`na1` or `eu1`, `-` and a lowercase uuid; `langfuse-secret-key` from the form of a Langfuse secret key,
`sk-lf-` and a lowercase uuid; `axiom-token` from the token form Axiom publishes, `xaat-` for an API token
or `xapt-` for a personal token and a lowercase uuid; `plaid-access-token` from the access token form Plaid
publishes, `access-`, the environment `sandbox`, `development` or `production`, `-` and a lowercase uuid;
`plaid-processor-token` from the processor token form Plaid publishes, `processor-`, the environment
`sandbox` or `production`, `-` and a lowercase uuid; `checkout-secret-key` from the form of a secret key of
Checkout.com's earlier platform, `sk_` or `sk_test_` and a uuid in either case; and
`robinhood-crypto-api-key` from the API key form Robinhood publishes for its crypto trading API, `rh-api-`
and a lowercase uuid. They are written for Python `re` directly rather than converted. Each
Doppler shape carries the guards that rule 4 and rule 5 give an adapted pattern; each shape of a prefix
joined to a uuid carries the end guard of rule 5 and starts only after a character that is no letter,
digit, `_` or `-`, so a prefix that ends a name joined with `-`, as `api-` does in `rest-api-<uuid>`, is no
token, as the entropy rule reads a uuid joined to plain parts.

Two shapes are rewritten to stand without a nearby naming word, which the gitleaks rules require and
which tokens pasted in URLs and sentences lack: `telegram-bot-token` is `telegram-bot-api-token` without
its keyword part, and `mailgun-private-api-token` keeps only its `key-` value with word boundaries.

The gitleaks patterns are written for Go's RE2. They were brought to Python `re` by these rules, applied
mechanically to every adapted pattern:

1. A `(?i)` in the middle of a pattern becomes a scoped `(?i:...)` over the rest of its enclosing group;
   a leading `(?i)` stays.
2. `\\z`, and `$` as the end of the text, become `\\Z`.
3. POSIX classes become explicit ASCII sets, so `[[:alnum:]]` becomes `[0-9A-Za-z]`.
4. `\\b` before a literal prefix becomes `(?<![A-Za-z0-9_])`, and `\\b` after a body becomes
   `(?![A-Za-z0-9_])`, so a letter of another script next to a token counts as a boundary. A pattern
   without `\\b` gets no guard and matches wherever its prefix stands, as in gitleaks.
5. A trailing group that only matches the character after the token never enters the match. The
   terminator most gitleaks rules end in lets a token end only at whitespace, a quote, a backtick or a
   semicolon, which suits source files and not sentences, so it becomes the guard `(?![A-Za-z0-9_+/=-])`:
   a token ends wherever letters, digits, `_`, `-`, `+`, `/` and `=` end, and a comma, a period, a
   bracket or an ampersand right after it does not hide it. `+`, `/` and `=` belong to the set because
   they continue a base64 run, where a stretch that looks like a token is none. A closing group that a
   rule writes for itself (`sentry-org-token`, `azure-ad-client-secret`) becomes a lookahead and keeps
   its characters.
6. The per-rule entropy threshold is not carried over: the shape itself is the evidence.
7. Every pattern compiles under `re.ASCII` with warnings turned into errors.

Three additions are made to adapted patterns. `slack-webhook-url` takes the host `hooks.slack-gov.com` beside
`hooks.slack.com`, because GovSlack serves the same URLs under `slack-gov.com`, and matches both hosts as
written, where the gitleaks rule lets any character stand for each period. It also names the last part of
its URL path `body`, when that part has 16 or more characters and no part before it has 16 or more, through
two lookaheads that consume nothing, so every match keeps the span the pattern gives it without them, and one
whose `body` is an inert value is not reported. `hashicorp-tf-api-token` names the part after `.atlasv1.`
`body`, so a token whose tail is an inert value, such as a run of `x`, is not reported.

One bound differs from the gitleaks source: a vault service token of the `hvs.` form takes a body of 90 to
120 letters, digits, `_` and `-` as its rule does, and also a shorter body of 24 to 89 that holds a digit,
because the vendor documents 24 or more characters after the prefix.

The vault service token keeps only its `hvs.` branch, because the legacy `s.` branch is 24 letters and
digits with no distinctive prefix.

The kind of a shape is `api key` when its id ends in `-api-key`, `-key` or `-access-key` and `token`
otherwise, except for the shapes in `KIND_OVERRIDES`.
"""

from dataclasses import dataclass

from secret_redactor._types import Kind


@dataclass(frozen=True, slots=True)
class TokenShape:
    """The shape of one kind of provider token.

    Attributes:
        id: The gitleaks rule id the shape adapts, or a new id for a rewritten shape or one written from a
            provider's published form.
        pattern: The pattern in Python `re` syntax, compiled with `re.ASCII`. A group named `body` marks
            the generated part of a match, such as the token after an id in a URL path; a match whose
            `body` holds at least one character and is an inert value is no token.
        kind: The kind of the secret, such as `token` or `api key`.
        group: The capture group holding the secret; 0 for the whole match.
        prefixes: The literal strings a match can begin with, each at least two characters long; letter
            case is ignored when the pattern starts with `(?i)`. Empty only for a structural shape, whose
            matches begin with no fixed text.
    """

    id: str
    pattern: str
    kind: str
    group: int = 0
    prefixes: tuple[str, ...] = ()


STRUCTURAL_SHAPES = frozenset({'azure-ad-client-secret', 'hashicorp-tf-api-token', 'telegram-bot-token'})
"""The shapes that declare no prefix, because their matches begin with no fixed text."""

KIND_OVERRIDES: dict[str, str] = {
    'age-secret-key': Kind.PRIVATE_KEY,
    'heroku-api-key-v2': Kind.API_KEY,
    'mailgun-private-api-token': Kind.API_KEY,
}
"""The shapes whose kind differs from the one their id suggests."""


def shape_kind(shape_id: str) -> str:
    """Return the kind of a built-in shape from its id.

    Args:
        shape_id: The id of the shape.

    Returns:
        The kind from `KIND_OVERRIDES`, else `api key` for an id ending in `-api-key`, `-key` or
        `-access-key`, else `token`.
    """
    if shape_id in KIND_OVERRIDES:
        return KIND_OVERRIDES[shape_id]
    if shape_id.endswith(('-api-key', '-key', '-access-key')):
        return Kind.API_KEY
    return Kind.TOKEN


def _shape(shape_id: str, pattern: str, *, group: int = 0, prefixes: tuple[str, ...] = ()) -> TokenShape:
    return TokenShape(shape_id, pattern, shape_kind(shape_id), group, prefixes)


_LOWER_UUID = r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
"""A uuid in lowercase hexadecimal digits: groups of 8, 4, 4, 4 and 12 joined by `-`."""


def _uuid_shape(shape_id: str, prefix_pattern: str, prefixes: tuple[str, ...], uuid: str = _LOWER_UUID) -> TokenShape:
    """Return a shape of a fixed prefix joined to a uuid.

    The match starts only after a character that is no letter, digit, `_` or `-`, and ends wherever letters,
    digits and the characters `_`, `-`, `+`, `/` and `=` end.

    Args:
        shape_id: The id of the shape.
        prefix_pattern: The pattern of the literal prefix, which may list alternatives.
        prefixes: The literal prefixes the pattern can start with.
        uuid: The pattern of the uuid after the prefix.

    Returns:
        The shape, with the kind `shape_kind` gives its id.
    """
    return _shape(shape_id, rf'(?<![A-Za-z0-9_-]){prefix_pattern}{uuid}(?![A-Za-z0-9_+/=-])', prefixes=prefixes)


_BUILTIN_TOKEN_SHAPES = (
    _shape(
        'aws-access-token',
        r'(?<![A-Za-z0-9_])((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})(?![A-Za-z0-9_])',
        group=1,
        prefixes=('A3T', 'AKIA', 'ASIA', 'ABIA', 'ACCA'),
    ),
    _shape('github-pat', r'ghp_[0-9a-zA-Z]{36}', prefixes=('ghp_',)),
    _shape('github-oauth', r'gho_[0-9a-zA-Z]{36}', prefixes=('gho_',)),
    _shape('github-app-token', r'(?:ghu|ghs)_[0-9a-zA-Z]{36}', prefixes=('ghu_', 'ghs_')),
    _shape('github-refresh-token', r'ghr_[0-9a-zA-Z]{36}', prefixes=('ghr_',)),
    _shape('github-fine-grained-pat', r'github_pat_\w{82}', prefixes=('github_pat_',)),
    _shape('gitlab-pat', r'glpat-[\w-]{20}', prefixes=('glpat-',)),
    _shape(
        'gitlab-pat-routable',
        r'(?<![A-Za-z0-9_])glpat-[0-9a-zA-Z_-]{27,300}\.[0-9a-z]{2}[0-9a-z]{7}(?![A-Za-z0-9_])',
        prefixes=('glpat-',),
    ),
    _shape('gitlab-ptt', r'glptt-[0-9a-f]{40}', prefixes=('glptt-',)),
    _shape('gitlab-rrt', r'GR1348941[\w-]{20}', prefixes=('GR1348941',)),
    _shape('gitlab-deploy-token', r'gldt-[0-9a-zA-Z_\-]{20}', prefixes=('gldt-',)),
    _shape('gitlab-cicd-job-token', r'glcbt-[0-9a-zA-Z]{1,5}_[0-9a-zA-Z_-]{20}', prefixes=('glcbt-',)),
    _shape('gitlab-runner-authentication-token', r'glrt-[0-9a-zA-Z_\-]{20}', prefixes=('glrt-',)),
    _shape(
        'gitlab-runner-authentication-token-routable',
        r'(?<![A-Za-z0-9_])glrt-t\d_[0-9a-zA-Z_\-]{27,300}\.[0-9a-z]{2}[0-9a-z]{7}(?![A-Za-z0-9_])',
        prefixes=('glrt-',),
    ),
    _shape('gitlab-feed-token', r'glft-[0-9a-zA-Z_\-]{20}', prefixes=('glft-',)),
    _shape('gitlab-incoming-mail-token', r'glimt-[0-9a-zA-Z_\-]{25}', prefixes=('glimt-',)),
    _shape('gitlab-scim-token', r'glsoat-[0-9a-zA-Z_\-]{20}', prefixes=('glsoat-',)),
    _shape('gitlab-kubernetes-agent-token', r'glagent-[0-9a-zA-Z_\-]{50}', prefixes=('glagent-',)),
    _shape('slack-bot-token', r'xoxb-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*', prefixes=('xoxb-',)),
    _shape('slack-user-token', r'xox[pe](?:-[0-9]{10,13}){3}-[a-zA-Z0-9-]{28,34}', prefixes=('xoxp-', 'xoxe-')),
    _shape('slack-app-token', r'(?i)xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+', prefixes=('xapp-',)),
    _shape(
        'slack-webhook-url',
        r'(?:https?://)?hooks\.slack(?:-gov)?\.com/(?:services|workflows|triggers)/'
        r'(?:(?=[A-Za-z0-9+/]{43,56}(?![A-Za-z0-9+/]))'
        r'(?=(?:[A-Za-z0-9+]{0,15}/)*(?P<body>[A-Za-z0-9+]{16,})(?![A-Za-z0-9+/])))?'
        r'[A-Za-z0-9+/]{43,56}',
        prefixes=tuple(
            f'{scheme}{host}/' for host in ('hooks.slack.com', 'hooks.slack-gov.com') for scheme in ('https://', 'http://', '')
        ),
    ),
    _shape(
        'discord-webhook-url',
        r'https?://(?:(?:canary|ptb)\.)?discord(?:app)?\.com/api(?:/v[0-9]{1,2})?/webhooks/[0-9]{17,20}/'
        r'(?P<body>[A-Za-z0-9_-]{68})(?![A-Za-z0-9_-])',
        prefixes=tuple(
            f'{scheme}{host}/api/'
            for scheme in ('https://', 'http://')
            for host in (
                'discord.com',
                'discordapp.com',
                'canary.discord.com',
                'canary.discordapp.com',
                'ptb.discord.com',
                'ptb.discordapp.com',
            )
        ),
    ),
    _shape(
        'stripe-access-token',
        r'(?<![A-Za-z0-9_])((?:sk|rk)_(?:test|live|prod)_[a-zA-Z0-9]{10,99})(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('sk_', 'rk_'),
    ),
    _shape(
        'openai-api-key',
        r'(?<![A-Za-z0-9_])(sk-(?:proj|svcacct|admin)-(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})T3BlbkFJ'
        r'(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})(?![A-Za-z0-9_])|sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20})'
        r'(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('sk-',),
    ),
    _shape(
        'anthropic-api-key',
        r'(?<![A-Za-z0-9_])(sk-ant-api03-[a-zA-Z0-9_\-]{93}AA)(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('sk-ant-api03-',),
    ),
    _shape(
        'anthropic-admin-api-key',
        r'(?<![A-Za-z0-9_])(sk-ant-admin01-[a-zA-Z0-9_\-]{93}AA)(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('sk-ant-admin01-',),
    ),
    _shape(
        'gcp-api-key',
        r'(?<![A-Za-z0-9_])(AIza[\w-]{35})(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('AIza',),
    ),
    _shape(
        'npm-access-token',
        r'(?i)(?<![A-Za-z0-9_])(npm_[a-z0-9]{36})(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('npm_',),
    ),
    _shape('pypi-upload-token', r'pypi-AgEIcHlwaS5vcmc[\w-]{50,1000}', prefixes=('pypi-AgEIcHlwaS5vcmc',)),
    _shape(
        'sendgrid-api-token',
        r'(?<![A-Za-z0-9_])(SG\.(?i:[a-z0-9=_\-\.]{66}))(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('SG.',),
    ),
    _shape('twilio-api-key', r'SK[0-9a-fA-F]{32}', prefixes=('SK',)),
    _shape(
        'huggingface-access-token',
        r'(?<![A-Za-z0-9_])(hf_(?i:[a-z]{34}))(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('hf_',),
    ),
    _shape(
        'huggingface-organization-api-token',
        r'(?<![A-Za-z0-9_])(api_org_(?i:[a-z]{34}))(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('api_org_',),
    ),
    _shape(
        'digitalocean-pat',
        r'(?<![A-Za-z0-9_])(dop_v1_[a-f0-9]{64})(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('dop_v1_',),
    ),
    _shape(
        'digitalocean-access-token',
        r'(?<![A-Za-z0-9_])(doo_v1_[a-f0-9]{64})(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('doo_v1_',),
    ),
    _shape(
        'databricks-api-token',
        r'(?<![A-Za-z0-9_])(dapi[a-f0-9]{32}(?:-\d)?)(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('dapi',),
    ),
    _shape(
        'notion-api-token',
        r'(?<![A-Za-z0-9_])(ntn_[0-9]{11}[A-Za-z0-9]{32}[A-Za-z0-9]{3})(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('ntn_',),
    ),
    _shape('linear-api-key', r'lin_api_(?i:[a-z0-9]{40})', prefixes=('lin_api_',)),
    _shape(
        'sentry-user-token',
        r'(?<![A-Za-z0-9_])(sntryu_[a-f0-9]{64})(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('sntryu_',),
    ),
    _shape(
        'sentry-org-token',
        r'(?<![A-Za-z0-9_])sntrys_eyJpYXQiO[a-zA-Z0-9+/]{10,200}(?:LCJyZWdpb25fdXJs|InJlZ2lvbl91cmwi|cmVnaW9uX3VybCI6)'
        r'[a-zA-Z0-9+/]{10,200}={0,2}_[a-zA-Z0-9+/]{43}(?=[^a-zA-Z0-9+/]|\Z)',
        prefixes=('sntrys_eyJpYXQiO',),
    ),
    _shape('shopify-access-token', r'shpat_[a-fA-F0-9]{32}', prefixes=('shpat_',)),
    _shape('shopify-shared-secret', r'shpss_[a-fA-F0-9]{32}', prefixes=('shpss_',)),
    _shape(
        'square-access-token',
        r'(?<![A-Za-z0-9_])((?:EAAA|sq0atp-)[\w-]{22,60})(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('EAAA', 'sq0atp-'),
    ),
    _shape(
        'heroku-api-key-v2',
        r'(?<![A-Za-z0-9_])((HRKU-AA[0-9a-zA-Z_-]{58}))(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('HRKU-AA',),
    ),
    _shape(
        'azure-ad-client-secret',
        r"""(?:^|[\\'"\x60\s>=:(,)])([a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.-]{31,34})(?=\Z|[\\'"\x60\s<),])""",
        group=1,
    ),
    _shape(
        'vault-service-token',
        r'(?<![A-Za-z0-9_])((?:hvs\.[\w-]{90,120}|hvs\.(?=[\w-]{0,88}[0-9])[\w-]{24,89}))(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('hvs.',),
    ),
    _shape(
        'vault-batch-token',
        r'(?<![A-Za-z0-9_])(hvb\.[\w-]{138,300})(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('hvb.',),
    ),
    _shape('age-secret-key', r'AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}', prefixes=('AGE-SECRET-KEY-1',)),
    _shape('1password-service-account-token', r'ops_eyJ[a-zA-Z0-9+/]{250,}={0,3}', prefixes=('ops_eyJ',)),
    _shape(
        'jwt',
        r'(?<![A-Za-z0-9_])(ey[a-zA-Z0-9]{17,}\.ey[a-zA-Z0-9\/\\_-]{17,}\.(?:[a-zA-Z0-9\/\\_-]{10,}={0,2})?)'
        r'(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('ey',),
    ),
    _shape(
        'doppler-cli-token',
        r'(?<![A-Za-z0-9_])(dp\.ct\.(?P<body>[a-zA-Z0-9]{40,44}))(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('dp.ct.',),
    ),
    _shape(
        'doppler-personal-token',
        r'(?<![A-Za-z0-9_])(dp\.pt\.(?P<body>[a-zA-Z0-9]{40,44}))(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('dp.pt.',),
    ),
    _shape(
        'doppler-service-token',
        r'(?<![A-Za-z0-9_])(dp\.st\.(?:[a-z0-9_-]{2,35}\.)?(?P<body>[a-zA-Z0-9]{40,44}))(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('dp.st.',),
    ),
    _shape(
        'doppler-service-account-token',
        r'(?<![A-Za-z0-9_])(dp\.sa\.(?P<body>[a-zA-Z0-9]{40,44}))(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('dp.sa.',),
    ),
    _shape(
        'doppler-service-account-identity-token',
        r'(?<![A-Za-z0-9_])(dp\.said\.(?P<body>[a-zA-Z0-9]{40,44}))(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('dp.said.',),
    ),
    _shape(
        'doppler-scim-token',
        r'(?<![A-Za-z0-9_])(dp\.scim\.(?P<body>[a-zA-Z0-9]{40,44}))(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('dp.scim.',),
    ),
    _shape(
        'doppler-audit-token',
        r'(?<![A-Za-z0-9_])(dp\.audit\.(?P<body>[a-zA-Z0-9]{40,44}))(?![A-Za-z0-9_+/=-])',
        group=1,
        prefixes=('dp.audit.',),
    ),
    _shape(
        'hashicorp-tf-api-token',
        r'(?i)[a-z0-9]{14}\.(?-i:atlasv1)\.(?P<body>[a-z0-9\-_=]{60,70})',
    ),
    _shape('telegram-bot-token', r'(?<![0-9])[0-9]{5,16}:A[A-Za-z0-9_-]{34}(?![A-Za-z0-9_-])'),
    _shape(
        'mailgun-private-api-token',
        r'(?<![A-Za-z0-9_])key-[a-f0-9]{32}(?![A-Za-z0-9_])',
        prefixes=('key-',),
    ),
    _uuid_shape('launchdarkly-sdk-key', 'sdk-', ('sdk-',)),
    _uuid_shape(
        'launchdarkly-api-token',
        'api-',
        ('api-',),
        uuid=r'[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}',
    ),
    _uuid_shape('hubspot-private-app-token', 'pat-(?:na1|eu1)-', ('pat-na1-', 'pat-eu1-')),
    _uuid_shape('langfuse-secret-key', 'sk-lf-', ('sk-lf-',)),
    _uuid_shape('axiom-token', 'xa[ap]t-', ('xaat-', 'xapt-')),
    _uuid_shape(
        'plaid-access-token',
        'access-(?:sandbox|development|production)-',
        ('access-sandbox-', 'access-development-', 'access-production-'),
    ),
    _uuid_shape(
        'plaid-processor-token',
        'processor-(?:sandbox|production)-',
        ('processor-sandbox-', 'processor-production-'),
    ),
    _uuid_shape(
        'checkout-secret-key',
        'sk_(?:test_)?',
        ('sk_test_', 'sk_'),
        uuid=r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}',
    ),
    _uuid_shape('robinhood-crypto-api-key', 'rh-api-', ('rh-api-',)),
)


def builtin_token_shapes() -> tuple[TokenShape, ...]:
    """Return the built-in provider token shapes.

    Returns:
        The shapes, in table order.
    """
    return _BUILTIN_TOKEN_SHAPES

"""Tests of the stage that marks harmless shapes for a veto, and of what it never marks."""

import random
import re

import pytest

from benchmark import synth
from secret_redactor import DEFAULT_PLACEHOLDER
from secret_redactor import PlaceholderFormat
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import AuthHeaders
from secret_redactor.stages import Entropy
from secret_redactor.stages import Keywords
from secret_redactor.stages import NamingWords
from secret_redactor.stages import TokenShape
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import UrlCredentials
from secret_redactor.stages import allowlist
from secret_redactor.stages import builtin_token_shapes
from secret_redactor.stages import default_rules
from tests.helpers import tails_behind_placeholders
from tests.stages import russian
from tests.stages.pattern_lint import lint_violations

SHAPES = {shape.id: shape for shape in builtin_token_shapes()}
ALLOWLIST = Allowlist()


def marked(text: str, stage: Allowlist = ALLOWLIST) -> list[tuple[str, str]]:
    return [(text[span.start : span.end], span.kind) for span in stage.detect(text)]


def marked_characters(text: str, stage: Allowlist = ALLOWLIST) -> set[int]:
    return {offset for span in stage.detect(text) for offset in range(span.start, span.end)}


def unmarked_runs(text: str, stage: Allowlist = ALLOWLIST) -> list[str]:
    """Return the runs of characters a veto by the allowlist leaves of a finding that covers the whole text."""
    characters = marked_characters(text, stage)
    runs: list[str] = []
    run = ''
    for offset, character in enumerate(text):
        if offset in characters:
            if run:
                runs.append(run)
            run = ''
        else:
            run += character
    return [*runs, run] if run else runs


def hex_value(seed: int, length: int = 40) -> str:
    return synth.make_hex(random.Random(seed), length)


def token(shape_id: str, seed: int = 0) -> str:
    return synth.make_token(SHAPES[shape_id], random.Random(seed))


def test_every_allowlist_pattern_passes_the_shape_lint() -> None:
    patterns = [value for value in vars(allowlist).values() if isinstance(value, re.Pattern)]
    patterns += ALLOWLIST._prefixes

    assert len(patterns) >= 5
    for pattern in patterns:
        assert lint_violations(pattern.pattern) == [], pattern.pattern


def test_the_stage_can_only_veto() -> None:
    assert Allowlist.name == 'allowlist'
    assert Allowlist().veto_only is True


class TestLinkTargets:
    def test_a_relative_link_target_and_an_anchor_are_marked(self) -> None:
        assert marked('see [the guide](docs/setup.md) and [install](#installation)') == [
            ('docs/setup.md', 'link target'),
            ('#installation', 'link target'),
        ]

    def test_a_target_with_a_title_is_marked_without_its_title(self) -> None:
        assert ('notes/release.md', 'link target') in marked('[notes](notes/release.md "Release notes")')

    def test_a_reference_definition_target_is_marked(self) -> None:
        assert marked('[guide]: docs/setup.md') == [('docs/setup.md', 'link target')]
        assert marked('[guide]: docs/setup.md "The setup guide"\n[top]: #intro') == [
            ('docs/setup.md', 'link target'),
            ('#intro', 'link target'),
        ]

    def test_a_chat_line_that_looks_like_a_reference_definition_is_not_marked(self) -> None:
        rng = random.Random(22)
        plain = synth.make_password(rng, 12, alphabet=synth.ALNUM)
        first, second, third, fourth = (synth.make_password(rng, 4, alphabet=synth.ALNUM) for _ in range(4))
        with_marks = f'{first}.{second}/{third}#{fourth}'

        assert marked(f'[alice]: {plain} is the new one') == []
        assert marked(f'[alice]: {plain}') == []
        assert marked(f'[alice]: {with_marks} is the new one') == []

    def test_a_one_token_chat_line_with_a_path_mark_reads_as_a_reference_definition(self) -> None:
        """Pin a stated cost: such a line is marked as a link target when no rule reports its value."""
        rng = random.Random(24)
        first, second = (synth.make_password(rng, 6, alphabet=synth.ALNUM) for _ in range(2))
        text = f'[alice]: {first}.{second}'

        assert [span for stage in default_rules() for span in stage.detect(text)] == []
        assert marked(text) == [(f'{first}.{second}', 'link target')]

    def test_an_absolute_target_is_marked_as_url_parts_only(self) -> None:
        kinds = {kind for _, kind in marked('[site](https://example.com/docs)')}

        assert kinds == {'url part'}

    def test_a_bare_hash_token_is_no_anchor(self) -> None:
        assert marked(f'the value #{synth.make_password(random.Random(23), 10, alphabet=synth.ALNUM)} was used') == []

    def test_a_credential_inside_a_relative_target_is_not_marked(self) -> None:
        secret = hex_value(1)
        text = f'[callback](callback.html?token={secret})'

        assert marked(text) == [('callback.html?token=', 'link target')]


class TestUrlParts:
    def test_a_plain_url_is_marked_whole(self) -> None:
        url = 'https://api.example.com:8443/v1/items?page=2&sort=name#top'

        assert marked(f'open {url} now') == [(url, 'url part')]

    def test_only_the_password_of_a_url_with_a_named_user_is_left_unmarked(self) -> None:
        rng = random.Random(2)
        placed = synth.make_credential_url(rng, synth.make_password(rng, 20))

        assert unmarked_runs(placed.text) == [placed.text[placed.start : placed.end]]

    @pytest.mark.parametrize('user', ['app', 'deploy', 'svc-orders', 'data.reader', 'etl_job', 'админ'])
    def test_a_user_made_of_words_is_marked(self, user: str) -> None:
        password = synth.make_password(random.Random(24), 20)

        assert unmarked_runs(f'postgresql://{user}:{password}@db.example.com:5432/orders') == [password]
        assert unmarked_runs(f'https://{user}@git.example.com/team/repo.git') == []

    @pytest.mark.parametrize('user', ['app1', 'svc_2', 'deploy-', '_app', 'a..b', 'x-oauth-basic2'])
    def test_any_other_user_is_never_marked(self, user: str) -> None:
        password = synth.make_password(random.Random(25), 20)

        assert unmarked_runs(f'postgresql://{user}:{password}@db.example.com:5432/orders') == [user, password]
        assert unmarked_runs(f'https://{user}@git.example.com/team/repo.git') == [user]

    def test_a_token_passed_as_the_user_is_never_marked(self) -> None:
        secret = hex_value(3)
        generated = token('github-pat', 26)

        assert unmarked_runs(f'https://{secret}@git.example.com/team/repo.git') == [secret]
        assert unmarked_runs(f'https://{generated}@git.example.com/team/repo.git') == [generated]
        assert unmarked_runs(f'https://{secret}:x-oauth-basic@git.example.com/team/repo.git') == [secret, 'x-oauth-basic']

    @pytest.mark.parametrize('separator', [';', ','])
    def test_both_passwords_of_a_list_of_urls_are_unmarked_and_the_rest_is_marked(self, separator: str) -> None:
        rng = random.Random(27)
        first, second = (synth.make_password(rng, 20, alphabet=synth.ALNUM) for _ in range(2))
        text = f'amqp://app:{first}@h1.example.com:5672//{separator}amqp://app:{second}@h2.example.com:5672//'

        assert unmarked_runs(text) == [first, second]
        assert (separator, 'url part') in marked(text)

    def test_a_url_in_a_query_value_stays_part_of_its_url(self) -> None:
        value = hex_value(28, 32)
        text = f'https://example.com/cb?scope=a,https://x.example/y&token={value}'

        assert unmarked_runs(text) == [value]

    @pytest.mark.parametrize('mark', ['@', '/', '?', '#'])
    def test_a_password_pasted_as_typed_is_never_marked(self, mark: str) -> None:
        rng = random.Random(29)
        password = synth.random_string(rng, synth.LETTERS, 8) + mark + synth.random_string(rng, synth.ALNUM, 8)
        placed = synth.make_credential_url(rng, password, percent_encode=False)

        assert unmarked_runs(placed.text) == [password]

    def test_a_credential_query_value_is_never_marked(self) -> None:
        secret = hex_value(4, 32)

        for name in ('token', 'access_token', 'db_password', 'clientSecret', 'API_KEY', 'sig'):
            assert unmarked_runs(f'https://example.com/cb?page=2&{name}={secret}&sort=asc') == [secret], name
            assert unmarked_runs(f'https://example.com/cb#state=1&{name}={secret}') == [secret], name

    def test_connection_parameters_of_a_url_leave_their_values_unmarked(self) -> None:
        secret = hex_value(5, 64)

        assert unmarked_runs(f'jdbc:sqlserver://db.example.com:1433;user=app;accountKey={secret}') == ['jdbc:', 'app', secret]

    def test_a_package_url_is_marked_whole_with_its_digest_fragment(self) -> None:
        assert unmarked_runs(synth.make_package_url(random.Random(6))) == []

    def test_a_long_random_path_segment_is_marked(self) -> None:
        assert unmarked_runs(synth.make_signed_url(random.Random(7))) == []

    def test_a_token_in_a_path_segment_is_not_marked(self) -> None:
        value = token('github-pat')

        assert unmarked_runs(f'https://example.com/hooks/{value}/run') == [value]

    def test_a_bot_path_segment_is_marked_only_before_its_token(self) -> None:
        value = token('telegram-bot-token', 8)

        assert unmarked_runs(f'https://api.example.org/bot{value}/getMe') == [value]


class TestWholeValues:
    @pytest.mark.parametrize('length', [32, 40, 64])
    def test_a_hex_id_token_is_marked(self, length: int) -> None:
        value = hex_value(length, length)

        for text in (f'commit {value} landed', f'see `{value}`', f'({value})', f'fixed in {value}.', f'<{value}>'):
            assert marked(text) == [(value, 'hex id')], text

    @pytest.mark.parametrize('length', [31, 33, 39, 41, 63, 65])
    def test_hex_of_another_length_is_not_marked(self, length: int) -> None:
        assert marked(f'see {hex_value(length, length)} here') == []

    def test_hex_inside_a_token_with_other_characters_is_not_marked(self) -> None:
        value = hex_value(9)

        for text in (f'x{value}', f'{value}-{value}', f'Ab!{value}', f'{value}..{value}', f'name@{value}'):
            assert marked(text) == [], text

    def test_digests_are_marked_with_what_names_them(self) -> None:
        value = hex_value(10, 64)

        assert marked(f'sha256:{value}') == [(f'sha256:{value}', 'digest')]
        assert marked(f'pull app@sha256:{value}.') == [(f'app@sha256:{value}', 'digest')]
        assert marked(f'pin --hash=sha256:{value}') == [(f'--hash=sha256:{value}', 'digest')]
        assert marked(f'sha1:{hex_value(11)}') == [(f'sha1:{hex_value(11)}', 'digest')]

    def test_a_uuid_is_marked(self) -> None:
        value = '123e4567-e89b-42d3-a456-426614174000'

        assert marked(f'request {value} failed') == [(value, 'uuid')]

    def test_package_file_names_are_marked(self) -> None:
        assert marked('install fastgrid-1.2.0-py3-none-any.whl') == [('fastgrid-1.2.0-py3-none-any.whl', 'package file')]
        assert marked('or textflow-0.9.1.tar.gz,') == [('textflow-0.9.1.tar.gz', 'package file')]


class TestHeaderNames:
    def test_header_names_in_backticks_are_marked(self) -> None:
        assert marked('send `X-Request-Id` and `Content-Type` or `content-type`') == [
            ('X-Request-Id', 'header name'),
            ('Content-Type', 'header name'),
            ('content-type', 'header name'),
        ]

    def test_other_words_in_backticks_are_not_marked(self) -> None:
        assert marked('run `Xylophone` and `make-build`') == []

    def test_the_name_of_a_header_passed_to_curl_is_marked_but_never_its_value(self) -> None:
        secret = hex_value(12)
        text = f'curl -H "X-Api-Key: {secret}" -H \'Accept: text/plain\' -HX-Trace:on https://example.com'

        names = [value for value, kind in marked(text) if kind == 'header name']

        assert names == ['X-Api-Key', 'Accept', 'X-Trace']
        assert not any(secret in value for value, _ in marked(text))


class TestProviderPrefixes:
    def test_a_bare_prefix_is_marked(self) -> None:
        assert marked('prefixes look like ghp_... or `sk-ant-api03-...`') == [
            ('ghp_...', 'provider prefix'),
            ('sk-ant-api03-...', 'provider prefix'),
        ]
        assert marked('the prefix xoxb-') == [('xoxb-', 'provider prefix')]

    @pytest.mark.parametrize(
        'text',
        ['the prefix ghp_ is known', 'the prefix `ghp_` is known', 'the prefix "ghp_" is known', "the prefix 'ghp_' is known"],
    )
    def test_a_bare_prefix_ends_at_whitespace_a_backtick_or_a_quote(self, text: str) -> None:
        assert marked(text) == [('ghp_', 'provider prefix')]

    def test_a_bare_prefix_before_any_other_character_is_not_marked(self) -> None:
        assert marked('the prefix ghp_, is public') == []
        assert marked('the old key ghp_[redacted token 1] expired') == [('[redacted token 1]', 'placeholder')]

    def test_a_prefix_of_a_case_insensitive_shape_is_compared_without_case(self) -> None:
        assert marked('XAPP-... and NPM_...') == [('XAPP-...', 'provider prefix'), ('NPM_...', 'provider prefix')]
        assert marked('GHP_...') == []

    def test_every_prefix_of_the_webhook_shape_is_marked(self) -> None:
        assert ('hooks.slack.com/...', 'provider prefix') in marked('post to hooks.slack.com/...')
        assert ('http://hooks.slack.com/...', 'provider prefix') in marked('post to http://hooks.slack.com/...')
        assert ('https://hooks.slack.com/...', 'provider prefix') in marked('post to https://hooks.slack.com/...')

    def test_a_prefix_with_a_body_or_glued_to_a_word_is_not_marked(self) -> None:
        value = token('github-pat', 13)

        assert marked(f'use {value}') == []
        assert marked('xghp_... and ghp_x') == []

    def test_custom_shapes_bring_their_own_prefixes(self) -> None:
        shape = TokenShape(id='acme', pattern=r'acme_[a-z0-9]{20}', kind='api key', prefixes=('acme_',))

        assert marked('acme_... and ghp_...', Allowlist(token_shapes=[shape])) == [('acme_...', 'provider prefix')]


def test_placeholders_are_marked_in_the_configured_form() -> None:
    assert marked('was [redacted token 1] here') == [('[redacted token 1]', 'placeholder')]
    form = PlaceholderFormat('<<{kind}:{n}>>')

    assert marked('was <<token:1>> here', Allowlist(placeholder=form)) == [('<<token:1>>', 'placeholder')]


WORD_LIKE_PLACEHOLDER = PlaceholderFormat('Redacted{kind}No{n}x')
"""A placeholder form made only of letters and digits, which reads like a capitalized word."""


def reported_behind_placeholders(text: str, form: PlaceholderFormat = DEFAULT_PLACEHOLDER) -> list[str]:
    """Return what the default model step reports when the model flags every run behind a placeholder."""
    redactor = Redactor([veto(widen(tails_behind_placeholders(form)), by=Allowlist(placeholder=form))], placeholder=form)
    return [text[finding.start : finding.end] for finding in redactor.redact_with_findings(text).findings]


def assert_marked_as_in_the_raw_text(template: str) -> str:
    """Assert that the allowlist marks a text with redacted URL passwords as it marks the raw text.

    Args:
        template: The text, with `{p}` where each password stands.

    Returns:
        The text with each password a placeholder.
    """
    text = template.replace('{p}', '[redacted password 1]')
    raw = template.replace('{p}', 'x' * len('[redacted password 1]'))
    placeholders = {offset for start, end, _, _ in DEFAULT_PLACEHOLDER.finditer(text) for offset in range(start, end)}

    assert marked_characters(text) - placeholders == marked_characters(raw)
    return text


class TestUrlBehindARedactedPassword:
    """A URL whose userinfo password is a placeholder is read as the raw URL is."""

    @pytest.mark.parametrize(
        'url',
        [
            'postgresql://deploy:{p}@cache.example.net:15117/v1',
            'https://app:{p}@api.example.com:8443/v1/items?page=2&sort=name#top',
            'redis://:{p}@cache.example.net:6380/0?ssl_cert_reqs=required',
            'mongodb://reader:{p}@db.example.com:27017/orders?replicaSet=rs0#section=2&tab=logs',
        ],
    )
    def test_the_host_port_and_path_are_marked_and_nothing_behind_the_password_is_reported(self, url: str) -> None:
        text = assert_marked_as_in_the_raw_text(f'connect with {url} today')

        assert reported_behind_placeholders(text) == []

    @pytest.mark.parametrize('query', ['', '?heartbeat=30'])
    def test_every_url_of_a_list_is_read_behind_its_password(self, query: str) -> None:
        text = assert_marked_as_in_the_raw_text(
            f'brokers amqp://app:{{p}}@h1.example.com:5672//{query};amqp://app:{{p}}@h2.example.com:5672//'
            ',amqp://h3.example.com:5672// up'
        )

        assert reported_behind_placeholders(text) == []
        assert (';', 'url part') in marked(text)
        assert (',', 'url part') in marked(text)

    @pytest.mark.parametrize(
        ('template', 'behind', 'separator', 'next_url'),
        [
            (
                'brokers amqp://app:{p}@h1.example.com:5672//?heartbeat=30;amqp://h3.example.com:5672// up',
                '@h1.example.com:5672//?heartbeat=30',
                ';',
                'amqp://h3.example.com:5672//',
            ),
            (
                'see https://app:{p}@api.example.com/v1#section=2,https://docs.example.com/guide now',
                '@api.example.com/v1#section=2',
                ',',
                'https://docs.example.com/guide',
            ),
        ],
    )
    def test_a_url_without_a_password_after_the_parameters_of_such_a_url_keeps_its_reading(
        self, template: str, behind: str, separator: str, next_url: str
    ) -> None:
        """Pin that the reading reaches no further than the URLs whose password is a placeholder.

        Behind a placeholder the text reads as no URL, so a query or fragment parameter reads as an
        assignment whose value runs on through the list separator into the next URL. That URL holds
        no placeholder, so it keeps this reading and stays unmarked, and a model finding on it stands.
        """
        text = template.replace('{p}', '[redacted password 1]')

        assert reported_behind_placeholders(text) == [next_url]
        assert (behind, 'url part') in marked(text)
        assert (separator, 'url part') in marked(text)
        assert (next_url, 'url part') in marked(template.replace('{p}', 'x' * len('[redacted password 1]')))

    def test_a_url_that_is_a_connection_string_parameter_value_ends_where_the_next_parameter_starts(self) -> None:
        text = assert_marked_as_in_the_raw_text(
            'Server=db.example.com;Url=postgresql://deploy:{p}@cache.example.net:5432/orders;Timeout=30'
        )

        assert reported_behind_placeholders(text) == [';Timeout=30']
        assert ('@cache.example.net:5432/orders', 'url part') in marked(text)

    def test_a_placeholder_form_that_reads_like_a_word_is_read_the_same(self) -> None:
        text = 'postgresql://deploy:RedactedpasswordNo1x@cache.example.net:15117/v1'

        assert reported_behind_placeholders(text, WORD_LIKE_PLACEHOLDER) == []
        assert ('@cache.example.net:15117/v1', 'url part') in marked(text, Allowlist(placeholder=WORD_LIKE_PLACEHOLDER))

    @pytest.mark.parametrize('name', ['token', 'access_token', 'db_password', 'sig'])
    def test_a_credential_parameter_value_behind_the_url_is_still_reported(self, name: str) -> None:
        value = hex_value(40, 32)
        text = assert_marked_as_in_the_raw_text(
            f'postgresql://deploy:{{p}}@cache.example.net:5432/orders?page=2&{name}={value}#top'
        )

        assert reported_behind_placeholders(text) == [value]

    def test_a_connection_parameter_value_behind_the_url_is_still_reported(self) -> None:
        value = hex_value(41, 64)
        text = assert_marked_as_in_the_raw_text(f'jdbc:sqlserver://app:{{p}}@db.example.com:1433;user=app;accountKey={value}')

        assert reported_behind_placeholders(text) == ['app', value]

    def test_a_value_ends_before_a_spaced_parameter_name_as_in_the_raw_url(self) -> None:
        text = assert_marked_as_in_the_raw_text(
            'Server=db.example.com;Url=postgresql://deploy:{p}@cache.example.net:5432/orders;Initial Catalog=x'
        )

        assert ('@cache.example.net:5432/orders', 'url part') in marked(text)

    def test_nothing_of_a_url_assigned_to_a_secret_name_is_marked(self) -> None:
        text = assert_marked_as_in_the_raw_text('DB_PASSWORD=postgresql://deploy:{p}@cache.example.net:5432/orders')

        assert marked(text) == [('[redacted password 1]', 'placeholder')]

    def test_a_token_in_a_path_segment_behind_the_password_stays_unmarked(self) -> None:
        value = token('github-pat', 42)
        bot = token('telegram-bot-token', 43)

        for template in (
            f'https://app:{{p}}@api.example.com/hooks/{value}/run',
            f'https://app:{{p}}@api.example.org/bot{bot}/getMe',
        ):
            text = assert_marked_as_in_the_raw_text(template)
            secret = value if value in text else bot
            assert reported_behind_placeholders(text) == [secret]

    def test_a_placeholder_in_the_path_ends_the_url_read_behind_the_password(self) -> None:
        text = 'postgresql://deploy:[redacted password 1]@cache.example.net/a:[redacted token 1]@b/c'
        end = text.index('[redacted token 1]')

        assert ('@cache.example.net/a:', 'url part') in marked(text)
        assert not any(offset >= end + len('[redacted token 1]') for offset in marked_characters(text))
        assert reported_behind_placeholders(text) == ['@b/c']

    @pytest.mark.parametrize(
        'text',
        [
            'postgresql://[redacted password 1]:pw@cache.example.net:15117/v1',
            'postgresql://deploy:pw@[redacted password 1]:15117/v1',
            'https://example.com/files:[redacted password 1]@cache.example.net/v1',
            'https://example.com/files/[redacted password 1]@cache.example.net/v1',
            'postgresql://deploy:[redacted password 1]@ops@cache.example.net/v1',
            'ssh deploy:[redacted password 1]@cache.example.net:22/v1',
            'deploy:[redacted password 1]@cache.example.net:22/v1',
            'mail deploy:[redacted password 1]@example.com today',
        ],
    )
    def test_a_placeholder_anywhere_else_marks_nothing_behind_it(self, text: str) -> None:
        end = text.index(']') + 1

        assert not any(offset >= end for offset in marked_characters(text))
        assert reported_behind_placeholders(text) != []


class TestExclusions:
    @pytest.mark.parametrize(
        'template',
        [
            'Token for the staging build: `{value}`',
            'api key {value}',
            'the password is {value}',
            f'{russian.TOKEN.capitalize()} для стенда: `{{value}}`',
            f'Сервисный {russian.KEY} — {{value}}',
            'creds admin:{value}',
        ],
    )
    def test_a_value_after_a_naming_word_is_never_marked(self, template: str) -> None:
        value = hex_value(14)
        text = template.format(value=value)

        assert Keywords().detect(text)
        assert not any(value in marked_value or marked_value in value for marked_value, _ in marked(text))

    @pytest.mark.parametrize(
        'template',
        [
            'NAME_KEY={value}',
            'export T={value}',
            '"build": "{value}"',
            "'build': '{value}'",
            'build_ref: {value}',
            'build := {value}',
            'Commit: {value}',
            'a=b={value}',
        ],
    )
    def test_the_value_of_any_assignment_is_never_marked(self, template: str) -> None:
        value = hex_value(15)

        assert marked(template.format(value=value)) == []

    @pytest.mark.parametrize('template', ['NAME={value}', 'build_ref: {value}', '"commit": "{value}"', 'export T={value}'])
    def test_a_bare_hex_id_or_uuid_assigned_to_a_plain_name_is_never_marked(self, template: str) -> None:
        rng = random.Random(32)
        for value in (synth.make_hex(rng, 32), '-'.join(synth.make_hex(rng, length) for length in (8, 4, 4, 4, 12))):
            assert marked(template.format(value=value)) == [], value

    @pytest.mark.parametrize(
        'value',
        [
            'registry.example.com/team/app@sha256:{hex64}',
            'app@sha256:{hex64}',
            'sha256:{hex64}',
            'sha1:{hex40}',
            'sha512:{hex64}{hex64}',
        ],
    )
    @pytest.mark.parametrize('template', ['image: {value}', 'IMAGE={value}', '"digest": "{value}"'])
    def test_a_prefixed_digest_assigned_to_a_plain_name_is_marked(self, template: str, value: str) -> None:
        rng = random.Random(33)
        digest = value.format(hex64=synth.make_hex(rng, 64), hex40=synth.make_hex(rng, 40))
        text = template.format(value=digest)
        start = text.index(digest)

        assert {kind for _, kind in marked(text)} == {'digest'}
        assert set(range(start, start + len(digest))) <= marked_characters(text)

    @pytest.mark.parametrize('name', ['DB_TOKEN', 'api_key', 'Password', 'SECRET'])
    def test_a_value_assigned_to_a_name_that_names_a_secret_is_never_marked(self, name: str) -> None:
        rng = random.Random(34)
        digest = f'sha256:{synth.make_hex(rng, 64)}'
        url = f'https://example.com/files/{synth.random_string(rng, synth.ALNUM, 64)}'

        for text in (f'{name}={digest}', f'{name}: {digest}', f'{name}={url}', f'{name}: {url}'):
            value = digest if digest in text else url
            start = text.index(value)

            assert marked_characters(text).isdisjoint(range(start, start + len(value))), text

    def test_a_url_assigned_to_a_plain_name_is_judged_part_by_part(self) -> None:
        rng = random.Random(35)
        segment = synth.random_string(rng, synth.ALNUM, 64)
        url = f'https://example.com/files/{segment}'

        assert TokenShapes().detect(segment) == []
        assert marked(f'Docs: {url}') == [(url, 'url part')]
        assert marked(f'DOCS_URL={url}') == [(url, 'url part')]

    def test_the_credentials_of_a_url_assigned_to_a_plain_name_are_never_marked(self) -> None:
        rng = random.Random(36)
        password = synth.make_password(rng, 20)
        placed = synth.make_credential_url(rng, password)
        query = synth.make_query_url(rng, 'token', hex_value(37, 32))
        key = hex_value(38, 64)
        endpoint = f'Endpoint=sb://ns.example.net/;SharedAccessKeyName=root;SharedAccessKey={key}'

        assert unmarked_runs(f'DATABASE={placed.text}') == ['DATABASE=', placed.text[placed.start : placed.end]]
        assert unmarked_runs(f'CALLBACK={query.text}') == ['CALLBACK=', query.text[query.start : query.end]]
        assert ('sb://ns.example.net/', 'url part') in marked(endpoint)
        assert marked_characters(endpoint).isdisjoint(range(endpoint.index(key), len(endpoint)))

    def test_a_digest_after_a_naming_word_is_never_marked(self) -> None:
        rng = random.Random(39)
        digest = f'sha256:{synth.make_hex(rng, 64)}'

        assert Keywords().detect(f'Key: {digest}')
        assert marked(f'Key: {digest}') == []

    def test_a_db_password_assigned_a_url_leaves_the_whole_value_unmarked(self) -> None:
        url = f'https://example.com/reset/{synth.random_string(random.Random(40), synth.ALNUM, 40)}'

        assert marked(f'DB_PASSWORD={url}') == []

    @pytest.mark.parametrize(
        'template',
        [
            'postgres://app:{value}@db.example.com/main',
            'Server=db.example.com;Password={value};',
            'host=db.example.com password={value}',
            'curl -u admin:{value} https://example.com',
            'Authorization: Bearer {value}',
            '-H "Private-Token: {value}"',
        ],
    )
    def test_a_credential_position_is_never_marked(self, template: str) -> None:
        value = hex_value(16)
        text = template.format(value=value)
        start = text.index(value)

        assert marked_characters(text).isdisjoint(range(start, start + len(value)))

    def test_a_token_shape_match_is_never_marked(self) -> None:
        value = token('slack-app-token', 17)

        assert marked(f'`{value}`') == []
        assert unmarked_runs(f'https://example.com/a/{value}') == [value]

    @pytest.mark.parametrize(
        'template',
        [
            'https://example.com/a/{value}[redacted token 1]',
            'https://example.com/a/[redacted token 1]{value}',
            'https://example.com/a/{value};Data [redacted token 1]',
            'https://example.com/a/{value};Initial Catalog [redacted token 1]=x',
        ],
    )
    @pytest.mark.parametrize('shape_id', ['github-pat', 'slack-bot-token', 'stripe-access-token', 'npm-access-token'])
    def test_a_token_shape_match_in_a_closed_token_is_never_marked(self, template: str, shape_id: str) -> None:
        value = token(shape_id, 31)
        text = template.format(value=value)
        start = text.index(value)

        assert TokenShapes().detect(text) == []
        assert marked_characters(text).isdisjoint(range(start, start + len(value))), text

    def test_a_credential_position_anchored_in_a_cut_token_stays_excluded(self) -> None:
        value = hex_value(18)
        text = f'[redacted token 1]Authorization: Bearer {value}'
        start = text.index(value)

        assert AuthHeaders().detect(text) == []
        assert UrlCredentials().detect(text) == []
        assert marked_characters(text).isdisjoint(range(start, start + len(value)))

    def test_a_naming_word_glued_to_a_placeholder_still_excludes_its_value(self) -> None:
        value = hex_value(19)
        text = f'[redacted token 1]token `{value}`'

        assert Keywords().detect(text) == []
        assert marked(text) == [('[redacted token 1]', 'placeholder')]

    @pytest.mark.parametrize(
        'template',
        ['the password is [redacted token 1]{value}', 'DB_PASSWORD=[redacted token 1]{value}'],
    )
    def test_a_hex_id_glued_behind_the_placeholder_in_the_value_slot_is_marked(self, template: str) -> None:
        value = hex_value(41)
        text = template.format(value=value)

        assert (value, 'hex id') in marked(text)

    def test_a_naming_word_inside_a_placeholder_anchors_nothing(self) -> None:
        value = hex_value(30)
        text = f'[redacted password 1] `{value}`'

        assert (value, 'hex id') in marked(text)

    @pytest.mark.parametrize(
        'template',
        [
            'the password is {value}[redacted token 1]',
            'password: {value}[redacted token 1] rotated',
            'api key {value}[redacted token 1]',
            'creds admin:{value}[redacted token 1]',
            'the password is {value};Data [redacted token 1]=x',
            'password: {value};Initial Catalog [redacted token 1]',
            'api key {value};User [redacted token 1] ID=app',
        ],
    )
    @pytest.mark.parametrize('seed', range(6))
    def test_a_value_after_a_naming_word_in_a_closed_token_is_never_marked(self, template: str, seed: int) -> None:
        rng = random.Random(seed)
        values = (
            synth.make_hex(rng, rng.choice([32, 40, 64])),
            '-'.join(synth.make_hex(rng, length) for length in (8, 4, 4, 4, 12)),
            synth.make_password(rng, 20, alphabet=synth.ALNUM + '!#$%*+=^~'),
        )
        for value in values:
            text = template.format(value=value)
            start = text.index(value)

            assert Keywords().detect(text) == []
            assert marked_characters(text).isdisjoint(range(start, start + len(value))), text

    @pytest.mark.parametrize(
        'template',
        [
            '[note]: {value}',
            '[1]: {value}',
            '   [setup guide]:\t{value} "The setup guide"',
            '[redacted password 1]: {value}',
            'See the links below.\r\n[note]: {value}\r\n',
        ],
    )
    @pytest.mark.parametrize('mark', ['.', '/', '#'])
    def test_a_reference_definition_target_the_entropy_rule_reports_is_never_marked(self, template: str, mark: str) -> None:
        rng = random.Random(42)
        value = synth.random_string(rng, synth.ALNUM, 20) + mark + synth.random_string(rng, synth.ALNUM, 20)
        text = template.format(value=value)
        start = text.index(value)

        assert [(span.start, span.end) for span in Entropy().detect(text)] == [(start, start + len(value))]
        assert marked_characters(text).isdisjoint(range(start, start + len(value)))

    def test_a_reference_definition_target_the_entropy_rule_leaves_alone_is_still_marked(self) -> None:
        path = 'docs/guides/getting-started/installation-on-windows.md'
        text = f'[guide]: {path}'

        assert len(path) >= Entropy().min_length
        assert Entropy().detect(text) == []
        assert marked(text) == [(path, 'link target')]

    def test_only_the_mark_after_a_reference_definition_target_the_entropy_rule_reports_stays_marked(self) -> None:
        rng = random.Random(43)
        value = f'{synth.random_string(rng, synth.ALNUM, 20)}/{synth.random_string(rng, synth.ALNUM, 20)}'

        assert marked(f'[note]: {value}.') == [('.', 'link target')]

    def test_a_header_name_the_entropy_rule_reports_is_never_marked(self) -> None:
        name = f'X-{synth.random_string(random.Random(44), synth.ALNUM, 40)}'
        text = f'send `{name}` with it'

        assert [text[span.start : span.end] for span in Entropy().detect(text)] == [name]
        assert marked(text) == []
        assert marked('send `X-Request-Id` with it') == [('X-Request-Id', 'header name')]

    def test_a_hex_id_in_braces_is_marked_unless_the_entropy_rule_reports_it(self) -> None:
        texts = [f'commit {{{hex_value(seed, 32)}}} landed' for seed in range(200)]
        reported = [text for text in texts if Entropy().detect(text)]

        assert 0 < len(reported) < len(texts)
        for text in texts:
            hex_id = set(range(text.index('{') + 1, text.index('}')))

            assert marked_characters(text) == (set() if text in reported else hex_id), text

    def test_a_target_of_the_shortest_length_the_entropy_rule_scores_is_never_marked(self) -> None:
        stage = Entropy()
        rng = random.Random(45)
        value = f'{synth.random_string(rng, synth.ALNUM, 15)}/{synth.random_string(rng, synth.ALNUM, stage.min_length - 16)}'
        text = f'[note]: {value}'

        assert len(value) == stage.min_length
        assert [(span.start, span.end) for span in stage.detect(text)] == [(text.index(value), len(text))]
        assert marked(text) == []
        assert marked(text[:-1]) == [(value[:-1], 'link target')]

    def test_the_entropy_rule_reads_the_placeholder_form_of_the_allowlist(self) -> None:
        rng = random.Random(46)
        value = f'{synth.random_string(rng, synth.ALNUM, 20)}/{synth.random_string(rng, synth.ALNUM, 20)}'
        text = f'[note]: {value}RedactedtokenNo1x'
        start = text.index(value)

        assert Entropy().detect(text)
        assert marked(text) == []
        assert Entropy(placeholder=WORD_LIKE_PLACEHOLDER).detect(text) == []
        assert set(range(start, len(text))) <= marked_characters(text, Allowlist(placeholder=WORD_LIKE_PLACEHOLDER))

    def test_the_entropy_rule_reads_the_naming_words_of_the_allowlist(self) -> None:
        words = NamingWords.builtin().merged(
            NamingWords(kinds={'password': ['kennwort']}, identifiers={'password': ['kennwort']})
        )
        rng = random.Random(47)
        value = f'{synth.random_string(rng, synth.ALNUM, 10)}/{synth.random_string(rng, synth.ALNUM, 10)}'
        name = 'DB_KENNWORT='
        text = f'[note]: {name}{value}'

        assert [text[span.start : span.end] for span in Entropy().detect(text)] == [name + value]
        assert [text[span.start : span.end] for span in Entropy(naming_words=words).detect(text)] == [value]
        assert marked(text) == []
        assert marked(text, Allowlist(naming_words=words)) == [(name, 'link target')]

    def test_custom_naming_words_are_excluded_too(self) -> None:
        words = NamingWords.builtin().merged(
            NamingWords(kinds={'password': ['kennwort']}, identifiers={'password': ['kennwort']})
        )
        custom = Allowlist(naming_words=words)
        value = hex_value(20)
        prose = f'Kennwort `{value}`'
        query = f'https://example.com/login?kennwort={value}'

        assert (value, 'hex id') in marked(prose)
        assert marked(prose, custom) == []
        assert unmarked_runs(query) == []
        assert unmarked_runs(query, custom) == [value]


def test_nothing_any_built_in_rule_reports_is_marked() -> None:
    rng = random.Random(21)
    pieces = [
        f'Token for X: `{synth.make_hex(rng, 40)}`',
        synth.make_credential_url(rng, synth.make_password(rng, 16)).text,
        synth.make_query_url(rng, 'token', synth.make_hex(rng, 32)).text,
        f'Server=db.example.com;Password={synth.make_hex(rng, 32)};',
        f'curl -u admin:{synth.make_hex(rng, 32)} https://example.com',
        f'Authorization: Bearer {synth.make_hex(rng, 64)}',
        f'API_KEY={synth.make_hex(rng, 32)}',
        f'https://api.example.org/bot{synth.make_token(SHAPES["telegram-bot-token"], rng)}/getMe',
        synth.make_pem_block(rng, size=48),
        synth.make_token(SHAPES['github-pat'], rng),
        synth.make_password(rng, 40),
    ]
    text = '\n'.join(pieces)
    reported = {offset for stage in default_rules() for span in stage.detect(text) for offset in range(span.start, span.end)}

    assert len(reported) > 300
    assert marked_characters(text).isdisjoint(reported)

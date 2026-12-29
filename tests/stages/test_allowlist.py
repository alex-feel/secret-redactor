"""Tests of the stage that marks harmless shapes for a veto: the classes it marks."""

import random
import re

import pytest

from benchmark import synth
from secret_redactor import Kind
from secret_redactor import PlaceholderFormat
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor.stages import Allowlist
from secret_redactor.stages import Entropy
from secret_redactor.stages import TokenShape
from secret_redactor.stages import _allowlist_regions
from secret_redactor.stages import allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.stages.allowlist_marks import ALLOWLIST
from tests.stages.allowlist_marks import hex_value
from tests.stages.allowlist_marks import marked
from tests.stages.allowlist_marks import marked_characters
from tests.stages.allowlist_marks import token
from tests.stages.allowlist_marks import unmarked_runs
from tests.stages.code_values import HEX_40
from tests.stages.code_values import UUID
from tests.stages.pattern_lint import lint_violations

CLOSER_AND_MARK_FRAMES = (
    'fixed in ({}). done',
    'see ({}). done',
    '(see {}). done',
    'it is here {}). done',
    '(It is in {}.) done',
    'see {}], done',
    'see ({}).',
    'it is here {}).',
)
"""Sentences that put one closer and one sentence mark after a value, in either order, with or without its opener."""


def bot_command(rng: random.Random, *, command_length: int, name_length: int) -> str:
    """Build a chat command addressed to a bot from generated characters.

    Returns:
        A command of word characters and a name that starts with a letter and ends in `bot`, as in
        `/command@NameBot`.
    """
    command = synth.random_string(rng, synth.WORD, command_length)
    name = rng.choice(synth.LETTERS) + synth.random_string(rng, synth.ALNUM, name_length - 4) + 'bot'
    return f'/{command}@{name}'


def test_every_allowlist_pattern_passes_the_shape_lint() -> None:
    patterns = [
        value for module in (allowlist, _allowlist_regions) for value in vars(module).values() if isinstance(value, re.Pattern)
    ]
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

    def test_a_credential_query_value_that_stands_in_for_nothing_is_never_marked(self) -> None:
        secret = hex_value(4, 32)

        for name in ('token', 'access_token', 'db_password', 'clientSecret', 'API_KEY', 'sig'):
            assert unmarked_runs(f'https://example.com/cb?page=2&{name}={secret}&sort=asc') == [secret], name
            assert unmarked_runs(f'https://example.com/cb#state=1&{name}={secret}') == [secret], name

    @pytest.mark.parametrize(
        'text',
        [
            'https://maps.example.com/api/geocode/json?address=Main+St&key=MAPS_API_KEY',
            'https://api.example.com/v1/items?api_key=API_KEY_HERE&page=2',
            'https://example.com/cb#access_token=REPLACE_ME&state=x',
            'https://example.com/x?password=MY_PASS',
            'https://example.com/x?signature=SIGNATURE_VALUE',
            'https://example.com/x?key=A_B',
            'https://example.com/x?key=AB_CD_EF_GH_IJ_KL_MN_OP_QR',
            'redis://:CACHE_PASSWORD@cache.example.com:6379',
            'postgresql://app:DB_PASSWORD@db.example.com:5432/orders',
            'https://user:API_KEY_HERE@example.com/x?token=MY_TOKEN',
            'https://maps.example.com/api/geocode/json?address=Main+St&key=YOUR_API_KEY',
            'redis://:YOUR_PASSWORD@cache.example.com:6379',
        ],
    )
    def test_a_capitals_stand_in_in_a_url_credential_position_is_marked_with_its_url(self, text: str) -> None:
        assert unmarked_runs(text) == []

    @pytest.mark.parametrize(
        'text',
        [
            'https://example.com/cb#access_token=REPLACE_ME&state=x',
            'https://example.com/x?key=A_B',
            'redis://:CACHE_PASSWORD@cache.example.com:6379',
            'postgresql://app:DB_PASSWORD@db.example.com:5432/orders',
            'https://user:API_KEY_HERE@example.com/x?token=MY_TOKEN',
        ],
    )
    def test_a_url_with_a_capitals_stand_in_is_one_url_part(self, text: str) -> None:
        assert marked(text) == [(text, 'url part')]

    @pytest.mark.parametrize(
        ('text', 'expected'),
        [
            ('https://example.com/x?key=API_KEY_2', ['API_KEY_2']),
            ('https://example.com/x?key=TOKEN', ['TOKEN']),
            ('https://example.com/x?key=API_KEY_HERE.', ['API_KEY_HERE.']),
            ('https://example.com/a?x=1;password=DB_PASSWORD', ['DB_PASSWORD']),
            ('redis://cache.example.net:6380;password=DB_PASSWORD', ['DB_PASSWORD']),
            ('https://example.com/x?db_password=DB_PASS_HERE', ['DB_PASS_HERE']),
            (
                'API_URL_SECRET=https://example.com/x?key=API_KEY_HERE',
                ['API_URL_SECRET=https://example.com/x?key=API_KEY_HERE'],
            ),
        ],
    )
    def test_a_capitals_value_the_rule_still_reads_or_another_exclusion_cuts_stays_unmarked(
        self, text: str, expected: list[str]
    ) -> None:
        assert unmarked_runs(text) == expected

    @pytest.mark.parametrize(
        'text', ['Server=db.example.com;Password=DB_PASSWORD;', 'curl -u admin:DB_PASSWORD https://example.com']
    )
    def test_a_capitals_value_in_another_credential_position_stays_unmarked(self, text: str) -> None:
        start = text.index('DB_PASSWORD')

        assert marked_characters(text).isdisjoint(range(start, start + len('DB_PASSWORD')))

    @pytest.mark.parametrize(
        'frame', ['https://user:{}@example.com/x', 'https://example.com/x?key={}', 'https://example.com/cb#token={}']
    )
    def test_a_capitals_stand_in_that_is_also_filler_is_a_url_part(self, frame: str) -> None:
        text = frame.format('KEY_' + 'A' * 16)

        assert marked(text) == [(text, 'url part')]

    def test_a_stand_in_ending_a_url_inside_a_command_substitution_stays_unmarked(self) -> None:
        url = 'https://auth.example.com/token?key=MAPS_API_KEY'

        assert marked(f'echo $(curl -s {url})') == [('https://auth.example.com/token?key=', 'url part')]
        assert marked(f'echo $(curl -s "{url}")') == [(url, 'url part')]

    def test_connection_parameters_of_a_url_leave_their_values_unmarked(self) -> None:
        secret = hex_value(5, 64)

        assert unmarked_runs(f'jdbc:sqlserver://db.example.com:1433;user=app;accountKey={secret}') == ['app', secret]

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

    @pytest.mark.parametrize('mark', ['.', ',', ';', ':', '!', '?'])
    @pytest.mark.parametrize(('opener', 'closer'), [('(', ')'), ('[', ']'), ('<', '>'), ('{', '}')])
    def test_a_bracketed_hex_id_before_a_sentence_mark_is_marked(self, opener: str, closer: str, mark: str) -> None:
        value = hex_value(40, 40)

        for text in (f'fixed in {opener}{value}{closer}{mark} done', f'fixed in {opener}{value}{closer}{mark}'):
            assert marked(text) == [(value, 'hex id')], text

    @pytest.mark.parametrize('length', [32, 40, 64])
    @pytest.mark.parametrize('frame', CLOSER_AND_MARK_FRAMES)
    def test_a_hex_id_before_a_closer_and_a_mark_is_marked_alone(self, frame: str, length: int) -> None:
        value = hex_value(length, length)

        assert marked(frame.format(value)) == [(value, 'hex id')]

    @pytest.mark.parametrize('frame', CLOSER_AND_MARK_FRAMES)
    def test_a_digest_uuid_or_package_file_before_a_closer_and_a_mark_is_marked_alone(self, frame: str) -> None:
        hex64 = hex_value(10, 64)
        for value, kind in (
            (f'sha256:{hex64}', 'digest'),
            (f'app@sha256:{hex64}', 'digest'),
            ('123e4567-e89b-42d3-a456-426614174000', 'uuid'),
            ('fastgrid-1.2.0-py3-none-any.whl', 'package file'),
        ):
            assert marked(frame.format(value)) == [(value, kind)], value

    def test_a_hex_id_followed_by_a_closer_it_has_no_opener_for_and_a_mark_is_marked(self) -> None:
        value = hex_value(40, 40)

        for text in (f'fixed in {value}). done', f'fixed in ({value}]. done'):
            assert marked(text) == [(value, 'hex id')], text

    def test_a_hex_id_whose_tail_a_closing_quote_or_backtick_ends_is_not_marked(self) -> None:
        value = hex_value(40, 40)

        assert marked(f'see "({value})." now') == []
        assert marked(f'see `{value}.` now') == []
        assert marked(f'see ({value}). now') == [(value, 'hex id')]

    def test_a_hex_id_followed_by_two_closers_is_not_marked(self) -> None:
        value = hex_value(40, 40)

        assert marked(f'fixed in ({value})). done') == []

    def test_a_hex_id_followed_by_two_marks_is_not_marked(self) -> None:
        value = hex_value(40, 40)

        assert marked(f'fixed in {value}., done') == []

    def test_a_hex_id_followed_by_a_closer_and_a_mark_glued_to_more_text_is_not_marked(self) -> None:
        value = hex_value(40, 40)

        assert marked(f'fixed in {value}).x done') == []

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

    @pytest.mark.parametrize(
        ('text', 'command'),
        [
            ('/stop@ExampleHelperBot', '/stop@ExampleHelperBot'),
            ('(/stop@ExampleHelperBot).', '/stop@ExampleHelperBot'),
            ('/start@ab_cd_bot', '/start@ab_cd_bot'),
            ('please /stop@ExampleHelperBot now', '/stop@ExampleHelperBot'),
            ('/stop@ExampleHelperBot](notes', '/stop@ExampleHelperBot'),
            ('/a@Abbot', '/a@Abbot'),
            (
                '/export_quarterly_report_to_sheet@ExampleQuarterlyReportsHelperBot',
                '/export_quarterly_report_to_sheet@ExampleQuarterlyReportsHelperBot',
            ),
        ],
    )
    def test_a_chat_command_addressed_to_a_bot_is_marked_with_its_name(self, text: str, command: str) -> None:
        assert marked(text) == [(command, 'bot command')]

    @pytest.mark.parametrize(
        'text',
        [
            'deploy@buildbot',
            '/home/deploy@buildbot',
            '/stop@ExampleHelper',
            '/stop@abot',
            '/stop:pw@ExampleBot',
            '/go@4abcbot',
            f'/{"a" * 33}@ExampleHelperBot',
            f'/stop@{"A" * 30}bot',
        ],
    )
    def test_a_token_outside_the_bot_command_grammar_is_not_marked(self, text: str) -> None:
        assert marked(text) == []

    def test_a_bot_command_inside_a_url_is_marked_as_a_url_part(self) -> None:
        url = 'https://example.com/stop@ExampleHelperBot'

        assert marked(url) == [(url, 'url part')]

    def test_a_bot_command_that_entropy_reports_stays_unmarked(self) -> None:
        text = bot_command(random.Random(30), command_length=6, name_length=28)

        assert [text[span.start : span.end] for span in Entropy().detect(text)] == [text]
        assert marked(text) == []

    @pytest.mark.parametrize('frame', ['password: {}', 'BOT_SECRET = {}'])
    def test_a_bot_command_in_a_secret_position_is_not_marked(self, frame: str) -> None:
        text = frame.format(bot_command(random.Random(31), command_length=4, name_length=8))

        assert Entropy().detect(text) == []
        assert marked(text) == []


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

    @pytest.mark.parametrize(
        ('text', 'expected'),
        [
            ('see (ghp_...)', 'ghp_...'),
            ('see [ghp_...]', 'ghp_...'),
            ('see {ghp_...}', 'ghp_...'),
            ('see <ghp_...>', 'ghp_...'),
            ('tokens look like (ghp_ ...)', 'ghp_'),
            ('see x(ghp_...)', 'ghp_...'),
        ],
    )
    def test_a_bare_prefix_right_after_an_opening_bracket_is_marked(self, text: str, expected: str) -> None:
        assert marked(text) == [(expected, 'provider prefix')]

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
        assert ('hooks.slack-gov.com/...', 'provider prefix') in marked('post to hooks.slack-gov.com/...')
        assert ('https://hooks.slack-gov.com/...', 'provider prefix') in marked('post to https://hooks.slack-gov.com/...')

    def test_a_prefix_with_a_body_or_glued_to_a_word_is_not_marked(self) -> None:
        value = token('github-pat', 13)

        assert marked(f'use {value}') == []
        assert marked('xghp_... and ghp_x') == []

    def test_custom_shapes_bring_their_own_prefixes(self) -> None:
        shape = TokenShape(id='acme', pattern=r'acme_[a-z0-9]{20}', kind='api key', prefixes=('acme_',))

        assert marked('acme_... and ghp_...', Allowlist(token_shapes=[shape])) == [('acme_...', 'provider prefix')]

    @pytest.mark.parametrize(
        'text',
        [
            'API tokens start with `acme_live_`, so search the logs for that prefix.',
            'API tokens start with "acme_live_" here',
            'API tokens start with acme_live_ here',
        ],
    )
    def test_a_long_prefix_after_a_naming_word_is_a_name_and_is_marked(self, text: str) -> None:
        shape = TokenShape(id='acme', pattern=r'acme_live_[a-z0-9]{20}', kind='api key', prefixes=('acme_live_',))

        assert marked(text, Allowlist(token_shapes=[shape])) == [('acme_live_', 'provider prefix')]


@pytest.mark.parametrize('text', ['SECRET_KEY = settings.SECRET_KEY,', 'token: process.env.TOKEN;'])
def test_a_name_before_a_code_mark_under_a_secret_name_gets_no_mark(text: str) -> None:
    assert marked(text) == []


def test_a_url_user_that_is_an_underscored_name_stays_unmarked() -> None:
    assert marked('clone https://_deploy_@db.example.com/app first') == [
        ('https://', 'url part'),
        ('@db.example.com/app', 'url part'),
    ]


def test_placeholders_are_marked_in_the_configured_form() -> None:
    assert marked('was [redacted token 1] here') == [('[redacted token 1]', 'placeholder')]
    form = PlaceholderFormat('<<{kind}:{n}>>')

    assert marked('was <<token:1>> here', Allowlist(placeholder=form)) == [('<<token:1>>', 'placeholder')]


def vetoed_backticked_value(text: str) -> str:
    """Return the text after a model that reports the backticked value as a token goes through a veto."""
    start = text.index('`') + 1
    inner = text[start : text.index('`', start)]
    return Redactor([veto(FakeStage('model', values={inner: Kind.TOKEN}), by=Allowlist())]).redact(text)


@pytest.mark.parametrize(
    'text',
    ['the owner of the token, `partition = 3 AND NOT enabled` (WS).', 'token `lookup(' + HEX_40 + ')`'],
)
def test_a_model_finding_on_a_query_clause_or_a_code_call_without_a_harmless_shape_stands_whole(text: str) -> None:
    start = text.index('`')

    assert marked(text) == []
    assert vetoed_backticked_value(text) == text[: start + 1] + '[redacted token 1]' + text[text.index('`', start + 1) :]


def test_a_uuid_inside_a_query_clause_after_a_naming_word_is_marked_and_cut_out_of_a_model_finding() -> None:
    text = "token `WHERE id IN ('" + UUID + "')`"

    assert marked(text) == [(UUID, 'uuid')]
    assert vetoed_backticked_value(text) == 'token `[redacted token 1]' + UUID + "')`"


def test_a_count_inside_a_query_clause_after_a_naming_word_is_marked_and_cut_out_of_a_model_finding() -> None:
    text = 'token: `used = 37 of 90 AND ok`'

    assert marked(text) == [('37 of 90', 'count')]
    assert vetoed_backticked_value(text) == 'token: `[redacted token 1]37 of 90[redacted token 2]`'


def test_a_count_inside_a_start_tag_after_a_naming_word_is_marked_and_cut_out_of_a_model_finding() -> None:
    text = '| Token | <span title="used 37 of 90 today">x</span> |'
    model = FakeStage('model', values={'used 37 of 90 today': Kind.TOKEN})

    assert marked(text) == [('37 of 90', 'count')]
    assert (
        Redactor([veto(model, by=Allowlist())]).redact(text)
        == '| Token | <span title="[redacted token 1]37 of 90[redacted token 2]">x</span> |'
    )


def test_a_count_inside_a_value_read_after_a_passed_start_tag_is_kept_unmarked() -> None:
    text = 'token <div class="container"> see `used 37 of 90 today` </div>'

    assert marked(text) == []
    assert vetoed_backticked_value(text) == 'token <div class="container"> see `[redacted token 1]` </div>'


def test_a_url_inside_a_style_value_after_a_naming_word_is_not_marked() -> None:
    text = '| Token | <span style="background: url(https://example.com/a.png)">x</span> |'
    model = FakeStage('model', values={'background: url(https://example.com/a.png)': Kind.TOKEN})

    assert marked(text) == []
    assert Redactor([veto(model, by=Allowlist())]).redact(text) == '| Token | <span style="[redacted token 1]">x</span> |'


def test_a_uuid_or_a_hex_id_after_a_vendor_scheme_word_is_no_harmless_mark() -> None:
    hex_id = synth.make_hex(random.Random(22), 40)

    assert marked(f'Authorization: Splunk {UUID}') == [('Splunk ', 'scheme word')]
    assert marked(f'Authorization: GenieKey {hex_id}') == [('GenieKey ', 'scheme word')]


@pytest.mark.parametrize(
    'text',
    [
        f'Authorization: SplunkHEC {UUID}',
        'Authorization: Splunk 00000000-0000-0000-0000-000000000000',
        f'proxy_set_header Authorization "Splunk {UUID}";',
    ],
)
def test_a_uuid_outside_a_vendor_scheme_position_is_still_marked(text: str) -> None:
    assert [kind for _, kind in marked(text)] == ['uuid']


def test_a_model_finding_after_a_vendor_scheme_word_stands_under_the_veto() -> None:
    redactor = Redactor([veto(FakeStage('model', values={UUID: Kind.TOKEN}), by=Allowlist())])

    assert redactor.redact(f'Authorization: Splunk {UUID}') == 'Authorization: Splunk [redacted token 1]'

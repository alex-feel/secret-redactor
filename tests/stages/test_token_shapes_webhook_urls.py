"""Tests of the webhook URL shapes and of the `body` group that marks the generated part of a match."""

import random
import re

import pytest

from benchmark import synth
from secret_redactor.stages import TokenShape
from secret_redactor.stages import TokenShapes
from secret_redactor.stages import builtin_token_shapes
from tests.stages.webhook_urls import DISCORD_HOSTS
from tests.stages.webhook_urls import SLACK_CHANNEL
from tests.stages.webhook_urls import SLACK_HOSTS
from tests.stages.webhook_urls import SLACK_SAMPLE_LAST
from tests.stages.webhook_urls import SLACK_TEAM
from tests.stages.webhook_urls import alnum
from tests.stages.webhook_urls import discord_token
from tests.stages.webhook_urls import discord_url
from tests.stages.webhook_urls import slack_sample
from tests.stages.webhook_urls import slack_url
from tests.stages.webhook_urls import snowflake

STAGE = TokenShapes()
SLACK_WITHOUT_BODY = re.compile(
    r'(?:https?://)?hooks\.slack(?:-gov)?\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{43,56}', re.ASCII
)
"""The Slack webhook URL pattern without the `body` lookaheads, whose spans the shape must keep."""
SLACK = next(shape for shape in builtin_token_shapes() if shape.id == 'slack-webhook-url')
TOKEN = discord_token(1)
URL = discord_url(TOKEN)
MIXED_TOKEN = TOKEN[:10] + '_' + TOKEN[11:30] + '-' + TOKEN[31:]
DASH_END_TOKEN = TOKEN[:-1] + '-'


def spans(text: str) -> list[tuple[int, int, str]]:
    return sorted((span.start, span.end, span.kind) for span in STAGE.detect(text))


def whole(text: str, url: str) -> list[tuple[int, int, str]]:
    start = text.index(url)
    return [(start, start + len(url), 'token')]


@pytest.mark.parametrize(
    'url',
    [
        *(discord_url(TOKEN, host=host) for host in DISCORD_HOSTS),
        discord_url(TOKEN, scheme='http://'),
        discord_url(TOKEN, version='/v9'),
        discord_url(TOKEN, version='/v10'),
        *(discord_url(TOKEN, webhook_id=snowflake(digits, digits)) for digits in (17, 18, 19, 20)),
        discord_url(MIXED_TOKEN),
        discord_url(DASH_END_TOKEN),
    ],
)
def test_a_discord_webhook_url_is_one_token_span(url: str) -> None:
    text = f'post to {url} please'

    assert spans(text) == whole(text, url)


@pytest.mark.parametrize(
    'template',
    [
        'Post the alerts to {} please.',
        'DISCORD_WEBHOOK_URL={}',
        '{{"webhook": "{}"}}',
        'Use `{}` for alerts.',
        'The hook is {}.',
        'The hook is {}, which posts alerts.',
    ],
)
def test_a_discord_webhook_url_is_found_wherever_it_stands(template: str) -> None:
    text = template.format(URL)

    assert spans(text) == whole(text, URL)


@pytest.mark.parametrize(
    'suffix', ['/slack', '/github', '/messages/' + snowflake(3, 19), '?wait=true', '?thread_id=' + snowflake(4, 19)]
)
def test_what_follows_the_token_stays_outside_the_span(suffix: str) -> None:
    text = f'curl -X POST {URL}{suffix} -d @alert.json'

    assert spans(text) == whole(text, URL)


@pytest.mark.parametrize(
    'url',
    [
        URL.removeprefix('https://'),
        URL.removeprefix('https:'),
        discord_url(TOKEN, webhook_id=snowflake(16, 16)),
        discord_url(TOKEN, webhook_id=snowflake(21, 21)),
        discord_url(discord_token(2, 67)),
        discord_url(discord_token(2, 69)),
        discord_url(discord_token(2, 64)),
        discord_url(discord_token(2, 214)),
        URL + '-',
        URL + '_',
        discord_url(TOKEN, host='example-discord.com'),
        discord_url(TOKEN, host='www.discord.com'),
        discord_url(TOKEN, host='Discord.com'),
        discord_url(TOKEN, scheme='HTTPS://'),
        discord_url(TOKEN, host='discord.com:443'),
        discord_url(TOKEN, version='/v100'),
        'https://discord.com/api/webhooks/WEBHOOK_ID/WEBHOOK_TOKEN',
        'https://discord.com/api/webhooks/<id>/<token>',
        'https://discord.com/api/webhooks/{webhook.id}/{webhook.token}',
    ],
)
def test_a_url_off_the_discord_webhook_form_holds_no_token_span(url: str) -> None:
    assert spans(f'post to {url} please') == []


@pytest.mark.parametrize(
    'token',
    [
        'A' * 68,
        'x' * 68,
        'xX' * 34,
        '0' * 68,
        'webhook_token_' + 'x' * 54,
        'your_webhook_token_' + '0' * 49,
        'your_own_webhook_token_' + '0' * 45,
    ],
)
def test_a_discord_webhook_url_whose_token_stands_in_is_not_reported(token: str) -> None:
    text = f'post to {discord_url(token)} please'

    assert STAGE.matches(text) == []
    assert spans(text) == []


@pytest.mark.parametrize('token', ['my_own_webhook_token_' + '0' * 47, '-' * 68, '_' * 68, 'ab' * 34])
def test_a_discord_webhook_url_whose_token_is_no_stand_in_is_reported(token: str) -> None:
    url = discord_url(token)
    text = f'post to {url} please'

    assert spans(text) == whole(text, url)


def made_up(pattern: str) -> TokenShapes:
    return TokenShapes([TokenShape('zq9-test-token', pattern, 'token', prefixes=('zq9-',))])


SEEDED_BODY = synth.random_string(random.Random(5), 'abcdefghijklmnopqrstuvwxyz0123456789', 16)


def made_up_spans(stage: TokenShapes, text: str) -> list[tuple[int, int]]:
    return [(span.start, span.end) for span in stage.matches(text)]


def test_a_shape_drops_a_match_whose_body_group_stands_in() -> None:
    stage = made_up(r'zq9-[0-9]{4}-(?P<body>[a-z0-9]{16})')

    assert made_up_spans(stage, 'id zq9-1234-' + '0' * 16 + ' end') == []
    assert made_up_spans(stage, f'id zq9-1234-{SEEDED_BODY} end') == [(3, 28)]


def test_an_unnamed_group_drops_nothing() -> None:
    stage = made_up(r'zq9-[0-9]{4}-([a-z0-9]{16})')

    assert made_up_spans(stage, 'id zq9-1234-' + '0' * 16 + ' end') == [(3, 28)]
    assert made_up_spans(stage, f'id zq9-1234-{SEEDED_BODY} end') == [(3, 28)]


def test_a_body_group_that_takes_no_part_leaves_the_match_reported() -> None:
    stage = made_up(r'zq9-[0-9]{4}(?:-(?P<body>[a-z0-9]{16}))?')

    assert made_up_spans(stage, 'id zq9-1234 end') == [(3, 11)]
    assert made_up_spans(stage, 'id zq9-1234-' + '0' * 16 + ' end') == []


def test_a_body_group_that_matches_no_character_leaves_the_match_reported() -> None:
    stage = made_up(r'zq9-[0-9]{4}-(?P<body>[a-z0-9]*)')

    assert made_up_spans(stage, 'id zq9-1234- end') == [(3, 12)]
    assert made_up_spans(stage, 'id zq9-1234-' + '0' * 16 + ' end') == []


SLACK_LEFT = [
    slack_sample(),
    slack_sample(scheme='http://'),
    slack_sample(scheme=''),
    slack_sample(path_word='workflows'),
    slack_sample(path_word='triggers'),
    slack_url(SLACK_TEAM, SLACK_CHANNEL, 'x' * 24),
    slack_url(SLACK_TEAM, SLACK_CHANNEL, 'xX' * 12),
    slack_url(alnum(11, 15), alnum(12, 15), 'x' * 16),
    slack_url(alnum(13, 11), alnum(14, 11), 'X' * 24),
    slack_url('x' * 44),
    slack_url(SLACK_TEAM, SLACK_CHANNEL, '0' * 24),
    slack_url(SLACK_TEAM, SLACK_CHANNEL, 'A' * 24),
    slack_url(alnum(15, 13), alnum(16, 13), '7' * 16),
    slack_url(alnum(17, 9), alnum(18, 9), alnum(19, 15), 'x' * 16),
]


@pytest.mark.parametrize('url', SLACK_LEFT)
def test_a_slack_webhook_url_whose_last_part_stands_in_is_not_reported(url: str) -> None:
    text = f'post to {url} please'

    assert SLACK_WITHOUT_BODY.search(text) is not None
    assert STAGE.matches(text) == []
    assert spans(text) == []


SLACK_REPORTED = [
    slack_url(alnum(20, 9), alnum(21, 9), alnum(22, 24)),
    slack_url(SLACK_TEAM, SLACK_CHANNEL, alnum(23, 24)),
    slack_url(SLACK_TEAM, SLACK_CHANNEL, 'X' * 23 + 'a'),
    slack_url(alnum(24, 14), alnum(25, 14), 'Q' * 15),
    slack_url(alnum(26, 15), alnum(27, 15), alnum(28, 4), 'example'),
    slack_url(alnum(29, 15), alnum(30, 15), 'x' * 12),
    slack_url(alnum(31, 15), alnum(32, 15), 'x' * 15),
    slack_url(alnum(33, 16), alnum(34, 9), 'x' * 16),
    slack_url(alnum(35, 9), alnum(36, 9), alnum(37, 16), 'x' * 16),
    slack_url(alnum(38, 9), alnum(39, 9), alnum(40, 24), 'true'),
    slack_url(alnum(38, 9), alnum(39, 9), alnum(40, 24), 'xxx'),
    slack_sample() + '/true',
    slack_sample() + '/',
    slack_sample() + '/' + 'x' * 20,
    slack_url(alnum(41, 15), alnum(42, 15), alnum(43, 15), 'x' * 16),
]


@pytest.mark.parametrize('url', SLACK_REPORTED)
def test_a_slack_webhook_url_is_reported_over_the_span_of_the_pattern_without_body(url: str) -> None:
    text = f'post to {url} please'
    expected_spans = [(match.start(), match.end()) for match in SLACK_WITHOUT_BODY.finditer(text)]

    assert expected_spans
    assert made_up_spans(TokenShapes([SLACK]), text) == expected_spans


SLACK_LOOKALIKE_HOSTS = [
    'hooks-slack.com',
    'hooksxslack.com',
    'hooks.slackxcom',
    'hooks.slack-com',
    'hooks/slack/com',
    'hooks.slack-gov-com',
    'hooks.slackgov.com',
    'hooks.slack-govx.com',
    'hooks.slack-go.com',
    'hooks.slack.gov.com',
]


@pytest.mark.parametrize('host', SLACK_LOOKALIKE_HOSTS)
@pytest.mark.parametrize('scheme', ['https://', 'http://', ''])
def test_a_host_that_only_resembles_the_slack_host_is_no_slack_webhook_url(host: str, scheme: str) -> None:
    url = slack_url(alnum(44, 9), alnum(45, 9), alnum(46, 24), scheme=scheme, host=host)
    text = f'post to {url} please'

    assert SLACK_WITHOUT_BODY.search(text) is None
    assert made_up_spans(TokenShapes([SLACK]), text) == []
    assert made_up_spans(TokenShapes([SLACK]), text.replace(host, 'hooks.slack.com')) != []


@pytest.mark.parametrize('host', SLACK_HOSTS)
@pytest.mark.parametrize('scheme', ['https://', 'http://', ''])
@pytest.mark.parametrize('path_word', ['services', 'workflows', 'triggers'])
def test_a_slack_webhook_url_at_either_host_is_one_token_span(host: str, scheme: str, path_word: str) -> None:
    url = slack_url(alnum(47, 9), alnum(48, 9), alnum(49, 24), scheme=scheme, path_word=path_word, host=host)
    text = f'post to {url} please'

    assert spans(text) == whole(text, url)


@pytest.mark.parametrize('host', SLACK_HOSTS)
def test_the_sample_url_at_either_host_is_not_reported(host: str) -> None:
    text = f'post to {slack_url(SLACK_TEAM, SLACK_CHANNEL, SLACK_SAMPLE_LAST, host=host)} please'

    assert SLACK_WITHOUT_BODY.search(text) is not None
    assert spans(text) == []


def test_the_sample_followed_by_more_path_is_reported_up_to_the_56th_character_of_its_run() -> None:
    text = slack_sample() + '/' + 'x' * 20
    run = text.index('/services/') + len('/services/')

    assert made_up_spans(TokenShapes([SLACK]), text) == [(0, run + 56)]


def test_the_body_group_changes_no_span_of_the_slack_pattern() -> None:
    rng = random.Random(20261222)
    alphabet = synth.ALNUM + '+/'
    pattern = re.compile(SLACK.pattern, re.ASCII)
    for _ in range(2000):
        tail = synth.random_string(rng, alphabet + '/' * 8 + 'x' * 20, rng.randint(30, 70))
        path_word = rng.choice(('services', 'workflows', 'triggers'))
        text = f'post to https://{rng.choice(SLACK_HOSTS)}/{path_word}/{tail} please'
        expected_spans = [match.span() for match in SLACK_WITHOUT_BODY.finditer(text)]
        assert [match.span() for match in pattern.finditer(text)] == expected_spans


def test_the_slack_shape_keeps_its_reading_and_names_one_group_body() -> None:
    assert SLACK.group == 0
    assert SLACK.kind == 'token'
    assert SLACK.prefixes == tuple(f'{scheme}{host}/' for host in SLACK_HOSTS for scheme in ('https://', 'http://', ''))
    assert re.compile(SLACK.pattern, re.ASCII).groupindex == {'body': 1}
    assert re.compile(SLACK.pattern, re.ASCII).groups == 1

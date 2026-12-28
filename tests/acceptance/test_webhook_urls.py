"""Acceptance tests of webhook URLs, which carry their credential in the path, through the public API."""

from pathlib import Path

import pytest

from secret_redactor import Kind
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from secret_redactor.stages import default_rules
from tests.helpers import FakeStage
from tests.stages.webhook_urls import SLACK_CHANNEL
from tests.stages.webhook_urls import SLACK_TEAM
from tests.stages.webhook_urls import alnum
from tests.stages.webhook_urls import discord_token
from tests.stages.webhook_urls import discord_url
from tests.stages.webhook_urls import slack_sample
from tests.stages.webhook_urls import slack_url

RULES = Redactor(default_rules())
DISCORD = [discord_url(discord_token(seed)) for seed in (101, 102, 103, 104)]
DUMMY_DISCORD = discord_url('A' * 68)
PLACEHOLDER_DISCORD = 'https://discord.com/api/webhooks/WEBHOOK_ID/WEBHOOK_TOKEN'
SLACK_RANDOM = [slack_url(SLACK_TEAM, SLACK_CHANNEL, alnum(seed, 24)) for seed in (201, 202, 203)]


def discord_note(urls: list[str]) -> str:
    return '\n'.join(
        [
            f'Post the alerts to {urls[0]} once the bot is set up.',
            f'DISCORD_WEBHOOK_URL={urls[1]}',
            f'{{"webhook": "{urls[2]}"}}',
            f'The GitHub events go to {urls[3]}/slack as well.',
        ]
    )


def slack_note(urls: list[str]) -> str:
    return '\n'.join(
        [
            f'Post the alerts to {urls[0]} once the app is installed.',
            f'SLACK_WEBHOOK_URL={urls[1]}',
            f'{{"webhook": "{urls[2]}"}}',
        ]
    )


def redacted_twice(redactor: Redactor, text: str) -> str:
    """Redact a text, check that a second pass changes nothing, and return the first output.

    Returns:
        The redacted text.
    """
    first = redactor.redact(text)
    assert redactor.redact(first) == first
    return first


def stand_in(*flagged: str) -> Redactor:
    """Return the default rules after a stand-in model that flags each string given, vetoed by the allowlist.

    Returns:
        The redactor.
    """
    model = FakeStage('model', values=dict.fromkeys(flagged, Kind.SECRET))
    return Redactor([veto(widen(model), by=Allowlist()), *default_rules()])


def numbered(note: str, urls: list[str]) -> str:
    for number, url in enumerate(urls, start=1):
        note = note.replace(url, f'[redacted token {number}]', 1)
    return note


def test_the_rules_replace_a_discord_webhook_url_up_to_its_token() -> None:
    note = discord_note(DISCORD)

    assert redacted_twice(RULES, note) == numbered(note, DISCORD)


@pytest.mark.parametrize('url', [DUMMY_DISCORD, PLACEHOLDER_DISCORD])
def test_the_rules_leave_a_discord_webhook_url_without_a_real_token(url: str) -> None:
    text = f'Post the alerts to {url} once the bot is set up.'

    assert redacted_twice(RULES, text) == text


def test_a_discord_webhook_url_with_no_scheme_is_left_to_entropy() -> None:
    url = DISCORD[0].removeprefix('https://')
    redaction = RULES.redact_with_findings(f'Post the alerts to {url} please.')

    assert redaction.text == 'Post the alerts to [redacted secret 1] please.'
    assert [(finding.kind, finding.stages) for finding in redaction.findings] == [(Kind.SECRET, ('entropy',))]


def test_the_finding_on_a_discord_webhook_url_names_the_token_shapes() -> None:
    redaction = RULES.redact_with_findings(f'Post the alerts to {DISCORD[0]} please.')

    assert redaction.text == 'Post the alerts to [redacted token 1] please.'
    assert [(finding.kind, finding.stages) for finding in redaction.findings] == [('token', ('token-shapes',))]


@pytest.mark.parametrize('flagged', [(DISCORD[0],), (DISCORD[0][-30:],), ()])
def test_a_discord_webhook_url_is_replaced_whatever_the_model_reports(flagged: tuple[str, ...]) -> None:
    text = f'Post the alerts to {DISCORD[0]} please.'
    redaction = stand_in(*flagged).redact_with_findings(text)

    assert redaction.text == 'Post the alerts to [redacted token 1] please.'
    assert len(redaction.findings) == 1
    assert redaction.findings[0].kind == 'token'
    assert 'token-shapes' in redaction.findings[0].stages


@pytest.mark.parametrize('url', [DUMMY_DISCORD, PLACEHOLDER_DISCORD])
def test_a_model_finding_on_a_discord_webhook_url_without_a_real_token_is_cut(url: str) -> None:
    text = f'Post the alerts to {url} please.'

    assert redacted_twice(stand_in(url), text) == text


def test_the_rules_leave_the_sample_url_of_slack_as_written() -> None:
    note = slack_note([slack_sample()] * 3)

    assert redacted_twice(RULES, note) == note


def test_the_rules_replace_a_slack_webhook_url_with_a_real_last_part() -> None:
    note = slack_note(SLACK_RANDOM)

    assert redacted_twice(RULES, note) == numbered(note, SLACK_RANDOM)


def test_the_rules_replace_a_slack_webhook_url_at_the_govslack_host() -> None:
    urls = [slack_url(SLACK_TEAM, SLACK_CHANNEL, alnum(seed, 24), host='hooks.slack-gov.com') for seed in (211, 212, 213)]
    note = slack_note(urls)

    assert redacted_twice(RULES, note) == numbered(note, urls)


def test_the_rules_leave_the_sample_url_at_the_govslack_host_as_written() -> None:
    sample = slack_sample().replace('hooks.slack.com', 'hooks.slack-gov.com')
    note = slack_note([sample] * 3)

    assert 'hooks.slack-gov.com' in note
    assert redacted_twice(RULES, note) == note


@pytest.mark.parametrize('flagged', [slack_sample(), slack_sample()[-24:]])
def test_a_model_finding_on_the_slack_sample_url_is_cut(flagged: str) -> None:
    text = f'Post the alerts to {slack_sample()} please.'

    assert redacted_twice(stand_in(flagged), text) == text


def test_the_allowlist_marks_the_slack_sample_url_whole() -> None:
    text = f'Post the alerts to {slack_sample()} please.'

    assert [(text[span.start : span.end], span.kind) for span in Allowlist().detect(text)] == [(slack_sample(), 'url part')]


def test_a_finding_on_a_slack_webhook_url_with_a_real_last_part_names_the_token_shapes() -> None:
    text = f'Post the alerts to {SLACK_RANDOM[0]} please.'
    redaction = stand_in(SLACK_RANDOM[0]).redact_with_findings(text)

    assert redaction.text == 'Post the alerts to [redacted token 1] please.'
    assert 'token-shapes' in redaction.findings[0].stages


def test_a_slack_last_part_is_left_only_from_sixteen_characters_on() -> None:
    left = slack_url(alnum(301, 15), alnum(302, 15), 'x' * 16)
    short = slack_url(alnum(303, 15), alnum(304, 15), 'x' * 15)
    trailing = slack_url(alnum(305, 9), alnum(306, 9), alnum(307, 24)) + '/true'
    note = f'Alerts: {left}\nErrors: {short}\nBuilds: {trailing}\n'

    assert redacted_twice(RULES, note) == f'Alerts: {left}\nErrors: [redacted token 1]\nBuilds: [redacted token 2]\n'


@pytest.mark.model
@pytest.mark.parametrize('template', ['Post the alerts to {} please.', 'WEBHOOK_URL={}'])
def test_the_default_pipeline_replaces_a_discord_webhook_url(template: str, model_dir: Path) -> None:
    text = template.format(DISCORD[0])
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)
        again = redactor.redact(redaction.text)

    assert redaction.text == template.format('[redacted token 1]')
    assert len(redaction.findings) == 1
    assert redaction.findings[0].kind == 'token'
    assert 'token-shapes' in redaction.findings[0].stages
    assert again == redaction.text


@pytest.mark.model
@pytest.mark.parametrize('template', ['Post the alerts to {} please.', 'WEBHOOK_URL={}'])
@pytest.mark.parametrize('url', [slack_sample(), discord_url('x' * 68)])
def test_the_default_pipeline_leaves_a_webhook_url_whose_token_stands_in(template: str, url: str, model_dir: Path) -> None:
    text = template.format(url)
    with Redactor.default(model_dir) as redactor:
        redaction = redactor.redact_with_findings(text)
        again = redactor.redact(redaction.text)

    assert redaction.findings == ()
    assert redaction.text == text
    assert again == text

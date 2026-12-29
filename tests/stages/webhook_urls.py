"""Webhook URLs built from parts at run time, so that no file holds one of the full shape."""

import random
import string

from benchmark import synth

DISCORD_TOKEN_ALPHABET = string.ascii_letters + string.digits + '_-'
DISCORD_HOSTS = (
    'discord.com',
    'discordapp.com',
    'canary.discord.com',
    'canary.discordapp.com',
    'ptb.discord.com',
    'ptb.discordapp.com',
)
SLACK_HOSTS = ('hooks.slack.com', 'hooks.slack-gov.com')
"""The hosts of a Slack webhook URL: Slack's own and the one GovSlack serves the same URLs at."""
SLACK_TEAM = 'T' + '0' * 8
SLACK_CHANNEL = 'B' + '0' * 8
SLACK_SAMPLE_LAST = 'X' * 24


def snowflake(seed: int, digits: int = 18) -> str:
    """Return a run of digits that opens with a non-zero digit."""
    rng = random.Random(seed)
    return synth.random_string(rng, '123456789', 1) + synth.random_string(rng, string.digits, digits - 1)


def discord_token(seed: int, length: int = 68) -> str:
    return synth.random_string(random.Random(seed), DISCORD_TOKEN_ALPHABET, length)


def discord_url(
    token: str,
    *,
    host: str = 'discord.com',
    scheme: str = 'https://',
    version: str = '',
    webhook_id: str | None = None,
) -> str:
    """Return a Discord webhook URL; `version` is the path piece after `/api`, such as `/v10`."""
    identifier = snowflake(7) if webhook_id is None else webhook_id
    return f'{scheme}{host}/api{version}/webhooks/{identifier}/{token}'


def alnum(seed: int, length: int) -> str:
    return synth.random_string(random.Random(seed), synth.ALNUM, length)


def slack_url(*parts: str, scheme: str = 'https://', path_word: str = 'services', host: str = 'hooks.slack.com') -> str:
    """Return a URL of the Slack webhook form at `host` whose path parts after the path word are `parts`, joined by `/`."""
    return f'{scheme}{host}/{path_word}/' + '/'.join(parts)


def slack_sample(*, scheme: str = 'https://', path_word: str = 'services', host: str = 'hooks.slack.com') -> str:
    """Return the sample URL of Slack's documentation, at `host`."""
    return slack_url(SLACK_TEAM, SLACK_CHANNEL, SLACK_SAMPLE_LAST, scheme=scheme, path_word=path_word, host=host)

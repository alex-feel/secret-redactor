"""Tests of what the allowlist marks in a URL whose userinfo password a first pass replaced."""

import pytest

from secret_redactor import DEFAULT_PLACEHOLDER
from secret_redactor import PlaceholderFormat
from secret_redactor import Redactor
from secret_redactor import veto
from secret_redactor import widen
from secret_redactor.stages import Allowlist
from tests.helpers import tails_behind_placeholders
from tests.stages.allowlist_marks import WORD_LIKE_PLACEHOLDER
from tests.stages.allowlist_marks import hex_value
from tests.stages.allowlist_marks import marked
from tests.stages.allowlist_marks import marked_characters
from tests.stages.allowlist_marks import token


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

    @pytest.mark.parametrize('parameter', ['key=MAPS_API_KEY', 'token=API_TOKEN_HERE', 'password=MY_PASS'])
    def test_a_capitals_stand_in_behind_the_url_is_marked(self, parameter: str) -> None:
        text = assert_marked_as_in_the_raw_text(f'https://user:{{p}}@example.com/x?page=2&{parameter}#top')

        assert reported_behind_placeholders(text) == []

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

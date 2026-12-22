"""Acceptance tests of log lines in a common layout, whose head joins a time, a level and a logger with bars.

Random values come from the seeded maker at run time; the logger names are made up.
"""

import random
from pathlib import Path

import pytest

from benchmark import synth
from secret_redactor import Redactor
from secret_redactor.stages import default_rules

RNG = random.Random(20261222)
L = 'Northwind.Billing.Scheduler'
BLOCK = '\n'.join(
    [
        f'2026-12-22 23:59:59.9990|ERROR|{L}|job 4412 failed',
        '2026-12-22 23:59:59.9991|INFO|Northwind.Billing.Api|retry 2 of 5',
        f'2026-12-22 23:59:59.9992|WARN|{L}|queue at 80 percent',
    ]
)
"""Three made-up log lines in a common layout: date and time, level, logger and message."""


def rand(length: int) -> str:
    return synth.random_string(RNG, synth.ALNUM, length)


def rules_twice(text: str) -> str:
    """Redact a text with the rules alone, check that a second pass changes nothing, and return the first output.

    Returns:
        The redacted text.
    """
    redactor = Redactor(default_rules())
    first = redactor.redact(text)
    assert redactor.redact(first) == first
    return first


def test_the_rules_leave_the_heads_of_log_lines_as_written() -> None:
    redaction = Redactor(default_rules()).redact_with_findings(BLOCK)

    assert redaction.findings == ()
    assert redaction.text == BLOCK
    assert rules_twice(BLOCK) == BLOCK


def test_a_named_value_after_a_head_is_replaced_and_the_head_stays() -> None:
    line = f'2026-12-22 08:15:02.014|ERROR|Auth.Session: token={rand(32)}'

    assert rules_twice(line) == '2026-12-22 08:15:02.014|ERROR|Auth.Session: [redacted token 1]'


def test_a_long_random_value_glued_to_a_head_is_replaced_without_the_time_and_the_level() -> None:
    assert rules_twice(f'2026-12-22 08:15:02.014|ERROR|{L}|{rand(40)}') == '2026-12-22 08:15:02.014|ERROR|[redacted secret 1]'


def test_a_password_whose_value_opens_with_a_time_is_replaced_whole() -> None:
    assert rules_twice(f'password=14:03:22|{rand(20)}') == 'password=[redacted password 1]'


def test_a_named_value_with_a_digit_glued_to_the_bar_after_the_logger_is_replaced() -> None:
    line = f'2026-12-22 08:15:02.0141|DEBUG|Auth|password={rand(9)}7'

    assert rules_twice(line) == '2026-12-22 08:15:02.0141|DEBUG|Auth|password=[redacted password 1]'


@pytest.mark.parametrize(
    'line',
    [
        f'14:03:22|{rand(24)}',
        f'ledger-svc|{rand(20)}|14:03:22',
        '2026-12-22 08:15:02.0141|DEBUG|Auth|password=kettlebell',
        '2026-12-22 08:15:02.0141|DEBUG|Auth|password=blue-' + 'sky-ocean',
        '2026-12-22 08:15:02.0141|DEBUG|Auth|password:' + 'maple' + '42',
    ],
)
def test_a_short_value_glued_to_a_time_between_bars_is_left_by_the_rules(line: str) -> None:
    assert rules_twice(line) == line


def test_a_setting_after_a_blank_beside_a_head_is_replaced() -> None:
    line = '2026-12-22 08:15:02.0141|DEBUG|Auth|login password=kettlebell'

    assert rules_twice(line) == '2026-12-22 08:15:02.0141|DEBUG|Auth|login password=[redacted password 1]'


@pytest.mark.model
def test_the_entropy_rule_reports_no_head_beside_the_model_on_either_pass(model_dir: Path) -> None:
    with Redactor.default(model_dir) as redactor:
        first = redactor.redact_with_findings(BLOCK)
        second = redactor.redact_with_findings(first.text)

    assert all('entropy' not in finding.stages for finding in first.findings)
    assert all('entropy' not in finding.stages for finding in second.findings)
